package lab.crypto.dek;

import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;

import lab.crypto.LabProperties;
import lab.crypto.audit.AuditEvent;
import lab.crypto.kms.Kms.DataKey;
import lab.crypto.kms.KmsRegistry;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * 회사별 DEK 세대 관리 (DESIGN.md D1, 결정: B).
 *
 * <ul>
 *   <li>회사마다 ACTIVE DEK 1개. 없으면 KMS 에서 새로 발급받아 wrapped 형태로 DB에 저장한다.</li>
 *   <li>DEK 행은 매 요청 DB 에서 읽는다. 캐시하는 것은 KMS 가 풀어 준 결과뿐이다 ({@link DekCache}).</li>
 *   <li>풀 때는 그 DEK 를 잠근 KMS(dek.kms_id)로 보낸다.</li>
 *   <li>평문 DEK 는 DB·로그에 남기지 않는다. 사용 후 호출자가 {@link DekHandle#destroy()} 로 0으로 지운다.</li>
 * </ul>
 */
@Service
public class DekService {

    private static final Logger log = LoggerFactory.getLogger(DekService.class);

    private final JdbcClient jdbc;
    private final KmsRegistry kms;
    private final DekCache cache;
    private final LabProperties props;

    public DekService(JdbcClient jdbc, KmsRegistry kms, DekCache cache, LabProperties props) {
        this.jdbc = jdbc;
        this.kms = kms;
        this.cache = cache;
        this.props = props;
    }

    /** DB 의 dek 행 (wrapped DEK 만 있다). */
    record DekRow(UUID dekId, String tenantId, int generation, String kmsId, String kekName, int kekVersion,
            String wrappedDek, String status, long encryptCount) {
    }

    /** 이번 요청에서 쓸 DEK. key 는 평문 — 요청이 끝나면 destroy(). */
    public record DekHandle(UUID dekId, int generation, String kmsId, String kekName, int kekVersion, byte[] key) {
        public void destroy() {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** 새 데이터를 암호화할 DEK: 회사의 ACTIVE DEK (없으면 생성). */
    public DekHandle forEncrypt(String tenantId, AuditEvent ev) {
        requireNotBlocked(tenantId);
        Optional<DekRow> active = findActive(tenantId);
        if (active.isEmpty()) {
            Optional<DekHandle> created = createActive(tenantId, ev);
            if (created.isPresent()) {
                return created.get();
            }
            // 다른 요청/인스턴스가 동시에 먼저 만들었다 → 그쪽 DEK 를 쓴다
            active = findActive(tenantId);
        }
        DekRow row = active.orElseThrow(() -> new LabException(HttpStatus.INTERNAL_SERVER_ERROR,
                ReasonCode.INTERNAL_ERROR));
        return open(row, ev);
    }

    /** 저장된 데이터를 복호화할 DEK: 레코드가 가리키는 dek_id. 회사가 다르면 무결성 실패로 본다. */
    public DekHandle forDecrypt(UUID dekId, String expectedTenantId, AuditEvent ev) {
        requireNotBlocked(expectedTenantId);
        DekRow row = findById(dekId).orElseThrow(LabException::decryptFailed);
        if (!row.tenantId().equals(expectedTenantId)) {
            throw LabException.decryptFailed();
        }
        return open(row, ev);
    }

    /**
     * 이 키가 아직 현재 키인지 확인하면서 암호화 1건을 센다. 저장과 같은 트랜잭션에서 불러야 한다 ({@link EncryptedWriter}).
     *
     * @return 그 사이 키가 바뀌었으면 false. 암호화 상한에 도달했으면 예외.
     */
    boolean reserveEncryption(UUID dekId) {
        int updated = jdbc.sql("""
                UPDATE dek SET encrypt_count = encrypt_count + 1
                WHERE dek_id = :id AND status = 'ACTIVE' AND encrypt_count < :max
                """)
                .param("id", dekId)
                .param("max", props.dekMaxEncryptions())
                .update();
        if (updated == 0 && findById(dekId).filter(row -> row.status().equals("ACTIVE")).isPresent()) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.DEK_EXHAUSTED);
        }
        return updated == 1;
    }

    /**
     * 캐시에 있는 키를 KMS 가 아직 풀어 주는지 주기적으로 확인한다. KMS 에서 앱 권한을 끊으면
     * 요청은 캐시만 쓰느라 그 사실을 모르기 때문이다. 확인해도 유지 시간은 늘어나지 않는다.
     *
     * <p>KMS 가 거부하면 키를 지운다. 꺼져 있어 답이 없으면 그대로 두고 원래 유지 시간까지 쓴다.
     */
    @Scheduled(fixedDelayString = "${lab.dek-cache-check-interval}")
    void recheckCachedKeys() {
        // 업무 요청이 아니라는 표시. KMS 감사 기록에서 업무 조회와 따로 센다
        try (var tag = MDC.putCloseable(RequestIdFilter.MDC_KEY, "cache-recheck:" + props.instanceId())) {
            recheckAll();
        }
    }

    private void recheckAll() {
        for (DekCache.Key cached : cache.keys()) {
            try {
                requireNotBlocked(cached.tenantId());
                DekRow row = findById(cached.dekId()).orElseThrow(LabException::decryptFailed);
                Arrays.fill(kms.get(row.kmsId()).unwrap(row.kekName(), row.wrappedDek()), (byte) 0);
            } catch (LabException e) {
                if (!ReasonCode.KMS_UNAVAILABLE.equals(e.reasonCode())) {
                    cache.remove(cached);
                    log.warn("cached DEK removed: tenant={} dek_id={} reason={}", cached.tenantId(), cached.dekId(),
                            e.reasonCode());
                }
            }
        }
    }

    /** 긴급 차단 확인. 캐시하지 않으므로 모든 서버에서 다음 요청부터 막힌다. */
    private void requireNotBlocked(String tenantId) {
        boolean blocked = jdbc.sql("SELECT blocked_at IS NOT NULL FROM tenant WHERE tenant_id = :t")
                .param("t", tenantId)
                .query(Boolean.class)
                .single();
        if (blocked) {
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.TENANT_BLOCKED);
        }
    }

    private Optional<DekRow> findById(UUID dekId) {
        return jdbc.sql("SELECT * FROM dek WHERE dek_id = :id")
                .param("id", dekId)
                .query(DekRow.class)
                .optional();
    }

    private Optional<DekRow> findActive(String tenantId) {
        return jdbc.sql("SELECT * FROM dek WHERE tenant_id = :t AND status = 'ACTIVE'")
                .param("t", tenantId)
                .query(DekRow.class)
                .optional();
    }

    private Optional<DekHandle> createActive(String tenantId, AuditEvent ev) {
        String kekName = jdbc.sql("SELECT kek_name FROM tenant WHERE tenant_id = :t")
                .param("t", tenantId)
                .query(String.class)
                .single();
        String kmsId = kms.newKeyKmsId();
        ev.dekCache(false);
        DataKey dk = kms.get(kmsId).generateDataKey(kekName);
        ev.kmsOp("datakey", kekName, dk.kekVersion());
        UUID dekId = UUID.randomUUID();
        try {
            int generation = jdbc.sql("SELECT COALESCE(MAX(generation), 0) + 1 FROM dek WHERE tenant_id = :t")
                    .param("t", tenantId)
                    .query(Integer.class)
                    .single();
            jdbc.sql("""
                    INSERT INTO dek (dek_id, tenant_id, generation, kms_id, kek_name, kek_version, wrapped_dek, status)
                    VALUES (:id, :t, :g, :kms, :kek, :kv, :w, 'ACTIVE')
                    """)
                    .param("id", dekId)
                    .param("t", tenantId)
                    .param("g", generation)
                    .param("kms", kmsId)
                    .param("kek", kekName)
                    .param("kv", dk.kekVersion())
                    .param("w", dk.wrapped())
                    .update();
            cache.put(new DekCache.Key(tenantId, dekId, generation), dk.key());
            return Optional.of(new DekHandle(dekId, generation, kmsId, kekName, dk.kekVersion(), dk.key()));
        } catch (DuplicateKeyException e) {
            Arrays.fill(dk.key(), (byte) 0);
            return Optional.empty();
        }
    }

    /** 캐시에 있으면 그대로 쓰고, 없으면 KMS 로 푼다. KMS 가 실패하면 만료된 키를 대신 쓰지 않고 그대로 실패한다. */
    private DekHandle open(DekRow row, AuditEvent ev) {
        DekCache.Key cacheKey = new DekCache.Key(row.tenantId(), row.dekId(), row.generation());
        Optional<byte[]> cached = cache.get(cacheKey);
        ev.dekCache(cached.isPresent());
        byte[] key = cached.orElseGet(() -> {
            byte[] loaded = kms.get(row.kmsId()).unwrap(row.kekName(), row.wrappedDek());
            ev.kmsOp("unwrap", row.kekName(), row.kekVersion());
            cache.put(cacheKey, loaded);
            return loaded;
        });
        return new DekHandle(row.dekId(), row.generation(), row.kmsId(), row.kekName(), row.kekVersion(), key);
    }
}
