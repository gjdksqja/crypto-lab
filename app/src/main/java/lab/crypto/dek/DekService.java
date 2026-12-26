package lab.crypto.dek;

import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;

import lab.crypto.LabProperties;
import lab.crypto.audit.AuditEvent;
import lab.crypto.kms.TransitClient;
import lab.crypto.kms.TransitClient.DataKey;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * 회사별 DEK 세대 관리 (DESIGN.md D1, 결정: B).
 *
 * <ul>
 *   <li>회사마다 ACTIVE DEK 1개. 없으면 OpenBao 에서 새로 발급받아 wrapped 형태로 DB에 저장한다.</li>
 *   <li>1회차에는 캐시가 없다: ACTIVE DEK 를 쓸 때마다 OpenBao 로 unwrap 한다 (2회차 비교 기준선).</li>
 *   <li>평문 DEK 는 DB·로그에 남기지 않는다. 사용 후 호출자가 {@link DekHandle#destroy()} 로 0으로 지운다.</li>
 * </ul>
 */
@Service
public class DekService {

    private final JdbcClient jdbc;
    private final TransitClient transit;
    private final LabProperties props;

    public DekService(JdbcClient jdbc, TransitClient transit, LabProperties props) {
        this.jdbc = jdbc;
        this.transit = transit;
        this.props = props;
    }

    /** DB 의 dek 행 (wrapped DEK 만 있다). */
    record DekRow(UUID dekId, String tenantId, int generation, String kekName, int kekVersion,
            String wrappedDek, String status, long encryptCount) {
    }

    /** 이번 요청에서 쓸 DEK. key 는 평문 — 요청이 끝나면 destroy(). */
    public record DekHandle(UUID dekId, int generation, String kekName, int kekVersion, byte[] key) {
        public void destroy() {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** 새 데이터를 암호화할 DEK: 회사의 ACTIVE DEK (없으면 생성). */
    public DekHandle forEncrypt(String tenantId, AuditEvent ev) {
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
        return unwrap(row, ev);
    }

    /** 저장된 데이터를 복호화할 DEK: 레코드가 가리키는 dek_id. 회사가 다르면 무결성 실패로 본다. */
    public DekHandle forDecrypt(UUID dekId, String expectedTenantId, AuditEvent ev) {
        DekRow row = jdbc.sql("SELECT * FROM dek WHERE dek_id = :id")
                .param("id", dekId)
                .query(DekRow.class)
                .optional()
                .orElseThrow(LabException::decryptFailed);
        if (!row.tenantId().equals(expectedTenantId)) {
            throw LabException.decryptFailed();
        }
        return unwrap(row, ev);
    }

    /** 암호화 1건을 예약한다. 상한(lab.dek-max-encryptions)에 도달했으면 거부. */
    public void reserveEncryption(UUID dekId) {
        int updated = jdbc.sql("""
                UPDATE dek SET encrypt_count = encrypt_count + 1
                WHERE dek_id = :id AND status = 'ACTIVE' AND encrypt_count < :max
                """)
                .param("id", dekId)
                .param("max", props.dekMaxEncryptions())
                .update();
        if (updated == 0) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.DEK_EXHAUSTED);
        }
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
        DataKey dk = transit.generateDataKey(kekName);
        ev.kmsOp("datakey", kekName, dk.kekVersion());
        UUID dekId = UUID.randomUUID();
        try {
            int generation = jdbc.sql("SELECT COALESCE(MAX(generation), 0) + 1 FROM dek WHERE tenant_id = :t")
                    .param("t", tenantId)
                    .query(Integer.class)
                    .single();
            jdbc.sql("""
                    INSERT INTO dek (dek_id, tenant_id, generation, kek_name, kek_version, wrapped_dek, status)
                    VALUES (:id, :t, :g, :kek, :kv, :w, 'ACTIVE')
                    """)
                    .param("id", dekId)
                    .param("t", tenantId)
                    .param("g", generation)
                    .param("kek", kekName)
                    .param("kv", dk.kekVersion())
                    .param("w", dk.wrapped())
                    .update();
            return Optional.of(new DekHandle(dekId, generation, kekName, dk.kekVersion(), dk.key()));
        } catch (DuplicateKeyException e) {
            Arrays.fill(dk.key(), (byte) 0);
            return Optional.empty();
        }
    }

    private DekHandle unwrap(DekRow row, AuditEvent ev) {
        byte[] key = transit.unwrap(row.kekName(), row.wrappedDek());
        ev.kmsOp("unwrap", row.kekName(), row.kekVersion());
        return new DekHandle(row.dekId(), row.generation(), row.kekName(), row.kekVersion(), key);
    }
}
