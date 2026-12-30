package lab.crypto.record;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import lab.crypto.LabProperties;
import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.auth.Actor;
import lab.crypto.crypto.Aad;
import lab.crypto.crypto.AesGcm;
import lab.crypto.dek.DekService;
import lab.crypto.dek.DekService.DekHandle;
import lab.crypto.dek.EncryptedWriter;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * 레코드 암복호화. 순서가 중요하다:
 * <ol>
 *   <li>읽기: 레코드 조회 → <b>회사 일치 확인(인가)</b> → DEK unwrap(OpenBao) → AES-GCM 복호화.
 *       인가 실패면 OpenBao 를 호출하지 않는다.</li>
 *   <li>쓰기: record_id 생성 → ACTIVE DEK → nonce 생성 → AAD 구성 → 암호화 → (키 확인 + 저장)을 한 트랜잭션으로.
 *       마지막 단계는 {@link EncryptedWriter} 가 맡는다.</li>
 * </ol>
 */
@Service
public class RecordService {

    public static final int FMT_VER = 1;
    static final String TABLE = "record";
    private static final Pattern FIELD_NAME = Pattern.compile("^[a-z][a-z0-9_]{0,31}$");
    private static final Pattern TENANT_ID = Pattern.compile("^[a-z0-9][a-z0-9-]{0,63}$");
    private static final Pattern DOC_NO = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$");

    private final JdbcClient jdbc;
    private final DekService deks;
    private final EncryptedWriter writer;
    private final AuditLog audit;
    private final LabProperties props;

    public RecordService(JdbcClient jdbc, DekService deks, EncryptedWriter writer, AuditLog audit, LabProperties props) {
        this.jdbc = jdbc;
        this.deks = deks;
        this.writer = writer;
        this.audit = audit;
        this.props = props;
    }

    public record CreatedRecord(UUID recordId, String tenantId, String docNo, String fieldName, UUID dekId, int dekGeneration,
            String kekName, int kekVersion) {
    }

    public record ReadRecord(UUID recordId, String tenantId, String docNo, String fieldName, String value, UUID dekId,
            int dekGeneration, String kekName, int kekVersion) {
    }

    record RecordRow(UUID recordId, String tenantId, String docNo, String fieldName, UUID dekId, int fmtVer, byte[] nonce,
            byte[] ct) {
    }

    /** docNo 가 null 이면 record_id 로 만든 번호를 쓴다. 같은 회사에 같은 번호가 있으면 409. */
    public CreatedRecord create(Actor actor, String requestedDocNo, String fieldName, String value) {
        AuditEvent ev = audit.begin("record.create", actor);
        try {
            if ((requestedDocNo != null && !DOC_NO.matcher(requestedDocNo).matches()) || fieldName == null || !FIELD_NAME.matcher(fieldName).matches() || value == null
                    || value.getBytes(StandardCharsets.UTF_8).length > props.maxValueBytes()) {
                throw LabException.badRequest();
            }
            UUID recordId = UUID.randomUUID();
            String docNo = requestedDocNo == null ? "R-" + recordId : requestedDocNo;
            ev.target(recordId).docNo(docNo);
            DekHandle dek = writer.write(actor.tenantId(), ev, key -> {
                Sealed sealed = seal(key, actor.tenantId(), fieldName, recordId, value.getBytes(StandardCharsets.UTF_8));
                return () -> jdbc.sql("""
                        INSERT INTO record (record_id, tenant_id, doc_no, field_name, dek_id, fmt_ver, nonce, ct, created_by)
                        VALUES (:id, :t, :no, :f, :d, :v, :n, :c, :by)
                        """)
                        .param("id", recordId)
                        .param("t", actor.tenantId())
                        .param("no", docNo)
                        .param("f", fieldName)
                        .param("d", key.dekId())
                        .param("v", FMT_VER)
                        .param("n", sealed.nonce())
                        .param("c", sealed.ct())
                        .param("by", actor.actorId())
                        .update();
            });
            return new CreatedRecord(recordId, actor.tenantId(), docNo, fieldName, dek.dekId(), dek.generation(),
                    dek.kekName(), dek.kekVersion());
        } catch (DuplicateKeyException e) { // (tenant_id, doc_no) 중복. 기존 문서는 그대로 둔다
            LabException conflict = new LabException(HttpStatus.CONFLICT, ReasonCode.DOC_NO_CONFLICT);
            ev.fail(conflict);
            throw conflict;
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit();
        }
    }

    /**
     * 업무 문서 번호로 조회한다. 회사 조건이 SQL 안에 있으므로 다른 회사 문서는 조회 결과에 나오지 않는다.
     * 회사는 요청 값이 아니라 인증된 사용자(actor)에서 가져온다.
     */
    public ReadRecord readByDocNo(Actor actor, String docNo) {
        AuditEvent ev = audit.begin("record.read", actor);
        try {
            if (!DOC_NO.matcher(docNo).matches()) {
                throw LabException.badRequest();
            }
            ev.docNo(docNo);
            RecordRow r = jdbc.sql("""
                    SELECT record_id, tenant_id, doc_no, field_name, dek_id, fmt_ver, nonce, ct
                    FROM record WHERE tenant_id = :t AND doc_no = :no
                    """)
                    .param("t", actor.tenantId())
                    .param("no", docNo)
                    .query(RecordRow.class)
                    .optional()
                    .orElseThrow(LabException::notFound);
            ev.target(r.recordId());
            return decrypt(r, ev);
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit();
        }
    }

    /**
     * 대상 회사를 적어 조회한다. 다른 회사면 유효한 예외 허가(access_grant)가 있어야 한다.
     *
     * <p>허가가 없든 문서가 없든 같은 403 이라 문서가 있는지 드러나지 않는다.
     * 허가는 캐시하지 않으므로 회수하면 다음 요청부터 막힌다. 만료는 DB 시각으로 판단한다.
     */
    public ReadRecord readFromTenant(Actor actor, String targetTenantId, String docNo) {
        if (targetTenantId.equals(actor.tenantId())) {
            return readByDocNo(actor, docNo);
        }
        AuditEvent ev = audit.begin("record.read", actor);
        try {
            if (!TENANT_ID.matcher(targetTenantId).matches() || !DOC_NO.matcher(docNo).matches()) {
                throw LabException.badRequest();
            }
            ev.targetTenant(targetTenantId).docNo(docNo);
            UUID grantId = findGrant(actor, targetTenantId, docNo).orElseThrow(LabException::forbiddenTenant);
            ev.grant(grantId);
            RecordRow r = jdbc.sql("""
                    SELECT record_id, tenant_id, doc_no, field_name, dek_id, fmt_ver, nonce, ct
                    FROM record WHERE tenant_id = :t AND doc_no = :no
                    """)
                    .param("t", targetTenantId)
                    .param("no", docNo)
                    .query(RecordRow.class)
                    .optional()
                    .orElseThrow(LabException::forbiddenTenant);
            ev.target(r.recordId());
            return decrypt(r, ev);
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit();
        }
    }

    /** 이 문서를 읽을 수 있는 유효한 허가. 문서가 없으면 허가도 없는 것으로 본다. */
    private Optional<UUID> findGrant(Actor actor, String targetTenantId, String docNo) {
        return jdbc.sql("""
                SELECT g.grant_id
                FROM access_grant g
                JOIN record r ON r.tenant_id = g.target_tenant_id AND r.field_name = g.resource_type
                WHERE g.actor_id = :a AND g.target_tenant_id = :t AND r.doc_no = :no AND g.action = 'READ'
                  AND (g.scope = 'ALL' OR (g.scope = 'ONE' AND g.doc_no = r.doc_no))
                  AND g.revoked_at IS NULL AND g.expires_at > now() AND g.auth_epoch = :epoch
                ORDER BY g.scope DESC, g.expires_at DESC  -- 좁은 허가(ONE)를 먼저 쓴다
                LIMIT 1
                """)
                .param("a", actor.actorId())
                .param("epoch", actor.epoch())
                .param("t", targetTenantId)
                .param("no", docNo)
                .query(UUID.class)
                .optional();
    }

    /** 내부 식별자로 조회한다. 다른 회사 레코드면 403 으로 거부하고 감사에 남긴다. */
    public ReadRecord read(Actor actor, UUID recordId) {
        AuditEvent ev = audit.begin("record.read", actor).target(recordId);
        try {
            RecordRow r = jdbc.sql("""
                    SELECT record_id, tenant_id, doc_no, field_name, dek_id, fmt_ver, nonce, ct
                    FROM record WHERE record_id = :id
                    """)
                    .param("id", recordId)
                    .query(RecordRow.class)
                    .optional()
                    .orElseThrow(LabException::notFound);
            ev.docNo(r.docNo());

            // 인가: 다른 회사 레코드면 KMS 호출 전에 거부
            if (!r.tenantId().equals(actor.tenantId())) {
                ev.targetTenant(r.tenantId());
                throw LabException.forbiddenTenant();
            }
            return decrypt(r, ev);
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit();
        }
    }

    /**
     * 옛 키로 암호화된 문서를 현재 키로 다시 암호화한다. 재암호화 작업(ReencryptJob)만 부른다.
     * 바꾸는 것은 dek_id, nonce, ct 뿐이다. 읽은 뒤 문서가 바뀌었으면 덮어쓰지 않고 실패한다.
     */
    void reencrypt(RecordRow r) {
        AuditEvent ev = audit.beginSystem("record.reencrypt", "reencrypt-job", r.tenantId()).target(r.recordId()).docNo(r.docNo());
        try {
            byte[] value = decrypt(r, ev).value().getBytes(StandardCharsets.UTF_8);
            writer.write(r.tenantId(), ev, key -> {
                Sealed sealed = seal(key, r.tenantId(), r.fieldName(), r.recordId(), value);
                // 옛 암호문은 덮어쓰면 되돌릴 수 없으므로, 저장하기 전에 새 암호문이 풀리는지 확인한다
                byte[] check = AesGcm.decrypt(key.key(), sealed.nonce(), sealed.ct(),
                        Aad.build(FMT_VER, r.tenantId(), TABLE, r.fieldName(), r.recordId(), key.dekId()));
                if (!Arrays.equals(check, value)) {
                    throw new GeneralSecurityException("re-encryption check failed");
                }
                return () -> {
                    int updated = jdbc.sql("""
                            UPDATE record SET dek_id = :d, nonce = :n, ct = :c
                            WHERE record_id = :id AND dek_id = :oldDek AND nonce = :oldNonce
                            """)
                            .param("d", key.dekId())
                            .param("n", sealed.nonce())
                            .param("c", sealed.ct())
                            .param("id", r.recordId())
                            .param("oldDek", r.dekId())
                            .param("oldNonce", r.nonce())
                            .update();
                    if (updated != 1) { // 트랜잭션을 되돌린다. 다음 실행에서 다시 읽어 처리한다
                        throw new LabException(HttpStatus.CONFLICT, ReasonCode.RECORD_CHANGED);
                    }
                };
            });
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit();
        }
    }

    /** 복원한 문서가 풀리는지 확인하는 작업(VerifyJob)만 부른다. 권한을 확인하지 않고, 문서마다 감사 기록을 남기지 않는다. */
    String readForVerification(RecordRow r) {
        return decrypt(r, audit.beginSystem("record.verify", "verify-job", r.tenantId())).value();
    }

    private record Sealed(byte[] nonce, byte[] ct) {
    }

    private static Sealed seal(DekHandle dek, String tenantId, String fieldName, UUID recordId, byte[] value)
            throws GeneralSecurityException {
        byte[] nonce = AesGcm.newNonce();
        byte[] aad = Aad.build(FMT_VER, tenantId, TABLE, fieldName, recordId, dek.dekId());
        return new Sealed(nonce, AesGcm.encrypt(dek.key(), nonce, value, aad));
    }

    /** 인가가 끝난 행만 넘긴다. 이 메서드는 권한을 확인하지 않는다. */
    private ReadRecord decrypt(RecordRow r, AuditEvent ev) {
        if (r.fmtVer() != FMT_VER) {
            throw LabException.decryptFailed();
        }
        DekHandle dek = deks.forDecrypt(r.dekId(), r.tenantId(), ev);
        try {
            ev.dek(dek);
            byte[] aad = Aad.build(r.fmtVer(), r.tenantId(), TABLE, r.fieldName(), r.recordId(), r.dekId());
            byte[] plaintext = AesGcm.decrypt(dek.key(), r.nonce(), r.ct(), aad);
            ev.allow();
            return new ReadRecord(r.recordId(), r.tenantId(), r.docNo(), r.fieldName(),
                    new String(plaintext, StandardCharsets.UTF_8), dek.dekId(), dek.generation(), dek.kekName(),
                    dek.kekVersion());
        } catch (GeneralSecurityException e) { // 변조된 ct/nonce, AAD 불일치
            throw LabException.decryptFailed();
        } finally {
            dek.destroy();
        }
    }
}
