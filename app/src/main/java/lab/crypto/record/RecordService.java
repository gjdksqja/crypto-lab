package lab.crypto.record;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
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
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * 레코드 암복호화. 순서가 중요하다:
 * <ol>
 *   <li>읽기: 레코드 조회 → <b>회사 일치 확인(인가)</b> → DEK unwrap(OpenBao) → AES-GCM 복호화.
 *       인가 실패면 OpenBao 를 호출하지 않는다.</li>
 *   <li>쓰기: record_id 생성 → ACTIVE DEK → 암호화 건수 예약 → nonce 생성 → AAD 구성 → 암호화 → 저장.</li>
 * </ol>
 */
@Service
public class RecordService {

    public static final int FMT_VER = 1;
    static final String TABLE = "record";
    private static final Pattern FIELD_NAME = Pattern.compile("^[a-z][a-z0-9_]{0,31}$");

    private final JdbcClient jdbc;
    private final DekService deks;
    private final AuditLog audit;
    private final LabProperties props;

    public RecordService(JdbcClient jdbc, DekService deks, AuditLog audit, LabProperties props) {
        this.jdbc = jdbc;
        this.deks = deks;
        this.audit = audit;
        this.props = props;
    }

    public record CreatedRecord(UUID recordId, String tenantId, String fieldName, UUID dekId, int dekGeneration,
            String kekName, int kekVersion) {
    }

    public record ReadRecord(UUID recordId, String tenantId, String fieldName, String value, UUID dekId,
            int dekGeneration, String kekName, int kekVersion) {
    }

    record RecordRow(UUID recordId, String tenantId, String fieldName, UUID dekId, int fmtVer, byte[] nonce,
            byte[] ct) {
    }

    public CreatedRecord create(Actor actor, String fieldName, String value) {
        AuditEvent ev = audit.begin("record.create", actor);
        try {
            if (fieldName == null || !FIELD_NAME.matcher(fieldName).matches() || value == null
                    || value.getBytes(StandardCharsets.UTF_8).length > props.maxValueBytes()) {
                throw LabException.badRequest();
            }
            UUID recordId = UUID.randomUUID();
            ev.target(recordId);
            DekHandle dek = deks.forEncrypt(actor.tenantId(), ev);
            try {
                ev.dek(dek);
                deks.reserveEncryption(dek.dekId());
                byte[] nonce = AesGcm.newNonce();
                byte[] aad = Aad.build(FMT_VER, actor.tenantId(), TABLE, fieldName, recordId, dek.dekId());
                byte[] ct = AesGcm.encrypt(dek.key(), nonce, value.getBytes(StandardCharsets.UTF_8), aad);
                jdbc.sql("""
                        INSERT INTO record (record_id, tenant_id, field_name, dek_id, fmt_ver, nonce, ct, created_by)
                        VALUES (:id, :t, :f, :d, :v, :n, :c, :by)
                        """)
                        .param("id", recordId)
                        .param("t", actor.tenantId())
                        .param("f", fieldName)
                        .param("d", dek.dekId())
                        .param("v", FMT_VER)
                        .param("n", nonce)
                        .param("c", ct)
                        .param("by", actor.actorId())
                        .update();
                ev.allow();
                return new CreatedRecord(recordId, actor.tenantId(), fieldName, dek.dekId(), dek.generation(),
                        dek.kekName(), dek.kekVersion());
            } catch (GeneralSecurityException e) {
                throw new LabException(HttpStatus.INTERNAL_SERVER_ERROR, ReasonCode.ENCRYPT_FAILED);
            } finally {
                dek.destroy();
            }
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit();
        }
    }

    public ReadRecord read(Actor actor, UUID recordId) {
        AuditEvent ev = audit.begin("record.read", actor).target(recordId);
        try {
            RecordRow r = jdbc.sql("""
                    SELECT record_id, tenant_id, field_name, dek_id, fmt_ver, nonce, ct
                    FROM record WHERE record_id = :id
                    """)
                    .param("id", recordId)
                    .query(RecordRow.class)
                    .optional()
                    .orElseThrow(LabException::notFound);

            // 인가: 다른 회사 레코드면 KMS 호출 전에 거부
            if (!r.tenantId().equals(actor.tenantId())) {
                throw LabException.forbiddenTenant();
            }
            if (r.fmtVer() != FMT_VER) {
                throw LabException.decryptFailed();
            }

            DekHandle dek = deks.forDecrypt(r.dekId(), r.tenantId(), ev);
            try {
                ev.dek(dek);
                byte[] aad = Aad.build(r.fmtVer(), r.tenantId(), TABLE, r.fieldName(), r.recordId(), r.dekId());
                byte[] plaintext = AesGcm.decrypt(dek.key(), r.nonce(), r.ct(), aad);
                ev.allow();
                return new ReadRecord(r.recordId(), r.tenantId(), r.fieldName(),
                        new String(plaintext, StandardCharsets.UTF_8), dek.dekId(), dek.generation(), dek.kekName(),
                        dek.kekVersion());
            } catch (GeneralSecurityException e) { // 변조된 ct/nonce, AAD 불일치
                throw LabException.decryptFailed();
            } finally {
                dek.destroy();
            }
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit();
        }
    }
}
