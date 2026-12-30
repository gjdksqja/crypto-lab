package lab.crypto.record;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import lab.crypto.audit.AuditLog;
import lab.crypto.record.RecordService.RecordRow;
import lab.crypto.web.LabException;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * 저장된 문서를 모두 풀어 본다 (DESIGN.md 22.2절). {@code scripts/backup.py} 가 원본과 복원본에서 한 번씩 실행해 비교한다.
 * 웹 서버가 막혀 있거나 차단된 회사가 있어도 돌아간다.
 *
 * <p>원문은 내보내지 않는다. 실행할 때마다 새로 받는 비밀 값으로 계산한 HMAC 만 출력하고, 원본과 같은지는 스크립트가 비교한다.
 * 문서 번호를 함께 넣어 계산하므로 내용이 같은 문서끼리도 값이 다르다.
 * 감사 기록은 문서마다가 아니라 실행마다 한 건이다. KMS 기록과는 요청 번호로 이어진다.
 */
@Component
@ConditionalOnProperty(name = "lab.job", havingValue = "verify")
class VerifyJob implements ApplicationRunner {

    private static final int PAGE = 500;

    private final JdbcClient jdbc;
    private final RecordService records;
    private final AuditLog audit;
    private final byte[] key;

    VerifyJob(JdbcClient jdbc, RecordService records, AuditLog audit, @Value("${lab.verify-key}") String key) {
        this.jdbc = jdbc;
        this.records = records;
        this.audit = audit;
        this.key = HexFormat.of().parseHex(key);
    }

    /** 한 줄에 하나씩: VERIFY 문서 상태 사유 HMAC. 끝까지 돌았으면 마지막에 VERIFY-END 건수. */
    @Override
    public void run(ApplicationArguments args) throws GeneralSecurityException {
        try (var id = MDC.putCloseable(RequestIdFilter.MDC_KEY, UUID.randomUUID().toString())) {
            long count = verifyAll();
            audit.beginSystem("record.verify", "verify-job", null).target("documents:" + count).allow().emit();
            System.out.println("VERIFY-END " + count);
        }
    }

    private long verifyAll() throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        PrintStream out = System.out;
        UUID last = new UUID(0, 0);
        long count = 0;
        List<RecordRow> page;
        do {
            page = after(last);
            for (RecordRow r : page) {
                last = r.recordId();
                count++;
                try {
                    byte[] digest = mac.doFinal((r.recordId() + "\n" + records.readForVerification(r)).getBytes(StandardCharsets.UTF_8));
                    out.println("VERIFY " + r.recordId() + " 200 - " + HexFormat.of().formatHex(digest));
                } catch (LabException e) {
                    out.println("VERIFY " + r.recordId() + " " + e.status().value() + " " + e.reasonCode() + " -");
                }
            }
        } while (!page.isEmpty());
        return count;
    }

    private List<RecordRow> after(UUID last) {
        return jdbc.sql("""
                SELECT record_id, tenant_id, doc_no, field_name, dek_id, fmt_ver, nonce, ct
                FROM record WHERE record_id > :last ORDER BY record_id LIMIT :n""")
                .param("last", last).param("n", PAGE).query(RecordRow.class).list();
    }
}
