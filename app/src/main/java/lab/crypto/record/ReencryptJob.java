package lab.crypto.record;

import java.util.List;
import java.util.UUID;

import lab.crypto.record.RecordService.RecordRow;
import lab.crypto.web.LabException;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * 은퇴한 데이터 키로 암호화된 문서를 현재 키로 바꾼다. 웹 서버가 아니라 따로 한 번 실행하고 끝나는 프로세스다
 * (compose 의 reencrypt, `lab.py reencrypt`). 암호문을 수정할 수 있는 DB 계정은 이 프로세스에만 준다.
 *
 * <p>문서마다 따로 커밋한다. 중간에 멈춰도 다시 실행하면 남은 문서만 처리한다. 풀리지 않는 문서는 건드리지 않고 센다.
 */
@Component
@ConditionalOnProperty(name = "lab.job", havingValue = "reencrypt")
class ReencryptJob implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(ReencryptJob.class);
    private static final int PAGE = 100;

    private final JdbcClient jdbc;
    private final RecordService records;
    private final String tenantId;
    private final int limit;

    ReencryptJob(JdbcClient jdbc, RecordService records, @Value("${lab.job-tenant}") String tenantId,
            @Value("${lab.job-limit:2147483647}") int limit) {
        this.jdbc = jdbc;
        this.records = records;
        this.tenantId = tenantId;
        this.limit = limit;
    }

    @Override
    public void run(ApplicationArguments args) {
        UUID last = new UUID(0, 0);
        int converted = 0;
        int failed = 0;
        List<RecordRow> page;
        do {
            page = oldRecordsAfter(last, Math.min(PAGE, limit - converted - failed));
            for (RecordRow r : page) {
                last = r.recordId();
                // 문서마다 요청 번호를 붙여 KMS 감사 기록과 이을 수 있게 한다
                try (var id = MDC.putCloseable(RequestIdFilter.MDC_KEY, UUID.randomUUID().toString())) {
                    records.reencrypt(r);
                    converted++;
                } catch (LabException e) {
                    failed++;
                }
            }
        } while (!page.isEmpty());
        log.info("reencrypt finished: tenant={} converted={} failed={} remaining={}", tenantId, converted, failed, remaining());
    }

    private List<RecordRow> oldRecordsAfter(UUID last, int count) {
        return jdbc.sql("""
                SELECT r.record_id, r.tenant_id, r.doc_no, r.field_name, r.dek_id, r.fmt_ver, r.nonce, r.ct
                FROM record r JOIN dek d USING (dek_id)
                WHERE r.tenant_id = :t AND d.status = 'RETIRED' AND r.record_id > :last
                ORDER BY r.record_id LIMIT :n
                """)
                .param("t", tenantId)
                .param("last", last)
                .param("n", count)
                .query(RecordRow.class)
                .list();
    }

    private long remaining() {
        return jdbc.sql("SELECT count(*) FROM record r JOIN dek d USING (dek_id) WHERE r.tenant_id = :t AND d.status = 'RETIRED'")
                .param("t", tenantId)
                .query(Long.class)
                .single();
    }
}
