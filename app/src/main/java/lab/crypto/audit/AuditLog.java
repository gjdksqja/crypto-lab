package lab.crypto.audit;

import java.sql.Types;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.sql.DataSource;

import lab.crypto.LabProperties;
import lab.crypto.auth.Actor;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * 감사 이벤트를 DB 의 audit_event 표에 저장하고(원본), 같은 내용을 JSON Lines 로도 출력한다(사본, logger "AUDIT" → stdout).
 * 조회: python scripts/lab.py audit
 *
 * <p>앱 계정은 이 표에 추가만 할 수 있다. DB 관리자가 고치는 것까지 막지는 못한다.
 */
@Component
public class AuditLog {

    private static final Logger AUDIT = LoggerFactory.getLogger("AUDIT");
    private static final Logger log = LoggerFactory.getLogger(AuditLog.class);
    /** 표에 칸이 따로 있는 항목. 나머지는 detail 에 넣는다. */
    private static final List<String> COLUMNS = List.of("event_id", "timestamp", "request_id", "instance_id", "actor_id",
            "actor_type", "tenant_id", "action", "target_tenant_id", "target_id", "doc_no", "result", "reason_code");

    private final String instanceId;
    private final JdbcClient jdbc;

    public AuditLog(LabProperties props, DataSource dataSource) {
        this.instanceId = props.instanceId();
        JdbcTemplate template = new JdbcTemplate(dataSource); // 다른 SQL 과 달리 기다리는 시간에 한도를 둔다
        template.setQueryTimeout((int) props.auditTimeout().toSeconds());
        this.jdbc = JdbcClient.create(template);
    }

    public AuditEvent begin(String action, Actor actor) {
        return new AuditEvent(this, instanceId, action, actor);
    }

    /** 사용자 요청이 아닌 내부 작업의 기록. */
    public AuditEvent beginSystem(String action, String jobName, String tenantId) {
        return new AuditEvent(this, instanceId, action, Actor.named(jobName, tenantId)).system();
    }

    /** 진행 중인 트랜잭션이 있으면 거기에 들어가고, 없으면 바로 확정된다. */
    void save(Map<String, Object> fields) {
        Map<String, Object> detail = new LinkedHashMap<>(fields);
        detail.keySet().removeAll(COLUMNS);
        try {
            JdbcClient.StatementSpec sql = jdbc.sql("""
                    INSERT INTO audit_event (event_id, at, request_id, instance_id, actor_id, actor_type, tenant_id, action,
                        target_tenant_id, target_id, doc_no, result, reason_code, detail)
                    VALUES (CAST(:event_id AS uuid), CAST(:timestamp AS timestamptz), CAST(:request_id AS uuid), :instance_id,
                        :actor_id, :actor_type, :tenant_id, :action, :target_tenant_id, :target_id, :doc_no, :result,
                        :reason_code, CAST(:detail AS jsonb))
                    """);
            for (String column : COLUMNS) {
                sql = sql.param(column, fields.get(column), Types.VARCHAR);
            }
            sql.param("detail", toJson(detail), Types.VARCHAR).update();
        } catch (DataAccessException e) {
            log.error("audit save failed: event_id={} cause={}", fields.get("event_id"), e.getClass().getSimpleName());
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.AUDIT_UNAVAILABLE);
        }
    }

    void print(Map<String, Object> fields) {
        AUDIT.info(toJson(fields));
    }

    // ---- 의존성 없는 최소 JSON 직렬화 (문자열, 숫자, 불리언, null, 문자열 목록)

    static String toJson(Map<String, Object> fields) {
        StringBuilder sb = new StringBuilder(256).append('{');
        Iterator<Map.Entry<String, Object>> it = fields.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Object> e = it.next();
            quote(sb, e.getKey()).append(':');
            value(sb, e.getValue());
            if (it.hasNext()) {
                sb.append(',');
            }
        }
        return sb.append('}').toString();
    }

    private static void value(StringBuilder sb, Object v) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof Number || v instanceof Boolean) {
            sb.append(v);
        } else if (v instanceof Collection<?> c) {
            sb.append('[');
            Iterator<?> it = c.iterator();
            while (it.hasNext()) {
                value(sb, it.next());
                if (it.hasNext()) {
                    sb.append(',');
                }
            }
            sb.append(']');
        } else {
            quote(sb, v.toString());
        }
    }

    private static StringBuilder quote(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        return sb.append('"');
    }
}
