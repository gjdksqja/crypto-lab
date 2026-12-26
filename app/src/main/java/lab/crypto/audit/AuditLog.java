package lab.crypto.audit;

import java.util.Collection;
import java.util.Iterator;
import java.util.Map;

import lab.crypto.LabProperties;
import lab.crypto.auth.Actor;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * 감사 이벤트를 JSON Lines 로 출력한다 (logger "AUDIT" → stdout, logback-spring.xml 참고).
 * 확인: docker compose logs app-a | Select-String '"action"'
 *
 * <p>1회차 한계: stdout 은 위변조 방지 저장소가 아니고, 로그 출력 실패 시에도 요청을 막지 않는다 (4회차 과제).
 */
@Component
public class AuditLog {

    private static final Logger AUDIT = LoggerFactory.getLogger("AUDIT");

    private final String instanceId;

    public AuditLog(LabProperties props) {
        this.instanceId = props.instanceId();
    }

    public AuditEvent begin(String action, Actor actor) {
        return new AuditEvent(this, instanceId, action, actor);
    }

    /** 사용자 요청이 아닌 내부 작업의 기록. */
    public AuditEvent beginSystem(String action, String jobName, String tenantId) {
        return new AuditEvent(this, instanceId, action, new Actor(jobName, tenantId)).system();
    }

    void write(Map<String, Object> fields) {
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
