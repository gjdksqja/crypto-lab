package lab.crypto.setting;

import java.util.Map;
import java.util.TreeMap;

import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.auth.Accounts;
import lab.crypto.auth.Actor;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 회사 설정 조회와 한 칸 수정.
 *
 * <p>설정 JSON 을 읽어서 고친 뒤 통째로 저장하지 않는다. 그러면 이 앱이 모르는 칸이 사라진다. SQL 에서 그 칸만 바꾼다.
 */
@Service
public class SettingService {

    /** 이 앱이 아는 칸. 이 밖의 칸은 응답에 넣지 않는다. */
    private static final String KNOWN = "'print_limit', 'retention_days'";
    /** 바꿀 수 있는 칸과 허용 범위. */
    private static final Map<String, Range> EDITABLE = Map.of("print_limit", new Range(0, 10_000));

    private record Range(int min, int max) {
    }

    private final JdbcClient jdbc;
    private final TransactionTemplate tx;
    private final Accounts accounts;
    private final AuditLog audit;

    public SettingService(JdbcClient jdbc, TransactionTemplate tx, Accounts accounts, AuditLog audit) {
        this.jdbc = jdbc;
        this.tx = tx;
        this.accounts = accounts;
        this.audit = audit;
    }

    public record Settings(String tenantId, int version, Map<String, Integer> settings) {
    }

    private record Row(String name, Integer value, int version) {
    }

    public Settings read(String tenantId) {
        Map<String, Integer> known = new TreeMap<>();
        int[] version = new int[1];
        jdbc.sql("""
                SELECT e.key AS name, CAST(e.value AS int) AS value, s.version
                FROM tenant_setting s, jsonb_each_text(s.settings) e
                WHERE s.tenant_id = :t AND e.key IN (%s)
                """.formatted(KNOWN))
                .param("t", tenantId)
                .query(Row.class)
                .list()
                .forEach(r -> {
                    known.put(r.name(), r.value());
                    version[0] = r.version();
                });
        return new Settings(tenantId, version[0], known);
    }

    /** expectedVersion 은 읽을 때 받은 버전. 그사이 누가 바꿨으면 409 이고 아무것도 바뀌지 않는다. */
    public Settings change(Actor actor, int expectedVersion, String field, Object value) {
        AuditEvent ev = audit.begin("setting.change", actor).target(field);
        try {
            Range range = EDITABLE.get(field);
            if (range == null) {
                throw new LabException(HttpStatus.BAD_REQUEST, ReasonCode.SETTING_NOT_EDITABLE);
            }
            if (!(value instanceof Integer number) || number < range.min() || number > range.max()) {
                throw LabException.badRequest();
            }
            if (accounts.tenantBlocked(actor.tenantId())) {
                throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.TENANT_BLOCKED);
            }
            update(actor, expectedVersion, field, number, ev);
            return read(actor.tenantId());
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit();
        }
    }

    /** 설정 변경과 감사 기록을 한 트랜잭션으로 저장한다. */
    private void update(Actor actor, int expectedVersion, String field, int value, AuditEvent ev) {
        try {
            tx.executeWithoutResult(status -> {
                // 버전이 같은 행의 값은 바뀌지 않으므로, 여기서 읽은 값이 아래에서 바꾸는 값의 바로 이전 값이다
                String before = jdbc.sql("SELECT settings ->> :f FROM tenant_setting WHERE tenant_id = :t AND version = :v")
                        .param("f", field).param("t", actor.tenantId()).param("v", expectedVersion)
                        .query(String.class).optional().orElseThrow(SettingService::changed);
                int updated = jdbc.sql("""
                        UPDATE tenant_setting
                        SET settings = jsonb_set(settings, ARRAY[:f], to_jsonb(CAST(:n AS int))),
                            version = version + 1, updated_by = :by, updated_at = now()
                        WHERE tenant_id = :t AND version = :v
                        """)
                        .param("f", field).param("n", value).param("by", actor.actorId())
                        .param("t", actor.tenantId()).param("v", expectedVersion)
                        .update();
                if (updated == 0) { // 위에서 읽은 직후 다른 사람이 먼저 바꿨다
                    throw changed();
                }
                ev.change(before, value, expectedVersion + 1).saveAllowed();
            });
            ev.committed();
        } catch (RuntimeException e) {
            ev.notAllowed();
            throw e;
        }
    }

    private static LabException changed() {
        return new LabException(HttpStatus.CONFLICT, ReasonCode.SETTING_CHANGED);
    }
}
