package lab.crypto.auth;

import java.sql.Timestamp;
import java.time.Instant;

import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * 서비스를 열어도 되는가 (DESIGN.md 22.2절). 백업을 복원한 직후에는 끊은 권한이 되살아나 있으므로, 정리가 끝날 때까지 모두 막는다.
 * 앱은 조회만 할 수 있어 스스로 열지 못한다. 캐시하지 않는다.
 */
@Component
class ServiceState {

    private record Row(boolean hold, Timestamp openedAt) {
    }

    private final JdbcClient jdbc;

    ServiceState(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** 표에 줄이 없어도 막힌 것으로 본다. */
    void requireOpen() {
        if (row().hold()) {
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.SERVICE_HOLD);
        }
    }

    /** 다시 열기 전에 발급된 본인확인 결과는 받지 않는다. 백업 뒤에 이미 썼더라도 복원한 DB 에는 쓴 기록이 없기 때문이다. */
    void requireIssuedAfterOpening(Instant issuedAt) {
        Timestamp openedAt = row().openedAt();
        if (openedAt != null && (issuedAt == null || issuedAt.isBefore(openedAt.toInstant()))) {
            throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.LOGIN_TOKEN_EXPIRED);
        }
    }

    private Row row() {
        return jdbc.sql("SELECT hold, opened_at FROM service_state").query(Row.class).optional().orElse(new Row(true, null));
    }
}
