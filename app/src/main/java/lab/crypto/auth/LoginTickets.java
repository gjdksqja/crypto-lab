package lab.crypto.auth;

import java.security.SecureRandom;
import java.util.Base64;

import lab.crypto.audit.AuditEvent;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** 본인확인을 통과했다는 대기표 (DESIGN.md 19.1절). OTP 를 등록하거나 숫자를 낼 때만 쓰고, 업무 요청에는 쓸 수 없다. */
@Component
class LoginTickets {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final JdbcClient jdbc;
    private final Accounts accounts;
    private final OtpProperties props;

    LoginTickets(JdbcClient jdbc, Accounts accounts, OtpProperties props) {
        this.jdbc = jdbc;
        this.accounts = accounts;
        this.props = props;
    }

    /** 대기표를 만든다. DB 에는 해시만 남으므로 원문은 이때 한 번만 알 수 있다. */
    String issue(Actor actor) {
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String ticket = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        jdbc.sql("INSERT INTO login_ticket (ticket_sha256, actor_id, auth_epoch, expires_at) VALUES (:h, :a, :e, now() + make_interval(secs => :life))")
                .param("h", Accounts.sha256Hex(ticket))
                .param("a", actor.actorId())
                .param("e", actor.epoch())
                .param("life", (double) props.ticketLife().toSeconds())
                .update();
        return ticket;
    }

    private record Owner(String actorId, int authEpoch) {
    }

    /** 대기표의 주인. 본인확인을 통과한 뒤에 바뀌었을 수 있으므로 계정의 세대 번호, 경로의 회사, 긴급 차단을 다시 확인한다. */
    Actor owner(String ticket, String routeTenant, AuditEvent ev) {
        Actor actor = ticket == null ? null : jdbc.sql("SELECT actor_id, auth_epoch FROM login_ticket WHERE ticket_sha256 = :h AND expires_at > now()")
                .param("h", Accounts.sha256Hex(ticket))
                .query(Owner.class)
                .optional().flatMap(o -> accounts.byId(o.actorId()).filter(a -> a.epoch() == o.authEpoch())).orElse(null);
        if (actor == null) {
            throw invalid();
        }
        ev.actor(actor);
        actor.requireNotDisabled();
        if (!actor.tenantId().equals(routeTenant)) {
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.ROUTE_TENANT_MISMATCH);
        }
        if (accounts.tenantBlocked(actor.tenantId())) {
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.TENANT_BLOCKED);
        }
        return actor;
    }

    /** 대기표를 쓴다. 동시에 와도 한 번만 성공한다. */
    void use(String ticket) {
        if (jdbc.sql("DELETE FROM login_ticket WHERE ticket_sha256 = :h").param("h", Accounts.sha256Hex(ticket)).update() == 0) {
            throw invalid();
        }
    }

    void deleteExpired() {
        jdbc.sql("DELETE FROM login_ticket WHERE expires_at < now() - interval '1 hour'").update();
    }

    private static LabException invalid() {
        return new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.LOGIN_TICKET_INVALID);
    }
}
