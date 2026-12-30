package lab.crypto.auth;

import java.sql.Timestamp;
import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.auth.IdTokenVerifier.Verified;
import lab.crypto.auth.OtpCredentials.Match;
import lab.crypto.auth.OtpCredentials.Status;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;
import org.springframework.session.web.http.CookieSerializer;
import org.springframework.session.web.http.CookieSerializer.CookieValue;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * 로그인과 로그아웃 (DESIGN.md 17.2절). 중계 서버의 신원은 {@link CallerFilter} 가 이미 확인했다.
 * <pre>
 * POST /auth/login   {"id_token": "..."}                → 200, 대기표. 아직 로그인된 것이 아니다
 * POST /auth/otp     {"ticket": "...", "code": "123456"} → 200, 세션 쿠키
 * POST /auth/logout  → 204
 * </pre>
 *
 * <p>숫자와 대기표의 사용 처리, 세션, 성공 기록은 한 트랜잭션이다. 세션 없는 성공 기록도, 기록 없는 세션도 생기지 않는다 (DESIGN.md 19.7절).
 */
@RestController
@ConditionalOnWebApplication // 재암호화 작업은 웹 서버 없이 같은 앱을 실행한다
public class LoginController {

    private final IdTokenVerifier tokens;
    private final ServiceState service;
    private final Accounts accounts;
    private final LoginTickets tickets;
    private final OtpCredentials otp;
    private final JdbcClient jdbc;
    private final TransactionTemplate tx;
    private final SessionRepository<?> sessions;
    private final CookieSerializer cookies;
    private final AuditLog audit;

    LoginController(IdTokenVerifier tokens, ServiceState service, Accounts accounts, LoginTickets tickets, OtpCredentials otp, JdbcClient jdbc,
            TransactionTemplate tx, SessionRepository<?> sessions, CookieSerializer cookies, AuditLog audit) {
        this.tokens = tokens;
        this.service = service;
        this.accounts = accounts;
        this.tickets = tickets;
        this.otp = otp;
        this.jdbc = jdbc;
        this.tx = tx;
        this.sessions = sessions;
        this.cookies = cookies;
        this.audit = audit;
    }

    public record LoginRequest(String idToken) {
    }

    /** 대기표는 로그인 수단이므로 로그에 찍혀도 드러나지 않게 한다. */
    public record Ticket(String ticket) {
        @Override
        public String toString() {
            return "Ticket[***]";
        }
    }

    public record OtpRequest(String ticket, String code) {
    }

    public record LoginResult(String actorId, String tenantId) {
    }

    /** 1단계의 결과. 거부도 확정해야 하므로(본인확인 결과를 쓴 것으로 남김) 예외로 던지지 않고 돌려준다. */
    private record Outcome(String ticket, LabException denied) {
    }

    /** 1단계: 본인확인 결과를 검사하고 대기표를 준다. */
    @PostMapping(CallerFilter.LOGIN)
    public Ticket login(@RequestHeader(CallerFilter.TENANT) String routeTenant, @RequestBody LoginRequest body) {
        AuditEvent ev = audit.begin("auth.identity", null);
        try {
            Verified token = tokens.verify(body.idToken()); // 서명, 발급한 곳, 받을 곳, 유효기간
            ev.actor(Actor.named(token.actorId(), null));
            service.requireIssuedAfterOpening(token.issuedAt());
            jdbc.sql("DELETE FROM used_login_token WHERE expires_at < now() - interval '1 hour'").update();
            tickets.deleteExpired();
            Outcome done = tx.execute(status -> identify(token, routeTenant, ev));
            if (done.denied() != null) {
                throw done.denied();
            }
            ev.committed();
            return new Ticket(done.ticket());
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } catch (RuntimeException e) {
            ev.notAllowed(); // 확정하다가 실패했을 수 있다
            throw e;
        } finally {
            ev.emit();
        }
    }

    /** 한 트랜잭션에서 실행된다. 예외가 나면 여기서 바꾼 것이 모두 취소되고, 같은 본인확인 결과로 다시 시도할 수 있다. */
    private Outcome identify(Verified token, String routeTenant, AuditEvent ev) {
        useOnce(token);
        Actor actor = accounts.byId(token.actorId())
                .filter(a -> a.tenantId().equals(routeTenant)) // 없는 사용자도 같은 응답이라 가입 여부가 드러나지 않는다
                .orElse(null);
        if (actor == null) {
            return new Outcome(null, new LabException(HttpStatus.FORBIDDEN, ReasonCode.ROUTE_TENANT_MISMATCH));
        }
        ev.actor(actor);
        if (accounts.tenantBlocked(actor.tenantId())) {
            return new Outcome(null, new LabException(HttpStatus.FORBIDDEN, ReasonCode.TENANT_BLOCKED));
        }
        try {
            actor.requireNotDisabled(); // 복구 중인 사람은 신고하고 다시 등록해야 하므로 대기표까지는 준다
        } catch (LabException e) {
            return new Outcome(null, e);
        }
        String ticket = tickets.issue(actor);
        ev.saveAllowed();
        return new Outcome(ticket, null);
    }

    /** 2단계: 대기표와 OTP 숫자를 확인하고 세션을 만든다. */
    @PostMapping(CallerFilter.OTP)
    public LoginResult enter(@RequestHeader(CallerFilter.TENANT) String routeTenant, @RequestBody OtpRequest body,
            HttpServletRequest request, HttpServletResponse response) {
        AuditEvent ev = audit.begin("auth.login", null);
        try {
            Actor actor = tickets.owner(body.ticket(), routeTenant, ev);
            actor.requireActive();
            Match match = otp.check(actor, Status.ACTIVE, body.code(), ev);
            String sessionId = open(actor, body.ticket(), match, request.getRequestedSessionId(), ev);
            ev.committed();
            // 세션이 확정된 뒤에만 쿠키를 보낸다
            cookies.writeCookieValue(new CookieValue(request, response, sessionId));
            return new LoginResult(actor.actorId(), actor.tenantId());
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } catch (RuntimeException e) {
            ev.notAllowed(); // 확정하다가 실패했을 수 있다
            throw e;
        } finally {
            ev.emit();
        }
    }

    /** 계정이 그대로인지 확인한 뒤의 다섯 가지는 함께 확정되거나 함께 취소된다. 취소되면 유효한 동안 같은 대기표와 숫자로 다시 시도할 수 있다. */
    private String open(Actor actor, String ticket, Match match, String oldSession, AuditEvent ev) {
        try {
            return tx.execute(status -> {
                accounts.lockUnchanged(actor);
                otp.use(match);
                tickets.use(ticket);
                String sessionId = startSession(sessions, actor, oldSession); // 이전 세션 삭제, 새 세션 저장
                ev.saveAllowed();
                return sessionId;
            });
        } catch (RuntimeException e) {
            if (!(e instanceof LabException denied && denied.status().is4xxClientError())) {
                otp.forgive(match);
            }
            throw e;
        }
    }

    @PostMapping("/auth/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor actor, HttpServletRequest request) {
        request.getSession().invalidate(); // 기록에 실패해도 로그아웃은 된다
        audit.begin("auth.logout", actor).allow().emit();
    }

    /** 유효기간 안이라도 같은 결과는 한 번만 받는다. 동시에 와도 기본 키 때문에 한 건만 저장된다. */
    private void useOnce(Verified token) {
        int added = jdbc.sql("INSERT INTO used_login_token (token_id, expires_at) VALUES (:id, :exp) ON CONFLICT DO NOTHING")
                .param("id", token.tokenId())
                .param("exp", Timestamp.from(token.expiresAt()))
                .update();
        if (added == 0) {
            throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.LOGIN_TOKEN_USED);
        }
    }

    /**
     * 세션에는 사용자 ID 와 로그인한 때의 세대 번호만 넣는다. 회사, 역할, 예외 허가는 요청마다 DB 에서 다시 확인한다.
     * request.getSession() 으로 만들면 응답을 보낼 때 따로 저장되므로, 저장소에 직접 저장해 트랜잭션에 넣는다.
     */
    private static <S extends Session> String startSession(SessionRepository<S> sessions, Actor actor, String oldSession) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(actor.actorId(), null, List.of()));
        try {
            if (oldSession != null) { // 로그인 전부터 있던 세션 번호를 이어 쓰지 않는다
                sessions.deleteById(oldSession);
            }
            S session = sessions.createSession();
            session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);
            session.setAttribute(CallerFilter.EPOCH_ATTR, actor.epoch());
            sessions.save(session);
            return session.getId();
        } catch (DataAccessException e) {
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.SESSION_UNAVAILABLE);
        }
    }
}
