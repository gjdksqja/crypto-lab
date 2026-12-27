package lab.crypto.auth;

import java.sql.Timestamp;
import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.auth.IdTokenVerifier.Verified;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * 로그인과 로그아웃 (DESIGN.md 17.2절). 중계 서버의 신원은 {@link CallerFilter} 가 이미 확인했다.
 * <pre>
 * POST /auth/login   {"id_token": "..."} → 200, 세션 쿠키
 * POST /auth/logout  → 204
 * </pre>
 */
@RestController
@ConditionalOnWebApplication // 재암호화 작업은 웹 서버 없이 같은 앱을 실행한다
public class LoginController {

    private final IdTokenVerifier tokens;
    private final Accounts accounts;
    private final JdbcClient jdbc;
    private final SecurityContextRepository contexts;
    private final AuditLog audit;

    public LoginController(IdTokenVerifier tokens, Accounts accounts, JdbcClient jdbc, SecurityContextRepository contexts,
            AuditLog audit) {
        this.tokens = tokens;
        this.accounts = accounts;
        this.jdbc = jdbc;
        this.contexts = contexts;
        this.audit = audit;
    }

    public record LoginRequest(String idToken) {
    }

    public record LoginResult(String actorId, String tenantId) {
    }

    @PostMapping(CallerFilter.LOGIN)
    public LoginResult login(@RequestHeader(CallerFilter.TENANT) String routeTenant, @RequestBody LoginRequest body,
            HttpServletRequest request, HttpServletResponse response) {
        Actor actor;
        AuditEvent ev = audit.begin("auth.login", null);
        try {
            Verified token = tokens.verify(body.idToken());        // 서명, 발급한 곳, 받을 곳, 유효기간
            ev.actor(Actor.named(token.actorId(), null));
            useOnce(token);
            actor = accounts.byId(token.actorId())
                    .filter(a -> a.tenantId().equals(routeTenant)) // 없는 사용자도 같은 응답이라 가입 여부가 드러나지 않는다
                    .orElseThrow(() -> new LabException(HttpStatus.FORBIDDEN, ReasonCode.ROUTE_TENANT_MISMATCH));
            ev.actor(actor);
            if (accounts.tenantBlocked(actor.tenantId())) {
                throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.TENANT_BLOCKED);
            }
            ev.allow();
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } finally {
            ev.emit(); // 로그인을 기록하지 못하면 여기서 예외가 나고 세션을 만들지 않는다
        }
        startSession(actor, request, response);
        return new LoginResult(actor.actorId(), actor.tenantId());
    }

    @PostMapping("/auth/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor actor, HttpServletRequest request) {
        request.getSession().invalidate(); // 기록에 실패해도 로그아웃은 된다
        audit.begin("auth.logout", actor).allow().emit();
    }

    /** 유효기간 안이라도 같은 결과는 한 번만 받는다. 동시에 와도 기본 키 때문에 한 건만 저장된다. */
    private void useOnce(Verified token) {
        jdbc.sql("DELETE FROM used_login_token WHERE expires_at < now() - interval '1 hour'").update();
        int added = jdbc.sql("INSERT INTO used_login_token (token_id, expires_at) VALUES (:id, :exp) ON CONFLICT DO NOTHING")
                .param("id", token.tokenId())
                .param("exp", Timestamp.from(token.expiresAt()))
                .update();
        if (added == 0) {
            throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.LOGIN_TOKEN_USED);
        }
    }

    /** 세션에는 사용자 ID 만 넣는다. 회사, 역할, 예외 허가는 요청마다 DB 에서 다시 확인한다. */
    private void startSession(Actor actor, HttpServletRequest request, HttpServletResponse response) {
        HttpSession old = request.getSession(false);
        if (old != null) { // 로그인 전부터 있던 세션 번호를 이어 쓰지 않는다
            old.invalidate();
        }
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(actor.actorId(), null, List.of()));
        contexts.saveContext(context, request, response);
    }
}
