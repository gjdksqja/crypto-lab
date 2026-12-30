package lab.crypto.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.List;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 누가 보낸 요청인지 확인한다. Spring Security 필터 체인 안에서 실행된다 ({@link SecurityConfig}).
 * <ul>
 *   <li>중계 서버를 거친 요청: 중계 서버의 신원 → 세션 → 경로의 회사와 사용자의 소속. API 키는 받지 않는다.</li>
 *   <li>직접 온 요청: API 키만 받는다. 세션 쿠키가 있어도 쓰지 않는다.</li>
 * </ul>
 * 이 필터는 "누구인가"만 확인한다. 역할별로 쓸 수 있는 주소는 SecurityConfig 가, "이 문서를 봐도 되는가"는 RecordService 가 확인한다.
 */
public class CallerFilter extends OncePerRequestFilter {

    public static final String ACTOR_ATTR = "lab.actor";
    /** 세션에 넣는 값: 로그인한 때의 계정 세대 번호. */
    static final String EPOCH_ATTR = "lab.auth_epoch";
    /** OTP 까지 통과한 로그인에만 주는 권한. API 키로 온 요청에는 없다. */
    static final String LOGGED_IN = "LOGGED_IN";
    static final String RELAY_KEY = "X-Lab-Relay-Key";
    static final String TENANT = "X-Lab-Tenant"; // 중계 서버의 신원을 확인한 뒤에만 읽는다
    static final String LOGIN = "/auth/login";
    static final String OTP = "/auth/otp";
    static final String RECOVERY = "/auth/recovery";
    static final String OTP_ENROLL = "/auth/otp/enroll";
    static final String OTP_CONFIRM = "/auth/otp/confirm";
    /** 아직 세션이 없는 요청. 중계 서버의 신원만 여기서 확인하고, 본인확인 결과나 대기표는 컨트롤러가 확인한다. */
    static final String[] BEFORE_SESSION = {LOGIN, OTP, OTP_ENROLL, OTP_CONFIRM, RECOVERY};

    private final ServiceState service;
    private final Accounts accounts;
    private final LoginProperties props;
    private final AuditLog audit;

    CallerFilter(ServiceState service, Accounts accounts, LoginProperties props, AuditLog audit) {
        this.service = service;
        this.accounts = accounts;
        this.props = props;
        this.audit = audit;
    }

    /** 확인 없이 열어 둘 주소만 적는다. 새 API 를 추가하고 등록을 잊어도 인증이 필요한 상태로 남는다. */
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return request.getRequestURI().equals("/api/health");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        boolean relayed = request.getHeader(RELAY_KEY) != null || request.getRequestURI().startsWith("/auth/");
        AuditEvent ev = audit.begin(relayed ? "auth.relay" : "auth.api_key", null).target(request.getRequestURI());
        try {
            service.requireOpen(); // 신원을 확인하기도 전에 막는다. 복원 직후에는 신원 정보부터 믿을 수 없다
            Actor actor = relayed ? viaRelay(request, ev) : accounts.byApiKey(request.getHeader("Authorization"))
                    .orElseThrow(CallerFilter::unauthenticated);
            if (actor != null) {
                ev.actor(actor);
                actor.requireActive();
                authenticate(actor, relayed);
                request.setAttribute(ACTOR_ATTR, actor);
            }
        } catch (LabException e) {
            SecurityContextHolder.clearContext();
            ev.fail(e).emit();
            writeError(response, e);
            return;
        }
        chain.doFilter(request, response);
    }

    /** 로그인하는 중이면 아직 사용자가 없으므로 null. 그 뒤의 확인은 LoginController 와 OtpEnrollController 가 한다. */
    private Actor viaRelay(HttpServletRequest request, AuditEvent ev) {
        String tenant = request.getHeader(TENANT);
        if (!relayKeyMatches(request.getHeader(RELAY_KEY)) || tenant == null) {
            throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.UNTRUSTED_RELAY);
        }
        MDC.put(RequestIdFilter.VIA_KEY, "relay:" + tenant);
        ev.via();
        if (List.of(BEFORE_SESSION).contains(request.getRequestURI())) {
            SecurityContextHolder.clearContext();
            return null;
        }
        Authentication login = SecurityContextHolder.getContext().getAuthentication(); // 세션에서 읽은 로그인 정보
        HttpSession session = request.getSession(false);
        if (login == null || session == null) {
            throw unauthenticated();
        }
        // 미사용 만료는 Spring Session 이 확인한다. 최대 유지 시간은 계속 써도 늘어나지 않는다
        if (Instant.ofEpochMilli(session.getCreationTime()).plus(props.maxSessionAge()).isBefore(Instant.now())) {
            session.invalidate();
            throw unauthenticated();
        }
        Actor actor = accounts.byId(login.getName()).orElseThrow(CallerFilter::unauthenticated);
        ev.actor(actor);
        // 분실 신고 뒤에는 세션이 남아 있어도 받지 않는다. 신고와 동시에 만들어진 세션과 백업에서 되살아난 세션도 여기서 막힌다
        if (!Integer.valueOf(actor.epoch()).equals(session.getAttribute(EPOCH_ATTR))) {
            throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.SESSION_REVOKED);
        }
        if (!actor.tenantId().equals(tenant)) {
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.ROUTE_TENANT_MISMATCH);
        }
        return actor;
    }

    private boolean relayKeyMatches(String key) {
        String expected = props.relayKeySha256();
        return key != null && expected != null && !expected.isBlank() && MessageDigest.isEqual(
                Accounts.sha256Hex(key).getBytes(StandardCharsets.US_ASCII), expected.getBytes(StandardCharsets.US_ASCII));
    }

    /** 이 요청에만 쓰는 로그인 정보. 세션에 저장하는 것은 LoginController 뿐이다. */
    private static void authenticate(Actor actor, boolean loggedIn) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(actor.actorId(), null,
                AuthorityUtils.createAuthorityList(loggedIn ? new String[] {"ROLE_" + actor.role(), LOGGED_IN} : new String[] {"ROLE_" + actor.role()})));
        SecurityContextHolder.setContext(context);
    }

    static LabException unauthenticated() {
        return new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.UNAUTHENTICATED);
    }

    static void writeError(HttpServletResponse response, LabException e) throws IOException {
        response.setStatus(e.status().value());
        response.setContentType("application/json");
        response.getWriter().write("{\"reason_code\":\"" + e.reasonCode()
                + "\",\"request_id\":\"" + MDC.get(RequestIdFilter.MDC_KEY) + "\"}");
    }
}
