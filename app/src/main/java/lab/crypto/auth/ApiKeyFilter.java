package lab.crypto.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Optional;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 호출자 인증 (DESIGN.md D4, 결정: B. 사용자별 정적 API 키).
 *
 * <p>Authorization: Bearer &lt;api_key&gt; → SHA-256 해시로 app_user 를 찾는다. DB 에는 해시만 있다.
 * 이 필터는 "누구인가"만 확인한다. "이 레코드에 접근해도 되는가"(인가)는 RecordService 가 확인한다.
 *
 * <p>한계: 키 만료·회전 없음, 실서비스 인증 수준 아님.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class ApiKeyFilter extends OncePerRequestFilter {

    public static final String ACTOR_ATTR = "lab.actor";

    private final JdbcClient jdbc;
    private final AuditLog audit;

    public ApiKeyFilter(JdbcClient jdbc, AuditLog audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    /** 인증 없이 열어 둘 주소만 적는다. 새 API 를 추가하고 등록을 잊어도 인증이 필요한 상태로 남는다. */
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return request.getRequestURI().equals("/api/health");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Optional<Actor> actor = authenticate(request.getHeader("Authorization"));
        if (actor.isEmpty()) {
            AuditEvent ev = audit.begin("auth.api_key", null).target(request.getRequestURI());
            ev.fail(new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.UNAUTHENTICATED)).emit();
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
            response.setContentType("application/json");
            response.getWriter().write("{\"reason_code\":\"" + ReasonCode.UNAUTHENTICATED
                    + "\",\"request_id\":\"" + MDC.get(RequestIdFilter.MDC_KEY) + "\"}");
            return;
        }
        request.setAttribute(ACTOR_ATTR, actor.get());
        chain.doFilter(request, response);
    }

    private Optional<Actor> authenticate(String header) {
        if (header == null || !header.startsWith("Bearer ") || header.length() < 20) {
            return Optional.empty();
        }
        String digest = sha256Hex(header.substring("Bearer ".length()).trim());
        return jdbc.sql("SELECT actor_id, tenant_id FROM app_user WHERE api_key_sha256 = :h")
                .param("h", digest)
                .query(Actor.class)
                .optional();
    }

    static String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
