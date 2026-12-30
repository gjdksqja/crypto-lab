package lab.relay;

import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.net.http.HttpTimeoutException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

/**
 * 중계 서버 (DESIGN.md 17절). /route-T1/api/... 로 받은 요청을 앱의 /api/... 로 전달한다.
 *
 * <p>권한은 판단하지 않는다. 자기 신원(X-Lab-Relay-Key)과 경로의 회사(X-Lab-Tenant)를 붙일 뿐이고, 사용자와 권한은 앱이 확인한다.
 * 사용자가 보낸 헤더는 아래에 적은 것만 전달한다. 나머지는 버리므로 위 두 헤더를 흉내 낼 수 없다.
 */
@RestController
public class RelayController {

    private static final Logger log = LoggerFactory.getLogger(RelayController.class);
    private static final String SESSION_COOKIE = "LAB_SESSION";
    /** 전달하는 경로. 점, %, // 가 들어간 주소는 맞지 않으므로 다른 주소로 바뀌어 해석될 여지가 없다. */
    private static final Pattern PATH = Pattern.compile("/(auth/(login|logout|recovery|otp|otp/enroll|otp/confirm)|api(/[A-Za-z0-9_-]+)+)");
    private static final List<String> RESPONSE_HEADERS = List.of("Content-Type", "Set-Cookie", "Cache-Control", "X-Request-Id");

    private final RelayProperties props;
    private final HttpClient http;
    private final AtomicInteger turn = new AtomicInteger();

    public RelayController(RelayProperties props) {
        this.props = props;
        this.http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(props.connectTimeout()).build();
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP");
    }

    @RequestMapping(path = "/{route}/**", method = {RequestMethod.GET, RequestMethod.POST, RequestMethod.PATCH})
    public ResponseEntity<byte[]> forward(@PathVariable String route, HttpServletRequest request)
            throws IOException, InterruptedException {
        String tenant = props.routes().get(route);
        String path = request.getRequestURI().substring(Math.min(route.length() + 1, request.getRequestURI().length()));
        if (tenant == null || !PATH.matcher(path).matches() || request.getQueryString() != null) {
            return refuse(HttpStatus.NOT_FOUND, "ROUTE_NOT_FOUND");
        }
        byte[] body = request.getInputStream().readNBytes(props.maxBodyBytes() + 1);
        if (body.length > props.maxBodyBytes()) {
            return refuse(HttpStatus.CONTENT_TOO_LARGE, "BODY_TOO_LARGE");
        }
        int first = Math.floorMod(turn.getAndIncrement(), props.upstreams().size());
        for (int i = 0; i < props.upstreams().size(); i++) {
            URI upstream = props.upstreams().get((first + i) % props.upstreams().size());
            try {
                HttpResponse<byte[]> response = http.send(build(upstream, path, tenant, request, body), BodyHandlers.ofByteArray());
                log.info("relayed route={} tenant={} upstream={} method={} status={} request_id={}", route, tenant,
                        upstream.getHost(), request.getMethod(), response.statusCode(),
                        response.headers().firstValue("X-Request-Id").orElse("-"));
                ResponseEntity.BodyBuilder out = ResponseEntity.status(response.statusCode());
                RESPONSE_HEADERS.forEach(h -> response.headers().allValues(h).forEach(v -> out.header(h, v)));
                return out.body(response.body());
            } catch (ConnectException | HttpConnectTimeoutException e) { // 아직 보내지 못했으므로 다른 서버로 보내도 두 번 처리되지 않는다
                log.warn("upstream not reachable: {}", upstream.getHost());
            } catch (IOException e) {
                log.warn("upstream failed: {} cause={}", upstream.getHost(), e.getClass().getSimpleName());
                // 앱이 꺼지는 순간 등에 연결이 끊기면 처리됐는지 알 수 없다. 조회는 두 번 실행돼도 바뀌는 것이 없어 다른 서버로 보내고,
                // 저장이나 로그인은 두 번 처리될 수 있어 보내지 않는다. 응답이 늦은 것(시간 초과)도 다시 보내지 않는다
                if (!request.getMethod().equals("GET") || e instanceof HttpTimeoutException) {
                    break;
                }
            }
        }
        return refuse(HttpStatus.BAD_GATEWAY, "UPSTREAM_UNAVAILABLE");
    }

    private HttpRequest build(URI upstream, String path, String tenant, HttpServletRequest request, byte[] body) {
        HttpRequest.Builder out = HttpRequest.newBuilder(upstream.resolve(path)).timeout(props.readTimeout())
                .method(request.getMethod(), body.length == 0 ? BodyPublishers.noBody() : BodyPublishers.ofByteArray(body))
                .header("X-Lab-Relay-Key", props.key())
                .header("X-Lab-Tenant", tenant);
        if (request.getContentType() != null) {
            out.header("Content-Type", request.getContentType());
        }
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if (SESSION_COOKIE.equals(cookie.getName())) {
                    out.header("Cookie", SESSION_COOKIE + "=" + cookie.getValue());
                }
            }
        }
        return out.build();
    }

    private static ResponseEntity<byte[]> refuse(HttpStatus status, String reason) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON)
                .body(("{\"reason_code\":\"" + reason + "\"}").getBytes());
    }
}
