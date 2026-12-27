package lab.relay;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

/** 요청을 받은 앱이 응답 없이 연결을 끊었을 때: 조회만 다른 서버로 다시 보낸다. */
class RelayRetryTest {

    private final AtomicInteger brokenCalls = new AtomicInteger();
    private final AtomicInteger healthyCalls = new AtomicInteger();
    private HttpServer broken;
    private HttpServer healthy;

    @BeforeEach
    void start() throws Exception {
        broken = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        broken.createContext("/", exchange -> {
            brokenCalls.incrementAndGet();
            exchange.close(); // 응답 없이 끊는다
        });
        healthy = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        healthy.createContext("/", exchange -> {
            healthyCalls.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        broken.start();
        healthy.start();
    }

    @AfterEach
    void stop() {
        broken.stop(0);
        healthy.stop(0);
    }

    @Test
    void readIsSentToTheOtherServer() throws Exception {
        assertEquals(200, send("GET", "/api/records/1"));
        assertEquals(1, healthyCalls.get());
    }

    @Test
    void writesAndLoginAreNeverSentTwice() throws Exception {
        for (String[] r : new String[][] {{"POST", "/api/records"}, {"PATCH", "/api/settings"}, {"POST", "/auth/login"}}) {
            brokenCalls.set(0);
            assertEquals(502, send(r[0], r[1]));
            assertEquals(1, brokenCalls.get());
            assertEquals(0, healthyCalls.get());
        }
    }

    /** 새로 만든 중계 서버는 첫 요청을 목록의 첫 서버(연결을 끊는 쪽)로 보낸다. */
    private int send(String method, String path) throws Exception {
        RelayController relay = new RelayController(new RelayProperties(Map.of("route-T1", "tenant-a"),
                List.of(uri(broken), uri(healthy)), "x".repeat(32), Duration.ofSeconds(2), Duration.ofSeconds(5), 1024));
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/route-T1" + path);
        request.setContent("{}".getBytes());
        return relay.forward("route-T1", request).getStatusCode().value();
    }

    private static URI uri(HttpServer server) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }
}
