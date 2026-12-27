package lab.relay;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** application.properties 의 relay.* 설정. 비밀 키는 로그에 남기지 않는다. */
@ConfigurationProperties("relay")
public record RelayProperties(
        Map<String, String> routes,
        List<URI> upstreams,
        String key,
        Duration connectTimeout,
        Duration readTimeout,
        int maxBodyBytes) {

    public RelayProperties {
        if (key == null || key.length() < 32) {
            throw new IllegalArgumentException("relay.key 가 없습니다. python scripts/lab.py bootstrap 을 실행하세요");
        }
    }

    @Override
    public String toString() {
        return "RelayProperties[routes=" + routes + ", upstreams=" + upstreams + ", key=***]";
    }
}
