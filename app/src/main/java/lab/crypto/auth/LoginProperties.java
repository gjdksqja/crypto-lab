package lab.crypto.auth;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** 로그인 설정 (lab.login.*). 비밀 값은 없다: 중계 서버 키는 해시, 본인확인 기관 키는 공개 키만 가진다. */
@ConfigurationProperties("lab.login")
public record LoginProperties(
        String relayKeySha256,
        String issuer,
        String audience,
        String publicKey,
        Duration maxTokenLife,
        Duration maxSessionAge) {
}
