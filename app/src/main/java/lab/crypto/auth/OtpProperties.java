package lab.crypto.auth;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** OTP 설정 (lab.otp.*). */
@ConfigurationProperties("lab.otp")
public record OtpProperties(
        String kekName,
        Duration ticketLife,
        Duration pendingLife,
        int maxFailures,
        Duration lockTime) {
}
