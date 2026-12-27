package lab.crypto.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.OptionalLong;

import javax.crypto.spec.SecretKeySpec;

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** O01 — 숫자 계산이 표준(RFC 6238 부록 B, SHA-1)의 시험값과 같은가. 비밀 값은 표준 문서에 공개된 시험용 값이다. */
class TotpTest {

    private static final byte[] SECRET = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @ParameterizedTest
    @CsvSource({"59, 94287082", "1111111109, 07081804", "1111111111, 14050471", "1234567890, 89005924",
            "2000000000, 69279037", "20000000000, 65353130"})
    void matchesTheStandard(long epochSecond, String eightDigits) throws Exception {
        Instant at = Instant.ofEpochSecond(epochSecond);
        var standard = new TimeBasedOneTimePasswordGenerator(Duration.ofSeconds(30), 8);
        assertEquals(eightDigits, standard.generateOneTimePasswordString(new SecretKeySpec(SECRET, "HmacSHA1"), at, Locale.ROOT));
        // 우리가 쓰는 6자리는 같은 값의 뒤 6자리다
        assertEquals(eightDigits.substring(2), Totp.codeAt(SECRET, at));
        assertEquals(OptionalLong.of(epochSecond / 30), Totp.matchingStep(SECRET, eightDigits.substring(2), at));
    }

    /** O02 — 구간이 바뀌는 순간(120초) 앞뒤 1밀리초에서, 받는 숫자가 정확히 한 칸 옮겨지는가. */
    @ParameterizedTest
    @CsvSource({"119999, 2, 4", "120000, 3, 5", "149999, 3, 5", "150000, 4, 6"})
    void acceptedStepsMoveByOneAtTheBoundary(long epochMilli, long first, long last) {
        for (long step = 0; step <= 8; step++) {
            String code = Totp.codeAt(SECRET, Instant.ofEpochSecond(step * 30));
            OptionalLong expected = step >= first && step <= last ? OptionalLong.of(step) : OptionalLong.empty();
            assertEquals(expected, Totp.matchingStep(SECRET, code, Instant.ofEpochMilli(epochMilli)), "step " + step);
        }
    }

    @Test
    void wrongCodeMatchesNothing() {
        assertEquals(OptionalLong.empty(), Totp.matchingStep(SECRET, "000000", Instant.ofEpochSecond(59)));
    }
}
