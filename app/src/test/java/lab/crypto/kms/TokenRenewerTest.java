package lab.crypto.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;

import lab.crypto.web.LabException;

import org.junit.jupiter.api.Test;

/** TOK-01 (단위) — 정한 간격마다 연장하고, 실패하면 간격을 기다리지 않고 다음 확인 때 다시 한다. */
class TokenRenewerTest {

    private long now = 1_000;
    private int calls;
    private boolean down;

    private final Kms kms = new Kms() {
        @Override
        public DataKey generateDataKey(String kekName) {
            throw new UnsupportedOperationException();
        }

        @Override
        public byte[] unwrap(String kekName, String wrappedDek) {
            throw new UnsupportedOperationException();
        }

        @Override
        public String seal(String keyName, byte[] secret, byte[] aad) {
            throw new UnsupportedOperationException();
        }

        @Override
        public byte[] open(String keyName, String sealed, byte[] aad) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<Duration> renewToken() {
            calls++;
            if (down) {
                throw LabException.kmsUnavailable();
            }
            return Optional.of(Duration.ofDays(30));
        }
    };
    private final TokenRenewer renewer = new TokenRenewer(new KmsRegistry(Map.of("x", kms), "x"),
            KmsRegistryTest.props("openbao-transit"), () -> now);

    @Test
    void renewsAtStartAndThenOncePerInterval() {
        renewer.renewIfDue();
        renewer.renewIfDue();
        assertEquals(1, calls);
        now += Duration.ofHours(12).toNanos() - 1;
        renewer.renewIfDue();
        assertEquals(1, calls);
        now += 1;
        renewer.renewIfDue();
        assertEquals(2, calls);
    }

    @Test
    void retriesAtNextCheckAfterFailure() {
        down = true;
        renewer.renewIfDue();
        renewer.renewIfDue();
        assertEquals(2, calls);
        down = false;
        renewer.renewIfDue();
        renewer.renewIfDue();
        assertEquals(3, calls);
    }
}
