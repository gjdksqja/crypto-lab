package lab.crypto.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
import java.util.Map;

import lab.crypto.LabProperties;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.junit.jupiter.api.Test;

/** KMS-01 — 적힌 KMS 로만 보내고, 모르는 KMS 면 거부한다. */
class KmsRegistryTest {

    private static Kms fake(int marker) {
        return new Kms() {
            @Override
            public DataKey generateDataKey(String kekName) {
                return new DataKey(new byte[] {(byte) marker}, "w" + marker, 1);
            }

            @Override
            public byte[] unwrap(String kekName, String wrappedDek) {
                return new byte[] {(byte) marker};
            }

            @Override
            public String seal(String keyName, byte[] secret, byte[] aad) {
                throw new UnsupportedOperationException();
            }

            @Override
            public byte[] open(String keyName, String sealed, byte[] aad) {
                throw new UnsupportedOperationException();
            }
        };
    }

    @Test
    void eachKeyGoesToItsOwnKms() {
        KmsRegistry registry = new KmsRegistry(Map.of("old", fake(1), "new", fake(2)), "new");
        assertArrayEquals(new byte[] {1}, registry.get("old").unwrap("kek", "w"));
        assertArrayEquals(new byte[] {2}, registry.get("new").unwrap("kek", "w"));
        assertEquals("w2", registry.get(registry.newKeyKmsId()).generateDataKey("kek").wrapped());
    }

    @Test
    void unknownKmsIsRejectedWithoutFallback() {
        KmsRegistry registry = new KmsRegistry(Map.of("old", fake(1)), "old");
        LabException e = assertThrows(LabException.class, () -> registry.get("missing"));
        assertEquals(ReasonCode.KMS_NOT_CONFIGURED, e.reasonCode());
    }

    @Test
    void unregisteredNewKeyKmsStopsStartup() {
        assertThrows(IllegalStateException.class, () -> new KmsRegistry(Map.of("old", fake(1)), "missing"));
    }

    @Test
    void unsupportedTypeStopsStartup() {
        assertThrows(IllegalStateException.class, () -> new KmsRegistry(props("aws-kms")));
    }

    @Test
    void tokenIsNotPrinted() {
        assertFalse(props("openbao-transit").toString().contains("secret-marker"));
    }

    static LabProperties props(String type) {
        return new LabProperties("t", Map.of("x", new LabProperties.KmsProps(type, "http://localhost", "secret-marker")),
                "x", 1, Duration.ofHours(1), 32, Duration.ofSeconds(1), Duration.ofSeconds(1), Duration.ofHours(12), 1,
                Duration.ofSeconds(3));
    }
}
