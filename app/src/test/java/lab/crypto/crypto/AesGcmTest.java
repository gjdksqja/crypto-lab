package lab.crypto.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.UUID;

import javax.crypto.AEADBadTagException;

import org.junit.jupiter.api.Test;

/** 암호 핵심 단위 테스트 — OpenBao, DB 없이 실행 (Docker 빌드 단계에서 자동 실행). */
class AesGcmTest {

    private final byte[] key = new byte[32];
    private final UUID recordId = UUID.randomUUID();
    private final UUID dekId = UUID.randomUUID();

    AesGcmTest() {
        new SecureRandom().nextBytes(key);
    }

    private byte[] aad(String tenant, UUID record) {
        return Aad.build(1, tenant, "record", "contact", record, dekId);
    }

    @Test
    void roundTrip() throws Exception {
        byte[] nonce = AesGcm.newNonce();
        byte[] ct = AesGcm.encrypt(key, nonce, "hello".getBytes(StandardCharsets.UTF_8), aad("tenant-a", recordId));
        assertThat(ct).hasSize(5 + 16); // 암호문 + 16바이트 tag
        byte[] pt = AesGcm.decrypt(key, nonce, ct, aad("tenant-a", recordId));
        assertThat(new String(pt, StandardCharsets.UTF_8)).isEqualTo("hello");
    }

    @Test
    void tamperedCiphertextIsRejected() throws Exception {
        byte[] nonce = AesGcm.newNonce();
        byte[] ct = AesGcm.encrypt(key, nonce, "hello".getBytes(StandardCharsets.UTF_8), aad("tenant-a", recordId));
        ct[0] ^= 0x01;
        assertThatThrownBy(() -> AesGcm.decrypt(key, nonce, ct, aad("tenant-a", recordId)))
                .isInstanceOf(AEADBadTagException.class);
    }

    @Test
    void differentRecordAadIsRejected() throws Exception {
        byte[] nonce = AesGcm.newNonce();
        byte[] ct = AesGcm.encrypt(key, nonce, "hello".getBytes(StandardCharsets.UTF_8), aad("tenant-a", recordId));
        assertThatThrownBy(() -> AesGcm.decrypt(key, nonce, ct, aad("tenant-a", UUID.randomUUID())))
                .isInstanceOf(AEADBadTagException.class);
        assertThatThrownBy(() -> AesGcm.decrypt(key, nonce, ct, aad("tenant-b", recordId)))
                .isInstanceOf(AEADBadTagException.class);
    }

    @Test
    void aadIsUnambiguous() {
        UUID r = UUID.randomUUID();
        byte[] a = Aad.build(1, "ab", "c", "f", r, dekId);
        byte[] b = Aad.build(1, "a", "bc", "f", r, dekId);
        assertThat(a).isNotEqualTo(b);
    }

    @Test
    void noncesAreFresh() {
        assertThat(AesGcm.newNonce()).hasSize(12).isNotEqualTo(AesGcm.newNonce());
    }
}
