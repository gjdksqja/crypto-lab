package lab.crypto.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.UUID;
import java.util.stream.Stream;

import javax.crypto.AEADBadTagException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** K03: 키와 nonce 와 암호문이 모두 맞아도 AAD 가 다르면 복호화가 실패하는지 확인한다. */
class AadBindingTest {

    private static final UUID RECORD_1 = UUID.randomUUID();
    private static final UUID RECORD_2 = UUID.randomUUID();
    private static final UUID DEK_1 = UUID.randomUUID();
    private static final byte[] BODY = "본문".getBytes(StandardCharsets.UTF_8);

    private final byte[] key = new byte[32];
    private final byte[] nonce = AesGcm.newNonce();

    AadBindingTest() {
        new SecureRandom().nextBytes(key);
    }

    private static byte[] original() {
        return Aad.build(1, "tenant-a", "record", "contact", RECORD_1, DEK_1);
    }

    static Stream<Arguments> oneItemChanged() {
        return Stream.of(
                Arguments.of("fmt_ver", Aad.build(2, "tenant-a", "record", "contact", RECORD_1, DEK_1)),
                Arguments.of("tenant_id", Aad.build(1, "tenant-b", "record", "contact", RECORD_1, DEK_1)),
                Arguments.of("table", Aad.build(1, "tenant-a", "other", "contact", RECORD_1, DEK_1)),
                Arguments.of("field_name", Aad.build(1, "tenant-a", "record", "memo", RECORD_1, DEK_1)),
                Arguments.of("record_id", Aad.build(1, "tenant-a", "record", "contact", RECORD_2, DEK_1)),
                Arguments.of("dek_id", Aad.build(1, "tenant-a", "record", "contact", RECORD_1, UUID.randomUUID())));
    }

    @ParameterizedTest(name = "AAD item changed: {0}")
    @MethodSource("oneItemChanged")
    void oneChangedItemIsRejected(String item, byte[] changed) throws Exception {
        byte[] ct = AesGcm.encrypt(key, nonce, BODY, original());
        assertThat(AesGcm.decrypt(key, nonce, ct, original())).isEqualTo(BODY); // 바꾸기 전에는 풀린다
        assertThatThrownBy(() -> AesGcm.decrypt(key, nonce, ct, changed)).isInstanceOf(AEADBadTagException.class);
    }

    // 아래 셋은 "1번 문서의 nonce 와 암호문을 통째로 다른 곳에 복사"했을 때 AAD 범위에 따라 달라지는 결과다.

    @Test
    void withoutAad_copyToAnotherRecordIsNotDetected() throws Exception {
        byte[] none = new byte[0];
        byte[] ct = AesGcm.encrypt(key, nonce, BODY, none);
        assertThat(AesGcm.decrypt(key, nonce, ct, none)).isEqualTo(BODY); // 어느 행에서 읽어도 풀린다
    }

    @Test
    void companyOnlyAad_detectsOtherCompanyButNotOtherRecord() throws Exception {
        byte[] ct = AesGcm.encrypt(key, nonce, BODY, companyOnly("tenant-a", RECORD_1));
        assertThat(AesGcm.decrypt(key, nonce, ct, companyOnly("tenant-a", RECORD_2))).isEqualTo(BODY);
        assertThatThrownBy(() -> AesGcm.decrypt(key, nonce, ct, companyOnly("tenant-b", RECORD_1)))
                .isInstanceOf(AEADBadTagException.class);
    }

    @Test
    void recordAad_detectsOtherRecordInSameCompany() throws Exception {
        byte[] ct = AesGcm.encrypt(key, nonce, BODY, original());
        byte[] record2 = Aad.build(1, "tenant-a", "record", "contact", RECORD_2, DEK_1);
        assertThatThrownBy(() -> AesGcm.decrypt(key, nonce, ct, record2)).isInstanceOf(AEADBadTagException.class);
    }

    /** 비교용: 회사만 넣은 AAD. 레코드가 달라도 같은 값이 된다. */
    private static byte[] companyOnly(String tenantId, UUID ignoredRecord) {
        return tenantId.getBytes(StandardCharsets.UTF_8);
    }
}
