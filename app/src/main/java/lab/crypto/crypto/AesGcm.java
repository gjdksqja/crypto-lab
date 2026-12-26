package lab.crypto.crypto;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM — Java 표준 API(JCA)만 사용한다. 알고리즘을 직접 구현하지 않는다.
 *
 * <ul>
 *   <li>nonce: 96비트, 암호화할 때마다 SecureRandom 으로 새로 생성 (같은 키+nonce 재사용 금지)</li>
 *   <li>tag: 128비트, 출력 암호문 끝에 붙는다 (ct = 암호문 || tag)</li>
 *   <li>AAD: 암호화되지 않지만 tag 계산에 들어간다. 복호화할 때 같은 AAD를 주지 않으면 실패한다.</li>
 * </ul>
 */
public final class AesGcm {

    public static final int KEY_BYTES = 32;
    public static final int NONCE_BYTES = 12;
    public static final int TAG_BITS = 128;

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final SecureRandom RNG = new SecureRandom();

    private AesGcm() {
    }

    public static byte[] newNonce() {
        byte[] nonce = new byte[NONCE_BYTES];
        RNG.nextBytes(nonce);
        return nonce;
    }

    public static byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad)
            throws GeneralSecurityException {
        return cipher(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext);
    }

    /** tag 또는 AAD가 맞지 않으면 AEADBadTagException(GeneralSecurityException 하위)을 던진다. */
    public static byte[] decrypt(byte[] key, byte[] nonce, byte[] ciphertextWithTag, byte[] aad)
            throws GeneralSecurityException {
        return cipher(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(ciphertextWithTag);
    }

    private static Cipher cipher(int mode, byte[] key, byte[] nonce, byte[] aad) throws GeneralSecurityException {
        if (key.length != KEY_BYTES) {
            throw new GeneralSecurityException("key must be 256 bits");
        }
        if (nonce.length != NONCE_BYTES) {
            throw new GeneralSecurityException("nonce must be 96 bits");
        }
        Cipher c = Cipher.getInstance(TRANSFORMATION);
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
        c.updateAAD(aad);
        return c;
    }
}
