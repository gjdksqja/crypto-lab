package lab.crypto.crypto;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * AAD(Additional Authenticated Data) — 암호문을 "어느 회사, 어느 테이블, 어느 필드, 어느 레코드, 어느 DEK"에
 * 묶는다. (DESIGN.md D3, 결정: B. 레코드 위치까지)
 *
 * <p>형식: 라벨 + fmt_ver(2바이트) + 각 항목을 [4바이트 길이][UTF-8 바이트]로 이어 붙인다.
 * 길이 접두사를 쓰므로 ("ab","c") 와 ("a","bc") 가 같은 바이트열이 되지 않는다.
 *
 * <p>막지 못하는 것: 같은 레코드의 옛 (nonce, ct)로 되돌리기(rollback) — 1회차 범위 밖.
 */
public final class Aad {

    private static final byte[] OTP_LABEL = "crypto-lab/otp".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LABEL = "crypto-lab/aad".getBytes(StandardCharsets.US_ASCII);

    private Aad() {
    }

    public static byte[] build(int fmtVer, String tenantId, String table, String fieldName, UUID recordId,
            UUID dekId) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(128);
        putField(out, LABEL);
        out.write((fmtVer >>> 8) & 0xff);
        out.write(fmtVer & 0xff);
        putField(out, tenantId.getBytes(StandardCharsets.UTF_8));
        putField(out, table.getBytes(StandardCharsets.UTF_8));
        putField(out, fieldName.getBytes(StandardCharsets.UTF_8));
        putField(out, recordId.toString().getBytes(StandardCharsets.US_ASCII));
        putField(out, dekId.toString().getBytes(StandardCharsets.US_ASCII));
        return out.toByteArray();
    }

    /** OTP 비밀 값을 사용자와 credential_id 에 묶는다. 다른 사람의 행으로 옮기면 OpenBao 가 풀어 주지 않는다. */
    public static byte[] otp(String actorId, UUID credentialId) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(96);
        putField(out, OTP_LABEL);
        putField(out, actorId.getBytes(StandardCharsets.UTF_8));
        putField(out, credentialId.toString().getBytes(StandardCharsets.US_ASCII));
        return out.toByteArray();
    }

    private static void putField(ByteArrayOutputStream out, byte[] value) {
        out.writeBytes(ByteBuffer.allocate(4).putInt(value.length).array());
        out.writeBytes(value);
    }
}
