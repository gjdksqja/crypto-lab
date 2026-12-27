package lab.crypto.kms;

import java.time.Duration;
import java.util.Optional;

/** 데이터 키를 발급하고 풀어 주는 키 서비스. 다른 KMS 를 붙일 때 이 인터페이스를 구현한다. */
public interface Kms {

    /** 새 데이터 키를 평문과 잠긴 형태로 함께 받는다. */
    DataKey generateDataKey(String kekName);

    /** 잠긴 데이터 키를 푼다. */
    byte[] unwrap(String kekName, String wrappedDek);

    /** 짧은 비밀 값을 KMS 안의 키로 직접 잠근다. 풀 때 aad 가 같아야 한다. */
    String seal(String keyName, byte[] secret, byte[] aad);

    /** {@link #seal} 로 잠근 값을 푼다. 받은 값은 사용 후 호출자가 0으로 지운다. */
    byte[] open(String keyName, String sealed, byte[] aad);

    /** 이 KMS 에 접속하는 토큰의 기간을 연장하고, 연장한 뒤의 남은 기간을 돌려준다. 토큰을 쓰지 않는 KMS 는 그대로 둔다. */
    default Optional<Duration> renewToken() {
        return Optional.empty();
    }

    /** 평문 DEK + wrapped DEK + wrap 에 쓰인 KEK 버전. key 는 사용 후 호출자가 0으로 지운다. */
    record DataKey(byte[] key, String wrapped, int kekVersion) {
    }
}
