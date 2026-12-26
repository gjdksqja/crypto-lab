package lab.crypto.kms;

/** 데이터 키를 발급하고 풀어 주는 키 서비스. 다른 KMS 를 붙일 때 이 인터페이스를 구현한다. */
public interface Kms {

    /** 새 데이터 키를 평문과 잠긴 형태로 함께 받는다. */
    DataKey generateDataKey(String kekName);

    /** 잠긴 데이터 키를 푼다. */
    byte[] unwrap(String kekName, String wrappedDek);

    /** 평문 DEK + wrapped DEK + wrap 에 쓰인 KEK 버전. key 는 사용 후 호출자가 0으로 지운다. */
    record DataKey(byte[] key, String wrapped, int kekVersion) {
    }
}
