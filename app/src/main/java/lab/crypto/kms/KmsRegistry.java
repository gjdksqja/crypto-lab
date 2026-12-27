package lab.crypto.kms;

import java.util.Map;
import java.util.stream.Collectors;

import lab.crypto.LabProperties;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * 설정에 등록된 KMS 목록 (lab.kms.&lt;kms_id&gt;.*). KMS 제품을 바꿀 수 있게 하는 것이지, 회사마다 다른 KMS 를 쓰는 것이 아니다.
 *
 * <ul>
 *   <li>풀 때: 데이터 키 행의 dek.kms_id. 그 키를 잠근 KMS 만 풀 수 있다.</li>
 *   <li>새로 만들 때: 설정 lab.new-key-kms. 시스템 전체에 하나다.</li>
 * </ul>
 *
 * 등록되지 않은 KMS 면 거부한다. 다른 KMS 로 대신 시도하지 않는다. 다른 제품을 붙일 때는 {@link Kms} 를 구현하고
 * {@link #create} 에 종류를 추가한다.
 */
@Component
public class KmsRegistry {

    private final Map<String, Kms> byId;
    private final String newKeyKmsId;

    @Autowired
    public KmsRegistry(LabProperties props) {
        this(props.kms().entrySet().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, e -> create(e.getKey(), e.getValue(), props))),
                props.newKeyKms());
    }

    KmsRegistry(Map<String, Kms> byId, String newKeyKmsId) {
        if (newKeyKmsId == null || !byId.containsKey(newKeyKmsId)) {
            throw new IllegalStateException("등록하지 않은 KMS: lab.new-key-kms=" + newKeyKmsId);
        }
        this.byId = Map.copyOf(byId);
        this.newKeyKmsId = newKeyKmsId;
    }

    /** 새 데이터 키를 만들 KMS. */
    public String newKeyKmsId() {
        return newKeyKmsId;
    }

    public Kms get(String kmsId) {
        Kms kms = byId.get(kmsId);
        if (kms == null) {
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.KMS_NOT_CONFIGURED);
        }
        return kms;
    }

    /** 등록한 KMS 전부. {kms_id: KMS} */
    public Map<String, Kms> all() {
        return byId;
    }

    private static Kms create(String id, LabProperties.KmsProps kms, LabProperties props) {
        if (!"openbao-transit".equals(kms.type())) {
            throw new IllegalStateException("지원하지 않는 KMS 종류: lab.kms." + id + ".type=" + kms.type());
        }
        return new TransitClient(kms.addr(), kms.token(), props.kmsConnectTimeout(), props.kmsReadTimeout());
    }
}
