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
 * 설정에 등록된 KMS 목록 (lab.kms.&lt;kms_id&gt;.*). 어느 KMS 를 쓸지는 DB 가 정한다.
 *
 * <ul>
 *   <li>풀 때: 데이터 키 행의 dek.kms_id. 그 키를 잠근 KMS 만 풀 수 있다.</li>
 *   <li>새로 만들 때: 회사 행의 tenant.kms_id.</li>
 * </ul>
 *
 * 등록되지 않은 KMS 면 거부한다. 다른 KMS 로 대신 시도하지 않는다.
 */
@Component
public class KmsRegistry {

    private final Map<String, Kms> byId;

    @Autowired
    public KmsRegistry(LabProperties props) {
        this(props.kms().entrySet().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, e -> create(e.getKey(), e.getValue(), props))));
    }

    KmsRegistry(Map<String, Kms> byId) {
        this.byId = Map.copyOf(byId);
    }

    public Kms get(String kmsId) {
        Kms kms = byId.get(kmsId);
        if (kms == null) {
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.KMS_NOT_CONFIGURED);
        }
        return kms;
    }

    private static Kms create(String id, LabProperties.KmsProps kms, LabProperties props) {
        if (!"openbao-transit".equals(kms.type())) {
            throw new IllegalStateException("지원하지 않는 KMS 종류: lab.kms." + id + ".type=" + kms.type());
        }
        return new TransitClient(kms.addr(), kms.token(), props.kmsConnectTimeout(), props.kmsReadTimeout());
    }
}
