package lab.crypto;

import java.time.Duration;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** application.properties 의 lab.* 설정. KMS 토큰은 로그·응답에 절대 출력하지 않는다. */
@ConfigurationProperties("lab")
public record LabProperties(
        String instanceId,
        Map<String, KmsProps> kms,
        String newKeyKms,
        long dekMaxEncryptions,
        Duration dekCacheTtl,
        int dekCacheMaxEntries,
        Duration kmsConnectTimeout,
        Duration kmsReadTimeout,
        Duration kmsTokenRenewInterval,
        int maxValueBytes,
        Duration auditTimeout) {

    /** 등록한 KMS 하나. Map 의 이름이 DB 의 kms_id 와 같아야 한다. */
    public record KmsProps(String type, String addr, String token) {
        @Override
        public String toString() {
            return "KmsProps[type=" + type + ", addr=" + addr + ", token=***]";
        }
    }
}
