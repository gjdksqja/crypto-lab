package lab.crypto;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** application.properties 의 lab.* 설정. openbaoToken 은 로그·응답에 절대 출력하지 않는다. */
@ConfigurationProperties("lab")
public record LabProperties(
        String instanceId,
        String openbaoAddr,
        String openbaoToken,
        long dekMaxEncryptions,
        Duration kmsConnectTimeout,
        Duration kmsReadTimeout,
        int maxValueBytes) {

    @Override
    public String toString() {
        return "LabProperties[instanceId=" + instanceId + ", openbaoAddr=" + openbaoAddr + ", openbaoToken=***]";
    }
}
