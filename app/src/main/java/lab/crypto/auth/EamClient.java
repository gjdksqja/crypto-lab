package lab.crypto.auth;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;
import lab.crypto.web.RequestIdFilter;

import com.fasterxml.jackson.annotation.JsonProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * EAM 에 계정 변경을 요청한다 (DESIGN.md 23절). 앱의 DB 계정은 계정 정보의 사본을 읽기만 할 수 있어, 바꾸는 길은 여기뿐이다.
 * 요청 번호를 함께 보내므로 EAM 의 기록과 앱의 감사 기록이 이어진다.
 */
@Component
class EamClient {

    private static final Logger log = LoggerFactory.getLogger(EamClient.class);

    /** reasonCode 가 null 이면 허용. applied 가 false 면 원본은 바뀌었지만 사본에는 아직 쓰지 못했다. */
    record Outcome(String result, @JsonProperty("reason_code") String reasonCode, boolean applied) {
        boolean allowed() {
            return "ALLOW".equals(result);
        }
    }

    private final RestClient rest;

    EamClient(@Value("${lab.eam.addr}") String addr, @Value("${lab.eam.key}") String key,
            @Value("${lab.eam.connect-timeout}") Duration connectTimeout, @Value("${lab.eam.read-timeout}") Duration readTimeout) {
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(
                HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(connectTimeout).build());
        factory.setReadTimeout(readTimeout);
        this.rest = RestClient.builder().baseUrl(addr).requestFactory(factory).defaultHeader("X-Eam-Key", key).build();
    }

    /** changeKey 가 같은 요청은 EAM 이 한 번만 처리한다. 응답을 못 받아 다시 보내도 된다. */
    Outcome change(String kind, String changeKey, String requestedBy, String actorId, Integer epoch, String reason) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("kind", kind);
        body.put("change_key", changeKey);
        body.put("requested_by", requestedBy);
        body.put("actor_id", actorId);
        body.put("epoch", epoch);
        body.put("reason", reason);
        body.put("request_id", MDC.get(RequestIdFilter.MDC_KEY));
        try {
            Outcome outcome = rest.post().uri("/changes").contentType(MediaType.APPLICATION_JSON).body(body).retrieve().body(Outcome.class);
            if (outcome != null) {
                return outcome;
            }
            log.error("eam empty response: kind={}", kind);
        } catch (RestClientException e) {
            log.error("eam unavailable: kind={} cause={}", kind, e.getClass().getSimpleName());
        }
        throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.EAM_UNAVAILABLE);
    }
}
