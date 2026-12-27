package lab.crypto.kms;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import lab.crypto.crypto.AesGcm;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/**
 * OpenBao Transit 호출. 이 연결에서 앱은 "클라이언트"이고, 인증·인가는 OpenBao 가 집행한다.
 *
 * <ul>
 *   <li>DEK 발급: POST /v1/transit/datakey/plaintext/:kek → 평문 DEK(base64) + wrapped DEK("vault:vN:...")</li>
 *   <li>DEK 풀기: POST /v1/transit/decrypt/:kek  {ciphertext: wrapped} → 평문 DEK(base64)</li>
 *   <li>OTP 비밀 값: POST /v1/transit/encrypt|decrypt/auth-otp-kek, associated_data 로 사용자와 credential_id 를 묶는다</li>
 * </ul>
 *
 * 앱 토큰으로는 이 경로들과 자기 토큰의 연장만 할 수 있다. 응답 본문·토큰은 로그에 남기지 않는다.
 *
 * <p>지금 처리하는 요청 번호를 X-Request-Id 로 함께 보낸다. OpenBao 감사 기록과 업무 감사 기록을 이 번호로 잇는다.
 */
public class TransitClient implements Kms {

    private static final Pattern VERSION = Pattern.compile("^[a-z]+:v(\\d+):");
    private static final Logger log = LoggerFactory.getLogger(TransitClient.class);

    private final RestClient rest;
    private final boolean configured;

    public TransitClient(String addr, String token, Duration connectTimeout, Duration readTimeout) {
        HttpClient http = HttpClient.newBuilder().connectTimeout(connectTimeout).build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(http);
        factory.setReadTimeout(readTimeout);
        this.configured = token != null && !token.isBlank();
        this.rest = RestClient.builder()
                .baseUrl(addr + "/v1")
                .requestFactory(factory)
                .defaultHeader("X-Vault-Token", configured ? token : "")
                .build();
    }

    @Override
    public DataKey generateDataKey(String kekName) {
        Map<String, Object> data = post("/transit/datakey/plaintext/{kek}", kekName, Map.of());
        String wrapped = string(data, "ciphertext");
        byte[] key = decodeKey(string(data, "plaintext"));
        return new DataKey(key, wrapped, versionOf(wrapped));
    }

    @Override
    public byte[] unwrap(String kekName, String wrappedDek) {
        Map<String, Object> data = post("/transit/decrypt/{kek}", kekName, Map.of("ciphertext", wrappedDek));
        return decodeKey(string(data, "plaintext"));
    }

    @Override
    public String seal(String keyName, byte[] secret, byte[] aad) {
        Base64.Encoder base64 = Base64.getEncoder();
        return string(post("/transit/encrypt/{kek}", keyName,
                Map.of("plaintext", base64.encodeToString(secret), "associated_data", base64.encodeToString(aad))), "ciphertext");
    }

    @Override
    public byte[] open(String keyName, String sealed, byte[] aad) {
        return Base64.getDecoder().decode(string(post("/transit/decrypt/{kek}", keyName,
                Map.of("ciphertext", sealed, "associated_data", Base64.getEncoder().encodeToString(aad))), "plaintext"));
    }

    @Override
    public Optional<Duration> renewToken() {
        if (call("/auth/token/renew-self", Map.of()).get("auth") instanceof Map<?, ?> auth
                && auth.get("lease_duration") instanceof Number seconds) {
            return Optional.of(Duration.ofSeconds(seconds.longValue()));
        }
        throw new LabException(HttpStatus.BAD_GATEWAY, ReasonCode.KMS_ERROR);
    }

    /** "vault:v3:..." → 3. wrapped DEK 가 어느 KEK 버전으로 감싸졌는지 나타낸다. */
    public static int versionOf(String wrapped) {
        Matcher m = VERSION.matcher(wrapped);
        if (!m.find()) {
            throw new LabException(HttpStatus.BAD_GATEWAY, ReasonCode.KMS_ERROR);
        }
        return Integer.parseInt(m.group(1));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> post(String uri, String kekName, Map<String, Object> body) {
        if (!(call(uri, body, kekName).get("data") instanceof Map<?, ?> data)) {
            throw new LabException(HttpStatus.BAD_GATEWAY, ReasonCode.KMS_ERROR);
        }
        return (Map<String, Object>) data;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> call(String uri, Map<String, Object> body, Object... uriVariables) {
        if (!configured) {
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.KMS_NOT_CONFIGURED);
        }
        try {
            Map<String, Object> resp = rest.post()
                    .uri(uri, uriVariables)
                    .contentType(MediaType.APPLICATION_JSON)
                    .headers(h -> {
                        String requestId = MDC.get(RequestIdFilter.MDC_KEY);
                        if (requestId != null) {
                            h.set("X-Request-Id", requestId);
                        }
                    })
                    .body(body)
                    .retrieve()
                    .body(Map.class);
            return resp == null ? Map.of() : resp;
        } catch (RestClientResponseException e) {
            int status = e.getStatusCode().value();
            if (status >= 500 || status == 429) { // 503 = sealed 포함, 429 = 요청 한도 초과 (거부가 아니라 잠시 못 받는 상태)
                throw LabException.kmsUnavailable();
            }
            if (status == 403) {
                throw new LabException(HttpStatus.BAD_GATEWAY, ReasonCode.KMS_FORBIDDEN);
            }
            throw new LabException(HttpStatus.BAD_GATEWAY, ReasonCode.KMS_ERROR);
        } catch (ResourceAccessException e) { // 연결 거부, 타임아웃
            // 원인 예외의 종류와 메시지만 남긴다 (메시지는 "Connection refused" 같은 I/O 오류, 토큰·본문 없음)
            Throwable root = e.getMostSpecificCause();
            log.warn("KMS I/O failure on {}: {}: {}", uri, root.getClass().getName(), root.getMessage());
            throw LabException.kmsUnavailable();
        }
    }

    private static String string(Map<String, Object> data, String field) {
        if (data.get(field) instanceof String s && !s.isEmpty()) {
            return s;
        }
        throw new LabException(HttpStatus.BAD_GATEWAY, ReasonCode.KMS_ERROR);
    }

    private static byte[] decodeKey(String base64) {
        byte[] key = Base64.getDecoder().decode(base64);
        if (key.length != AesGcm.KEY_BYTES) {
            throw new LabException(HttpStatus.BAD_GATEWAY, ReasonCode.KMS_ERROR);
        }
        return key;
    }
}
