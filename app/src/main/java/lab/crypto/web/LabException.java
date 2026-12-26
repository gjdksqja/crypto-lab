package lab.crypto.web;

import org.springframework.http.HttpStatus;

/**
 * 실습 앱의 모든 실패를 나타내는 예외. 응답에는 reason_code 만 나간다.
 * 원인 예외(cause)를 담지 않는다: KMS 응답 본문 등 민감할 수 있는 메시지가 로그로 새지 않게 하기 위해서다.
 */
public class LabException extends RuntimeException {

    private final HttpStatus status;
    private final String reasonCode;

    public LabException(HttpStatus status, String reasonCode) {
        super(reasonCode, null, false, false);
        this.status = status;
        this.reasonCode = reasonCode;
    }

    public HttpStatus status() {
        return status;
    }

    public String reasonCode() {
        return reasonCode;
    }

    // 자주 쓰는 실패 유형
    public static LabException badRequest() {
        return new LabException(HttpStatus.BAD_REQUEST, ReasonCode.BAD_REQUEST);
    }

    public static LabException notFound() {
        return new LabException(HttpStatus.NOT_FOUND, ReasonCode.RECORD_NOT_FOUND);
    }

    public static LabException forbiddenTenant() {
        return new LabException(HttpStatus.FORBIDDEN, ReasonCode.FORBIDDEN_TENANT);
    }

    public static LabException decryptFailed() {
        return new LabException(HttpStatus.INTERNAL_SERVER_ERROR, ReasonCode.DECRYPT_FAILED);
    }

    public static LabException kmsUnavailable() {
        return new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.KMS_UNAVAILABLE);
    }
}
