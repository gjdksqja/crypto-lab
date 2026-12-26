package lab.crypto.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

/** 오류 응답 형식: {"reason_code": "...", "request_id": "..."} — 키·토큰·원문·스택 트레이스는 넣지 않는다. */
@RestControllerAdvice
public class ErrorAdvice {

    private static final Logger log = LoggerFactory.getLogger(ErrorAdvice.class);

    public record ErrorBody(String reasonCode, String requestId) {
    }

    @ExceptionHandler(LabException.class)
    ResponseEntity<ErrorBody> lab(LabException e) {
        return body(e.status(), e.reasonCode());
    }

    @ExceptionHandler({MethodArgumentTypeMismatchException.class, HttpMessageNotReadableException.class})
    ResponseEntity<ErrorBody> badInput(Exception e) {
        return body(HttpStatus.BAD_REQUEST, ReasonCode.BAD_REQUEST);
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<ErrorBody> unexpected(Exception e) {
        // 메시지는 남기지 않는다 (민감 정보가 섞일 수 있음). 예외 종류만 기록.
        log.error("unexpected error: {}", e.getClass().getName());
        return body(HttpStatus.INTERNAL_SERVER_ERROR, ReasonCode.INTERNAL_ERROR);
    }

    private static ResponseEntity<ErrorBody> body(HttpStatus status, String reason) {
        return ResponseEntity.status(status).body(new ErrorBody(reason, MDC.get(RequestIdFilter.MDC_KEY)));
    }
}
