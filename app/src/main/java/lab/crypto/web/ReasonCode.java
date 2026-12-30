package lab.crypto.web;

/** 응답·감사 로그에 쓰는 실패 사유 코드. HTTP 상태는 LabException 생성 시 정한다. */
public final class ReasonCode {

    public static final String UNAUTHENTICATED = "UNAUTHENTICATED";     // 401 API 키 없음/불일치
    public static final String UNTRUSTED_RELAY = "UNTRUSTED_RELAY";     // 401 중계 서버임을 증명하지 못함
    public static final String LOGIN_TOKEN_INVALID = "LOGIN_TOKEN_INVALID"; // 401 본인확인 결과의 서명, 발급한 곳, 받을 곳, 형식이 틀림
    public static final String LOGIN_TOKEN_EXPIRED = "LOGIN_TOKEN_EXPIRED"; // 401 본인확인 결과가 만료됨
    public static final String LOGIN_TOKEN_USED = "LOGIN_TOKEN_USED";   // 401 이미 쓴 본인확인 결과
    public static final String LOGIN_TICKET_INVALID = "LOGIN_TICKET_INVALID"; // 401 대기표가 없거나 틀림, 만료됨, 이미 씀
    public static final String OTP_INVALID = "OTP_INVALID";             // 401 OTP 숫자가 틀림
    public static final String OTP_USED = "OTP_USED";                   // 401 이미 쓴 OTP 숫자
    public static final String OTP_LOCKED = "OTP_LOCKED";               // 429 여러 번 틀려 잠시 막힘
    public static final String OTP_NOT_ENROLLED = "OTP_NOT_ENROLLED";   // 403 확인까지 끝난 OTP 등록이 없음
    public static final String OTP_ALREADY_ENROLLED = "OTP_ALREADY_ENROLLED"; // 409 이미 등록함
    public static final String ENROLL_CODE_INVALID = "ENROLL_CODE_INVALID"; // 403 등록 번호가 없거나 남의 것, 만료됨, 이미 씀
    public static final String EAM_UNAVAILABLE = "EAM_UNAVAILABLE";     // 503 계정 서비스에 변경을 요청할 수 없음
    public static final String ACCOUNT_SUSPENDED = "ACCOUNT_SUSPENDED"; // 403 운영자가 정지한 계정
    public static final String ACCOUNT_NOT_FOUND = "ACCOUNT_NOT_FOUND"; // 404 없는 계정이거나 다른 회사의 계정
    public static final String ACCOUNT_NOT_CHANGEABLE = "ACCOUNT_NOT_CHANGEABLE"; // 409 지금 상태에서는 할 수 없는 변경
    public static final String SELF_NOT_ALLOWED = "SELF_NOT_ALLOWED";   // 403 자기 계정은 정지하거나 해제할 수 없음
    public static final String SERVICE_HOLD = "SERVICE_HOLD";           // 503 복원한 뒤 아직 열지 않음
    public static final String SESSION_REVOKED = "SESSION_REVOKED";     // 401 계정의 세대 번호가 오르기 전에 만든 세션
    public static final String ACCOUNT_RECOVERING = "ACCOUNT_RECOVERING"; // 403 기기 분실을 신고해 막혀 있음
    public static final String ACCOUNT_DISABLED = "ACCOUNT_DISABLED";   // 403 비활성 계정
    public static final String BLOCK_NOT_SAVED = "BLOCK_NOT_SAVED";     // 503 신고를 받았지만 계정을 막지 못함
    public static final String RECOVERY_NOT_SAVED = "RECOVERY_NOT_SAVED"; // 503 계정은 막혔지만 신고를 저장하지 못함. 다시 신고하면 된다
    public static final String RECOVERY_OPEN = "RECOVERY_OPEN";         // 409 이미 신고해서 진행 중
    public static final String RECOVERY_NOT_FOUND = "RECOVERY_NOT_FOUND"; // 404 신고가 없거나 다른 회사의 신고
    public static final String RECOVERY_NOT_PENDING = "RECOVERY_NOT_PENDING"; // 409 승인을 기다리는 신고가 아님
    public static final String SELF_APPROVAL = "SELF_APPROVAL";         // 403 자기 신고를 스스로 승인할 수 없음
    public static final String NOTICE_UNAVAILABLE = "NOTICE_UNAVAILABLE"; // 503 보낼 알림을 저장하지 못함
    public static final String ROUTE_TENANT_MISMATCH = "ROUTE_TENANT_MISMATCH"; // 403 경로의 회사와 사용자의 소속이 다름
    public static final String BAD_REQUEST = "BAD_REQUEST";             // 400 입력 오류
    public static final String FORBIDDEN_TENANT = "FORBIDDEN_TENANT";   // 403 다른 회사 데이터
    public static final String FORBIDDEN_ROLE = "FORBIDDEN_ROLE";       // 403 이 역할로는 쓸 수 없는 기능
    public static final String SETTING_NOT_EDITABLE = "SETTING_NOT_EDITABLE"; // 400 바꿀 수 있는 설정이 아님
    public static final String SETTING_CHANGED = "SETTING_CHANGED";     // 409 읽은 뒤에 다른 사람이 설정을 바꿈
    public static final String TENANT_BLOCKED = "TENANT_BLOCKED";       // 403 회사 긴급 차단 중
    public static final String RECORD_NOT_FOUND = "RECORD_NOT_FOUND";   // 404
    public static final String DOC_NO_CONFLICT = "DOC_NO_CONFLICT";     // 409 같은 회사에 같은 문서 번호가 있음
    public static final String RECORD_CHANGED = "RECORD_CHANGED";       // 409 재암호화하는 사이 문서가 바뀜
    public static final String DEK_EXHAUSTED = "DEK_EXHAUSTED";         // 409 DEK 암호화 상한 도달
    public static final String DEK_SWITCHING = "DEK_SWITCHING";         // 503 저장하는 동안 키가 계속 바뀌어 재시도 상한 도달
    public static final String DECRYPT_FAILED = "DECRYPT_FAILED";       // 500 tag/AAD 불일치, 무결성 실패
    public static final String ENCRYPT_FAILED = "ENCRYPT_FAILED";       // 500
    public static final String KMS_FORBIDDEN = "KMS_FORBIDDEN";         // 502 OpenBao가 권한 거부 (권한 회수 또는 설정 오류)
    public static final String KMS_ERROR = "KMS_ERROR";                 // 502 OpenBao 4xx/응답 형식 오류
    public static final String KMS_UNAVAILABLE = "KMS_UNAVAILABLE";     // 503 연결 불가, sealed, 5xx, 요청 한도 초과
    public static final String KMS_NOT_CONFIGURED = "KMS_NOT_CONFIGURED"; // 503 앱 토큰 없음
    public static final String AUDIT_UNAVAILABLE = "AUDIT_UNAVAILABLE"; // 503 감사 기록을 저장하지 못해 문서를 보여 주지 않음
    public static final String SESSION_UNAVAILABLE = "SESSION_UNAVAILABLE"; // 503 로그인 세션을 저장하지 못함
    public static final String INTERNAL_ERROR = "INTERNAL_ERROR";       // 500

    private ReasonCode() {
    }
}
