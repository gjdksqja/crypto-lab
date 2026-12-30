package lab.crypto.auth;

import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.http.HttpStatus;

/**
 * 인증된 호출자. 회사, 역할, 상태는 EAM 이 관리하는 사본(app_user, account_auth)에서 온 값이며, 요청 본문·헤더의 값을 믿지 않는다.
 * epoch 는 계정의 세대 번호(account_auth). 기기 분실을 신고하면 오르고, 그 전의 세션, 대기표, 예외 허가를 쓸 수 없게 된다.
 */
public record Actor(String actorId, String tenantId, Role role, State state, int epoch) {

    public enum Role { MEMBER, OPERATOR }

    public enum State { ACTIVE, SUSPENDED, RECOVERING, DISABLED }

    /** 감사 기록에만 쓰는 이름: 내부 작업, 또는 아직 등록된 사용자인지 확인하지 않은 로그인 시도. */
    public static Actor named(String name, String tenantId) {
        return new Actor(name, tenantId, null, null, 0);
    }

    /** 정지된 계정도 통과한다. 휴대폰까지 잃어버렸으면 분실 신고를 해야 하기 때문이다. */
    void requireNotDisabled() {
        if (state != State.ACTIVE && state != State.SUSPENDED && state != State.RECOVERING) {
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.ACCOUNT_DISABLED);
        }
    }

    void requireActive() {
        requireNotDisabled();
        if (state == State.SUSPENDED) {
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.ACCOUNT_SUSPENDED);
        }
        if (state != State.ACTIVE) {
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.ACCOUNT_RECOVERING);
        }
    }
}
