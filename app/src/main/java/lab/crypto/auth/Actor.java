package lab.crypto.auth;

/** 인증된 호출자. 회사와 역할은 DB(app_user)에서 온 값이며, 요청 본문·헤더의 값을 믿지 않는다. */
public record Actor(String actorId, String tenantId, Role role) {

    public enum Role { MEMBER, OPERATOR }

    /** 감사 기록에만 쓰는 이름: 내부 작업, 또는 아직 등록된 사용자인지 확인하지 않은 로그인 시도. */
    public static Actor named(String name, String tenantId) {
        return new Actor(name, tenantId, null);
    }
}
