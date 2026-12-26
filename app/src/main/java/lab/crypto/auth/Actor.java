package lab.crypto.auth;

/** 인증된 호출자. tenantId 는 DB(app_user)에서 온 값이며, 요청 본문·헤더의 값을 믿지 않는다. */
public record Actor(String actorId, String tenantId) {
}
