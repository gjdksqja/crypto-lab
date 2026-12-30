package lab.crypto.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Optional;

import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** 사용자와 소속 회사, 역할 조회. 언제나 여기(app_user)에서 가져온다. */
@Component
public class Accounts {

    private static final String SELECT = """
            SELECT u.actor_id, u.tenant_id, u.role, a.status AS state, a.epoch
            FROM app_user u JOIN account_auth a ON a.actor_id = u.actor_id WHERE\s""";

    private final JdbcClient jdbc;

    public Accounts(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** 사용자별 정적 API 키 (DESIGN.md D4). DB 에는 해시만 있다. 한계: 키 만료와 교체가 없다. */
    Optional<Actor> byApiKey(String header) {
        if (header == null || !header.startsWith("Bearer ") || header.length() < 20) {
            return Optional.empty();
        }
        return jdbc.sql(SELECT + "u.api_key_sha256 = :h")
                .param("h", sha256Hex(header.substring("Bearer ".length()).trim()))
                .query(Actor.class)
                .optional();
    }

    Optional<Actor> byId(String actorId) {
        return jdbc.sql(SELECT + "u.actor_id = :a")
                .param("a", actorId)
                .query(Actor.class)
                .optional();
    }

    /**
     * 트랜잭션 안에서 부른다. 처음 확인한 뒤로 상태와 세대 번호가 그대로인지 다시 보고, 끝날 때까지 바뀌지 않게 잠근다.
     * 동시에 들어온 신고나 정지는 이 트랜잭션이 끝난 뒤에 사본에 쓰이고, 먼저 쓰였으면 여기서 거부된다.
     * 앱은 사본을 고칠 권한이 없어 행을 잠글 수 없으므로, EAM 과 약속한 이름의 잠금을 쓴다 (eam.py 의 apply).
     */
    void lockUnchanged(Actor actor) {
        jdbc.sql("SELECT 1 FROM (SELECT pg_advisory_xact_lock_shared(hashtextextended('account:' || :a, 0))) locked")
                .param("a", actor.actorId()).query(Integer.class).single();
        Actor now = jdbc.sql(SELECT + "u.actor_id = :a")
                .param("a", actor.actorId())
                .query(Actor.class)
                .single();
        if (now.state() != actor.state()) {
            now.requireActive();
        }
        if (now.state() != actor.state() || now.epoch() != actor.epoch()) {
            throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.SESSION_REVOKED);
        }
    }

    public boolean tenantBlocked(String tenantId) {
        return jdbc.sql("SELECT blocked_at IS NOT NULL FROM tenant WHERE tenant_id = :t")
                .param("t", tenantId)
                .query(Boolean.class)
                .single();
    }

    static String sha256Hex(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
