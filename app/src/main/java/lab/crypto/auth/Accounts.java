package lab.crypto.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Optional;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** 사용자와 소속 회사, 역할 조회. 언제나 여기(app_user)에서 가져온다. */
@Component
public class Accounts {

    private final JdbcClient jdbc;

    public Accounts(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** 사용자별 정적 API 키 (DESIGN.md D4). DB 에는 해시만 있다. 한계: 키 만료와 교체가 없다. */
    Optional<Actor> byApiKey(String header) {
        if (header == null || !header.startsWith("Bearer ") || header.length() < 20) {
            return Optional.empty();
        }
        return jdbc.sql("SELECT actor_id, tenant_id, role FROM app_user WHERE api_key_sha256 = :h")
                .param("h", sha256Hex(header.substring("Bearer ".length()).trim()))
                .query(Actor.class)
                .optional();
    }

    Optional<Actor> byId(String actorId) {
        return jdbc.sql("SELECT actor_id, tenant_id, role FROM app_user WHERE actor_id = :a")
                .param("a", actorId)
                .query(Actor.class)
                .optional();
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
