package lab.crypto.auth;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.regex.Pattern;

import lab.crypto.audit.AuditEvent;
import lab.crypto.crypto.Aad;
import lab.crypto.kms.KmsRegistry;
import lab.crypto.kms.TransitClient;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** 등록한 OTP 의 저장과 숫자 확인 (DESIGN.md 19절). 비밀 값은 쓸 때마다 OpenBao 로 풀고 바로 지운다. 캐시하지 않는다. */
@Component
class OtpCredentials {

    enum Status { PENDING, ACTIVE }

    /** 아직 저장하지 않은 새 등록. secret 은 사용 후 호출자가 0으로 지운다. */
    record Fresh(UUID credentialId, byte[] secret, String kmsId, String wrapped) {
    }

    /** 숫자가 맞았다. 아직 썼다고 저장하지는 않았다. */
    record Match(UUID credentialId, long step) {
    }

    private record Stored(UUID credentialId, String kmsId, String kekName, String wrappedSecret, boolean locked) {
    }

    private static final Logger log = LoggerFactory.getLogger(OtpCredentials.class);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern CODE = Pattern.compile("[0-9]{6}");
    /** 복구 중이면 승인된 그 신고의 등록 번호만, 아니면 신고와 상관없는 번호만 받는다. 신고 전에 받아 둔 번호는 복구에 쓸 수 없다. */
    private static final String CODE_FITS = """
             CASE WHEN :recovering THEN recovery_id IN
                (SELECT recovery_id FROM account_recovery WHERE actor_id = :a AND status = 'APPROVED')
            ELSE recovery_id IS NULL END""";

    private final JdbcClient jdbc;
    private final KmsRegistry kms;
    private final OtpProperties props;

    OtpCredentials(JdbcClient jdbc, KmsRegistry kms, OtpProperties props) {
        this.jdbc = jdbc;
        this.kms = kms;
        this.props = props;
    }

    // ---- 등록

    /** 등록할 수 있는지 미리 본다. 안 되는 요청으로 키 서버를 부르지 않기 위해서고, 실제로 막는 것은 {@link #save} 다. */
    void checkEnrollable(Actor actor, String enrollCode) {
        if (find(actor, Status.ACTIVE).isPresent()) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.OTP_ALREADY_ENROLLED);
        }
        boolean usable = enrollCode != null && jdbc.sql("""
                SELECT EXISTS (SELECT FROM otp_enroll_code
                WHERE code_sha256 = :h AND actor_id = :a AND used_at IS NULL AND expires_at > now()
                AND """ + CODE_FITS + ")")
                .param("h", Accounts.sha256Hex(enrollCode)).param("recovering", actor.state() == Actor.State.RECOVERING).param("a", actor.actorId()).query(Boolean.class).single();
        if (!usable) {
            throw enrollCodeInvalid();
        }
    }

    Fresh create(Actor actor, AuditEvent ev) {
        UUID id = UUID.randomUUID();
        byte[] secret = new byte[Totp.SECRET_BYTES];
        RANDOM.nextBytes(secret);
        String kmsId = kms.newKeyKmsId();
        String wrapped = kms.get(kmsId).seal(props.kekName(), secret, Aad.otp(actor.actorId(), id));
        ev.kmsOp("seal", props.kekName(), TransitClient.versionOf(wrapped));
        return new Fresh(id, secret, kmsId, wrapped);
    }

    /** 트랜잭션 안에서 부른다. 등록 번호를 쓰고, 확인하지 않고 버려 둔 등록이 있으면 새것으로 바꾼다. */
    void save(Actor actor, String enrollCode, Fresh fresh) {
        int used = jdbc.sql("""
                UPDATE otp_enroll_code SET used_at = now()
                WHERE code_sha256 = :h AND actor_id = :a AND used_at IS NULL AND expires_at > now()
                AND """ + CODE_FITS)
                .param("h", Accounts.sha256Hex(enrollCode)).param("recovering", actor.state() == Actor.State.RECOVERING).param("a", actor.actorId()).update();
        if (used == 0) {
            throw enrollCodeInvalid();
        }
        jdbc.sql("UPDATE otp_credential SET status = 'REVOKED' WHERE actor_id = :a AND status = 'PENDING'")
                .param("a", actor.actorId()).update();
        jdbc.sql("""
                INSERT INTO otp_credential (credential_id, actor_id, status, kms_id, kek_name, wrapped_secret)
                VALUES (:id, :a, 'PENDING', :kms, :kek, :wrapped)""")
                .param("id", fresh.credentialId()).param("a", actor.actorId()).param("kms", fresh.kmsId())
                .param("kek", props.kekName()).param("wrapped", fresh.wrapped()).update();
    }

    // ---- 숫자 확인

    /**
     * 숫자를 비교한다. 비교하기 전에 횟수를 먼저 올려 저장하므로, 동시에 여러 개를 보내도 한도보다 많이 비교하지 않는다.
     * 비밀 값은 횟수를 올리기 전에 푼다. 키 서버 장애 때문에 사용자가 막히지 않게 하기 위해서다.
     */
    Match check(Actor actor, Status status, String code, AuditEvent ev) {
        if (code == null || !CODE.matcher(code).matches()) {
            throw LabException.badRequest();
        }
        Stored found = find(actor, status).orElseThrow(OtpCredentials::notEnrolled);
        if (found.locked()) {
            throw locked();
        }
        byte[] secret = kms.get(found.kmsId()).open(found.kekName(), found.wrappedSecret(), Aad.otp(actor.actorId(), found.credentialId()));
        try {
            ev.kmsOp("open", found.kekName(), TransitClient.versionOf(found.wrappedSecret()));
            countAttempt(found.credentialId());
            OptionalLong step = Totp.matchingStep(secret, code, Instant.now());
            if (step.isEmpty()) {
                throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.OTP_INVALID);
            }
            return new Match(found.credentialId(), step.getAsLong());
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /** 트랜잭션 안에서 부른다. 로그인에 성공한 숫자를 썼다고 저장한다. 두 서버에 동시에 와도 DB 가 한쪽만 통과시킨다. */
    void use(Match match) {
        int used = jdbc.sql("""
                UPDATE otp_credential SET last_step = :step, failed_count = 0, locked_until = NULL
                WHERE credential_id = :id AND status = 'ACTIVE' AND last_step < :step""")
                .param("step", match.step()).param("id", match.credentialId()).update();
        if (used == 0) {
            throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.OTP_USED);
        }
    }

    /** 트랜잭션 안에서 부른다. 등록을 끝낸다. 확인에 쓴 숫자로는 로그인할 수 없다. */
    void confirm(Match match) {
        int confirmed = jdbc.sql("""
                UPDATE otp_credential SET status = 'ACTIVE', confirmed_at = now(), last_step = :step, failed_count = 0, locked_until = NULL
                WHERE credential_id = :id AND status = 'PENDING'""")
                .param("step", match.step()).param("id", match.credentialId()).update();
        if (confirmed == 0) {
            throw notEnrolled();
        }
    }

    /** 트랜잭션 안에서 부른다. 예전 휴대폰과 확인을 기다리던 등록을 모두 폐기한다. */
    void revokeAll(Actor actor) {
        jdbc.sql("UPDATE otp_credential SET status = 'REVOKED' WHERE actor_id = :a AND status <> 'REVOKED'")
                .param("a", actor.actorId()).update();
    }

    /** 숫자는 맞았는데 저장하지 못했다. 서버 문제이므로 틀린 횟수에서 뺀다. */
    void forgive(Match match) {
        try {
            jdbc.sql("UPDATE otp_credential SET failed_count = greatest(failed_count - 1, 0), locked_until = NULL WHERE credential_id = :id")
                    .param("id", match.credentialId()).update();
        } catch (DataAccessException e) {
            log.warn("otp attempt not refunded: cause={}", e.getClass().getSimpleName());
        }
    }

    private void countAttempt(UUID credentialId) {
        // 막힌 시간이 지났으면 1부터 다시 센다
        int counted = jdbc.sql("""
                UPDATE otp_credential SET
                    failed_count = CASE WHEN locked_until IS NULL THEN failed_count + 1 ELSE 1 END,
                    locked_until = CASE WHEN locked_until IS NULL AND failed_count + 1 >= :max THEN now() + make_interval(secs => :lock) END
                WHERE credential_id = :id AND (locked_until IS NULL OR locked_until <= now())""")
                .param("max", props.maxFailures()).param("lock", (double) props.lockTime().toSeconds())
                .param("id", credentialId).update();
        if (counted == 0) {
            throw locked();
        }
    }

    private Optional<Stored> find(Actor actor, Status status) {
        return jdbc.sql("""
                SELECT credential_id, kms_id, kek_name, wrapped_secret, coalesce(locked_until > now(), false) AS locked FROM otp_credential
                WHERE actor_id = :a AND status = :s AND (status <> 'PENDING' OR created_at > now() - make_interval(secs => :life))""")
                .param("a", actor.actorId()).param("s", status.name()).param("life", (double) props.pendingLife().toSeconds())
                .query(Stored.class).optional();
    }

    private static LabException notEnrolled() {
        return new LabException(HttpStatus.FORBIDDEN, ReasonCode.OTP_NOT_ENROLLED);
    }

    private static LabException locked() {
        return new LabException(HttpStatus.TOO_MANY_REQUESTS, ReasonCode.OTP_LOCKED);
    }

    private static LabException enrollCodeInvalid() {
        return new LabException(HttpStatus.FORBIDDEN, ReasonCode.ENROLL_CODE_INVALID);
    }
}
