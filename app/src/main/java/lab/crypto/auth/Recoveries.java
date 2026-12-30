package lab.crypto.auth;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import lab.crypto.audit.AuditEvent;
import lab.crypto.auth.EamClient.Outcome;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** 기기 분실 신고, 승인, 재개 (DESIGN.md 21절, 23.4절). block 말고는 트랜잭션 안에서 부른다. 순서와 감사 기록은 컨트롤러가 정한다. */
@Component
class Recoveries {

    private final JdbcClient jdbc;
    private final OtpCredentials otp;
    private final Accounts accounts;
    private final EamClient eam;

    Recoveries(JdbcClient jdbc, OtpCredentials otp, Accounts accounts, EamClient eam) {
        this.jdbc = jdbc;
        this.otp = otp;
        this.accounts = accounts;
        this.eam = eam;
    }

    record Open(UUID recoveryId, String actorId, String status, Instant reportedAt, String approvedBy) {
    }

    /**
     * EAM 에 요청해 계정을 막는다. 세대 번호가 올라 지금까지의 세션, 대기표, 예외 허가를 쓸 수 없게 된다. 트랜잭션 밖에서 먼저 부른다.
     * 같은 세대에서 여러 번 신고해도 한 번만 막힌다. 이미 막힌 계정이면(신고를 저장하지 못했던 경우) 신고만 다시 저장하게 둔다.
     */
    void block(Actor actor) {
        if (actor.state() == Actor.State.RECOVERING) {
            return;
        }
        Outcome outcome = eam.change("REPORT_LOST", "report:" + actor.actorId() + ":" + actor.epoch(), actor.actorId(), actor.actorId(), actor.epoch(), null);
        if (!outcome.allowed()) { // 그사이 상태가 바뀌었다
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.RECOVERY_OPEN);
        }
        if (!outcome.applied()) {
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.BLOCK_NOT_SAVED);
        }
    }

    /** 예전 휴대폰을 폐기하고 신고를 저장한다. 끝나지 않은 신고가 있으면 409 이고, 폐기도 함께 취소된다. */
    UUID save(Actor actor) {
        otp.revokeAll(actor);
        UUID id = UUID.randomUUID();
        try {
            jdbc.sql("INSERT INTO account_recovery (recovery_id, actor_id) VALUES (:id, :a)")
                    .param("id", id).param("a", actor.actorId()).update();
        } catch (DuplicateKeyException e) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.RECOVERY_OPEN);
        }
        return id;
    }

    /** 자기 회사의 끝나지 않은 신고. */
    List<Open> open(Actor operator) {
        return jdbc.sql("""
                SELECT r.recovery_id, r.actor_id, r.status, r.reported_at, r.approved_by
                FROM account_recovery r JOIN app_user u ON u.actor_id = r.actor_id
                WHERE u.tenant_id = :t AND r.status IN ('REPORTED', 'APPROVED') ORDER BY r.reported_at""")
                .param("t", operator.tenantId()).query(Open.class).list();
    }

    /** 승인해도 계정은 열리지 않는다. 등록 번호를 발급할 수 있게 될 뿐이다. */
    void approve(Actor approver, UUID recoveryId, String reason, AuditEvent ev) {
        accounts.lockUnchanged(approver);
        String subject = jdbc.sql("""
                SELECT r.actor_id FROM account_recovery r JOIN app_user u ON u.actor_id = r.actor_id
                WHERE r.recovery_id = :id AND u.tenant_id = :t""")
                .param("id", recoveryId).param("t", approver.tenantId()).query(String.class).optional()
                .orElseThrow(() -> new LabException(HttpStatus.NOT_FOUND, ReasonCode.RECOVERY_NOT_FOUND));
        ev.recovery(recoveryId, subject);
        if (subject.equals(approver.actorId())) { // 신고하면 자기 세션도 막히므로 보통은 여기까지 오지 못한다. DB 도 막는다
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.SELF_APPROVAL);
        }
        int approved = jdbc.sql("""
                UPDATE account_recovery SET status = 'APPROVED', approved_by = :by, approved_at = now(), approve_reason = :reason
                WHERE recovery_id = :id AND status = 'REPORTED'""")
                .param("by", approver.actorId()).param("reason", reason).param("id", recoveryId).update();
        if (approved == 0) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.RECOVERY_NOT_PENDING);
        }
    }

    /**
     * 새 휴대폰을 확인할 때 부른다. 승인된 신고가 있으면 끝낸다. 계정을 여는 것은 {@link #reopen} 이다.
     * 전에 계정은 열렸는데 여기를 확정하지 못했다면 상태가 이미 ACTIVE 다. 그때도 남은 신고를 끝낸다.
     */
    Optional<UUID> complete(Actor actor, AuditEvent ev) {
        boolean recovering = actor.state() == Actor.State.RECOVERING;
        if (!recovering) {
            accounts.lockUnchanged(actor); // 복구 중일 때 잡으면 EAM 이 사본에 쓰지 못한다. 그때는 EAM 이 세대 번호를 확인한다
        }
        Optional<UUID> done = jdbc.sql("""
                UPDATE account_recovery SET status = 'COMPLETED', completed_at = now()
                WHERE actor_id = :a AND status = 'APPROVED' RETURNING recovery_id""")
                .param("a", actor.actorId()).query(UUID.class).optional();
        if (done.isEmpty() && recovering) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.RECOVERY_NOT_PENDING);
        }
        done.ifPresent(id -> {
            ev.recovery(id, actor.actorId());
            notice("RECOVERY_COMPLETED", actor, id);
        });
        return done;
    }

    /**
     * EAM 에 요청해 계정을 다시 연다. 다른 저장이 모두 성공한 뒤, 확정하기 바로 전에 부른다.
     * 그래서 실패하면 전부 취소되고, 이것만 성공하고 확정에 실패하면 쓸 수 있는 OTP 가 없어 로그인은 안 된다 (DESIGN.md 23.4절).
     */
    void reopen(Actor actor, UUID recoveryId) {
        if (actor.state() == Actor.State.RECOVERING
                && !eam.change("REOPEN", "reopen:" + recoveryId, actor.actorId(), actor.actorId(), actor.epoch(), null).allowed()) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.RECOVERY_NOT_PENDING);
        }
    }

    /** 보낼 알림을 저장한다. 실제로 보내는 일은 lab.py notify 가 한다. */
    void notice(String kind, Actor actor, UUID recoveryId) {
        try {
            jdbc.sql("INSERT INTO notice (event_id, actor_id, kind, recovery_id) VALUES (:id, :a, :kind, :r)")
                    .param("id", UUID.randomUUID()).param("a", actor.actorId()).param("kind", kind).param("r", recoveryId).update();
        } catch (DataAccessException e) {
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.NOTICE_UNAVAILABLE);
        }
    }
}
