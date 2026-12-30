package lab.crypto.auth;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import lab.crypto.audit.AuditEvent;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** 기기 분실 신고, 승인, 재개의 SQL (DESIGN.md 21절). 모두 트랜잭션 안에서 부른다. 순서와 감사 기록은 컨트롤러가 정한다. */
@Component
class Recoveries {

    private final JdbcClient jdbc;
    private final OtpCredentials otp;
    private final Accounts accounts;

    Recoveries(JdbcClient jdbc, OtpCredentials otp, Accounts accounts) {
        this.jdbc = jdbc;
        this.otp = otp;
        this.accounts = accounts;
    }

    record Open(UUID recoveryId, String actorId, String status, Instant reportedAt, String approvedBy) {
    }

    /** 계정을 막는다. 세대 번호가 올라 지금까지의 세션, 대기표, 예외 허가를 쓸 수 없게 된다. */
    UUID block(Actor actor) {
        int blocked = jdbc.sql("""
                UPDATE account_auth SET status = 'RECOVERING', epoch = epoch + 1, changed_at = now()
                WHERE actor_id = :a AND status = 'ACTIVE' AND epoch = :e""")
                .param("a", actor.actorId()).param("e", actor.epoch()).update();
        if (blocked == 0) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.RECOVERY_OPEN);
        }
        otp.revokeAll(actor);
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO account_recovery (recovery_id, actor_id) VALUES (:id, :a)")
                .param("id", id).param("a", actor.actorId()).update();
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

    /** 새 휴대폰을 확인할 때 부른다. 복구 중이던 계정이면 신고를 끝내고 다시 연다. 세대 번호는 내리지 않는다. */
    void reopen(Actor actor, AuditEvent ev) {
        if (actor.state() != Actor.State.RECOVERING) {
            accounts.lockUnchanged(actor);
            return;
        }
        int reopened = jdbc.sql("""
                UPDATE account_auth SET status = 'ACTIVE', changed_at = now()
                WHERE actor_id = :a AND status = 'RECOVERING' AND epoch = :e""")
                .param("a", actor.actorId()).param("e", actor.epoch()).update();
        UUID id = reopened == 0 ? null : jdbc.sql("""
                UPDATE account_recovery SET status = 'COMPLETED', completed_at = now()
                WHERE actor_id = :a AND status = 'APPROVED' RETURNING recovery_id""")
                .param("a", actor.actorId()).query(UUID.class).optional().orElse(null);
        if (id == null) {
            throw new LabException(HttpStatus.CONFLICT, ReasonCode.RECOVERY_NOT_PENDING);
        }
        ev.recovery(id, actor.actorId());
        notice("RECOVERY_COMPLETED", actor, id);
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
