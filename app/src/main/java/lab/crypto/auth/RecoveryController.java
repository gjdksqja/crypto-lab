package lab.crypto.auth;

import java.util.List;
import java.util.UUID;

import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.auth.Recoveries.Open;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * 기기 분실 신고와 승인 (DESIGN.md 21절). 승인 뒤의 재등록은 {@link OtpEnrollController} 가 한다.
 * <pre>
 * POST /auth/recovery                  {"ticket": "..."}  → 201, 신고 번호. 계정은 바로 막힌다
 * GET  /api/recoveries                 → 자기 회사의 끝나지 않은 신고 (로그인한 운영자)
 * POST /api/recoveries/{번호}/approve  {"reason": "..."}  → 204 (로그인한 다른 운영자)
 * </pre>
 */
@RestController
@ConditionalOnWebApplication
class RecoveryController {

    private static final Logger log = LoggerFactory.getLogger(RecoveryController.class);
    private static final int MAX_REASON = 200;

    private final LoginTickets tickets;
    private final Accounts accounts;
    private final Recoveries recoveries;
    private final TransactionTemplate tx;
    private final AuditLog audit;

    RecoveryController(LoginTickets tickets, Accounts accounts, Recoveries recoveries, TransactionTemplate tx, AuditLog audit) {
        this.tickets = tickets;
        this.accounts = accounts;
        this.recoveries = recoveries;
        this.tx = tx;
        this.audit = audit;
    }

    record ReportRequest(String ticket) {
    }

    record Reported(UUID recoveryId) {
    }

    record ApproveRequest(String reason) {
    }

    /** 막는 것을 먼저 EAM 에서 확정한다. 그 뒤에 신고, 알림, 감사 기록을 저장하지 못해도 차단은 남는다. */
    @PostMapping(CallerFilter.RECOVERY)
    @ResponseStatus(HttpStatus.CREATED)
    Reported report(@RequestHeader(CallerFilter.TENANT) String routeTenant, @RequestBody ReportRequest body) {
        AuditEvent ev = audit.begin("recovery.report", null);
        try {
            Actor actor = tickets.owner(body.ticket(), routeTenant, ev);
            UUID id = blockAndSave(actor);
            ev.recovery(id, actor.actorId());
            try {
                tx.executeWithoutResult(status -> {
                    recoveries.notice("RECOVERY_REPORTED", actor, id);
                    ev.saveAllowed();
                });
                ev.committed();
            } catch (RuntimeException e) {
                log.error("account blocked but not recorded: recovery_id={}", id);
                throw e;
            }
            return new Reported(id);
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } catch (RuntimeException e) {
            ev.notAllowed();
            throw e;
        } finally {
            ev.emit();
        }
    }

    private UUID blockAndSave(Actor actor) {
        try {
            recoveries.block(actor);
        } catch (LabException e) {
            if (e.status().is5xxServerError()) {
                log.error("account NOT blocked: actor={} cause={}", actor.actorId(), e.reasonCode());
            }
            throw e;
        }
        try {
            return tx.execute(status -> recoveries.save(actor));
        } catch (DataAccessException | TransactionException e) {
            log.error("account blocked but report not saved: actor={} cause={}", actor.actorId(), e.getClass().getSimpleName());
            throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.RECOVERY_NOT_SAVED);
        }
    }

    @GetMapping("/api/recoveries")
    List<Open> open(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor operator) {
        return recoveries.open(operator);
    }

    @PostMapping("/api/recoveries/{recoveryId}/approve")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void approve(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor operator, @PathVariable UUID recoveryId, @RequestBody ApproveRequest body) {
        AuditEvent ev = audit.begin("recovery.approve", operator).target(recoveryId);
        try {
            if (body.reason() == null || body.reason().isBlank() || body.reason().length() > MAX_REASON) {
                throw LabException.badRequest();
            }
            if (accounts.tenantBlocked(operator.tenantId())) {
                throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.TENANT_BLOCKED);
            }
            tx.executeWithoutResult(status -> {
                recoveries.approve(operator, recoveryId, body.reason(), ev);
                ev.saveAllowed();
            });
            ev.committed();
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } catch (RuntimeException e) {
            ev.notAllowed();
            throw e;
        } finally {
            ev.emit();
        }
    }
}
