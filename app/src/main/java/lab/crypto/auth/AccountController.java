package lab.crypto.auth;

import java.util.function.Supplier;

import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.auth.EamClient.Outcome;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * 계정 정지와 해제 (DESIGN.md 23.3절). 로그인한 운영자만 부를 수 있다. 되는지 안 되는지는 원본을 가진 EAM 이 정한다.
 * <pre>
 * POST /api/accounts/{사용자}/suspend  {"reason": "..."}  → 200 {"applied": true}   다음 요청부터 막힌다
 * POST /api/accounts/{사용자}/release  {"reason": "..."}  → 200 {"applied": true}   옛 세션은 살아나지 않는다
 * </pre>
 * applied 가 false 면 원본은 바뀌었지만 아직 업무 DB 에 반영되지 않았다. EAM 이 될 때까지 다시 쓴다.
 */
@RestController
@ConditionalOnWebApplication
class AccountController {

    private static final int MAX_REASON = 200;

    private final EamClient eam;
    private final Accounts accounts;
    private final TransactionTemplate tx;
    private final AuditLog audit;

    AccountController(EamClient eam, Accounts accounts, TransactionTemplate tx, AuditLog audit) {
        this.eam = eam;
        this.accounts = accounts;
        this.tx = tx;
        this.audit = audit;
    }

    record ChangeRequest(String reason) {
    }

    record Changed(boolean applied) {
    }

    /** 먼저 막는다. 감사 기록을 저장하지 못해 503 이 나가도 정지는 남고, EAM 에 기록이 있다. */
    @PostMapping("/api/accounts/{actorId}/suspend")
    Changed suspend(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor operator, @PathVariable String actorId, @RequestBody ChangeRequest body) {
        AuditEvent ev = audit.begin("account.suspend", operator).target(actorId);
        return recorded(ev, () -> {
            Outcome outcome = request("SUSPEND", operator, actorId, body);
            ev.account(outcome.applied()).allow();
            return new Changed(outcome.applied());
        });
    }

    /** 기록을 저장할 수 있을 때만 푼다. EAM 요청은 확정하기 바로 전에 보내고, 거부되면 기록도 취소된다. */
    @PostMapping("/api/accounts/{actorId}/release")
    Changed release(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor operator, @PathVariable String actorId, @RequestBody ChangeRequest body) {
        AuditEvent ev = audit.begin("account.release", operator).target(actorId);
        return recorded(ev, () -> {
            Outcome outcome = tx.execute(status -> {
                ev.saveAllowed();
                return request("RELEASE", operator, actorId, body);
            });
            ev.committed();
            return new Changed(outcome.applied());
        });
    }

    private Outcome request(String kind, Actor operator, String actorId, ChangeRequest body) {
        if (body.reason() == null || body.reason().isBlank() || body.reason().length() > MAX_REASON) {
            throw LabException.badRequest();
        }
        if (accounts.tenantBlocked(operator.tenantId())) {
            throw new LabException(HttpStatus.FORBIDDEN, ReasonCode.TENANT_BLOCKED);
        }
        Outcome outcome = eam.change(kind, kind.toLowerCase() + ":" + MDC.get(RequestIdFilter.MDC_KEY), operator.actorId(), actorId, null, body.reason());
        if (outcome.allowed()) {
            return outcome;
        }
        throw switch (outcome.reasonCode()) {
            case "ACCOUNT_NOT_FOUND" -> new LabException(HttpStatus.NOT_FOUND, ReasonCode.ACCOUNT_NOT_FOUND);
            case "SELF_NOT_ALLOWED" -> new LabException(HttpStatus.FORBIDDEN, ReasonCode.SELF_NOT_ALLOWED);
            case "NOT_OPERATOR" -> new LabException(HttpStatus.FORBIDDEN, ReasonCode.FORBIDDEN_ROLE);
            default -> new LabException(HttpStatus.CONFLICT, ReasonCode.ACCOUNT_NOT_CHANGEABLE);
        };
    }

    private static Changed recorded(AuditEvent ev, Supplier<Changed> action) {
        try {
            return action.get();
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
