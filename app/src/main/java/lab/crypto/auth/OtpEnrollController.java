package lab.crypto.auth;

import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;

import lab.crypto.audit.AuditEvent;
import lab.crypto.audit.AuditLog;
import lab.crypto.auth.OtpCredentials.Fresh;
import lab.crypto.auth.OtpCredentials.Match;
import lab.crypto.auth.OtpCredentials.Status;
import lab.crypto.web.LabException;

import org.apache.commons.codec.binary.Base32;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * OTP 등록 (DESIGN.md 19.2절). 본인확인(대기표)과 관리자가 준 등록 번호가 모두 있어야 한다.
 * <pre>
 * POST /auth/otp/enroll   {"ticket": "...", "enroll_code": "..."} → 200 {"otpauth_uri": "..."}   이때 한 번만 보여 준다
 * POST /auth/otp/confirm  {"ticket": "...", "code": "123456"}     → 204                           이때부터 로그인할 수 있다
 * </pre>
 */
@RestController
@ConditionalOnWebApplication
class OtpEnrollController {

    private static final String ISSUER = "crypto-lab"; // 휴대폰 앱에 보이는 이름

    private final LoginTickets tickets;
    private final OtpCredentials otp;
    private final Accounts accounts;
    private final Recoveries recoveries;
    private final TransactionTemplate tx;
    private final AuditLog audit;

    OtpEnrollController(LoginTickets tickets, OtpCredentials otp, Accounts accounts, Recoveries recoveries,
            TransactionTemplate tx, AuditLog audit) {
        this.tickets = tickets;
        this.otp = otp;
        this.accounts = accounts;
        this.recoveries = recoveries;
        this.tx = tx;
        this.audit = audit;
    }

    record EnrollRequest(String ticket, String enrollCode) {
    }

    record ConfirmRequest(String ticket, String code) {
    }

    /** 비밀 값이 들어 있다. 로그에 찍혀도 드러나지 않게 한다. */
    record EnrollResult(String otpauthUri) {
        @Override
        public String toString() {
            return "EnrollResult[otpauthUri=***]";
        }
    }

    @PostMapping(CallerFilter.OTP_ENROLL)
    EnrollResult enroll(@RequestHeader(CallerFilter.TENANT) String routeTenant, @RequestBody EnrollRequest body) {
        AuditEvent ev = audit.begin("auth.otp.enroll", null);
        Fresh fresh = null;
        try {
            Actor actor = tickets.owner(body.ticket(), routeTenant, ev);
            otp.checkEnrollable(actor, body.enrollCode());
            Fresh created = fresh = otp.create(actor, ev);
            commit(ev, () -> {
                accounts.lockUnchanged(actor);
                otp.save(actor, body.enrollCode(), created);
            });
            return new EnrollResult("otpauth://totp/" + ISSUER + ":" + actor.actorId() + "?secret=" + new Base32().encodeToString(created.secret())
                    + "&issuer=" + ISSUER + "&algorithm=SHA1&digits=6&period=30");
        } catch (LabException e) {
            ev.fail(e);
            throw e;
        } catch (RuntimeException e) {
            ev.notAllowed();
            throw e;
        } finally {
            if (fresh != null) {
                Arrays.fill(fresh.secret(), (byte) 0);
            }
            ev.emit();
        }
    }

    @PostMapping(CallerFilter.OTP_CONFIRM)
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void confirm(@RequestHeader(CallerFilter.TENANT) String routeTenant, @RequestBody ConfirmRequest body) {
        AuditEvent ev = audit.begin("auth.otp.confirm", null);
        try {
            Actor actor = tickets.owner(body.ticket(), routeTenant, ev);
            Match match = otp.check(actor, Status.PENDING, body.code(), ev);
            try {
                tx.executeWithoutResult(status -> {
                    Optional<UUID> recovery = recoveries.complete(actor, ev);
                    otp.confirm(match);
                    ev.saveAllowed();
                    recovery.ifPresent(id -> recoveries.reopen(actor, id)); // 복구 중이던 계정이면 마지막에 연다
                });
                ev.committed();
            } catch (RuntimeException e) {
                if (!(e instanceof LabException denied && denied.status().is4xxClientError())) {
                    otp.forgive(match);
                }
                throw e;
            }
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

    /** 변경과 성공 기록을 함께 확정한다. */
    private void commit(AuditEvent ev, Runnable change) {
        tx.executeWithoutResult(status -> {
            change.run();
            ev.saveAllowed();
        });
        ev.committed();
    }
}
