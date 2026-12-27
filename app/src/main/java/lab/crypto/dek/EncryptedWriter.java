package lab.crypto.dek;

import java.security.GeneralSecurityException;

import lab.crypto.audit.AuditEvent;
import lab.crypto.dek.DekService.DekHandle;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 암호화해서 저장하는 모든 작업이 거치는 곳. 저장하는 순간에 그 데이터 키가 아직 현재 키인지 보장한다.
 *
 * <p>키 확인(UPDATE)과 저장을 한 트랜잭션으로 묶는다. UPDATE 가 dek 행을 잠그므로 세대 전환과 동시에 진행될 수 없다.
 * 전환이 먼저 확정됐으면 UPDATE 가 0건이 되고, 저장하지 않은 채 새 키로 다시 암호화한다.
 * KMS 호출과 암호화는 트랜잭션 밖에서 끝내 잠금 시간을 짧게 한다.
 *
 * <p>감사 기록도 같은 트랜잭션에서 저장한다. 기록 없는 저장도, 저장 없는 성공 기록도 생기지 않는다.
 */
@Component
public class EncryptedWriter {

    private static final int MAX_ATTEMPTS = 3;

    private final DekService deks;
    private final TransactionTemplate tx;

    public EncryptedWriter(DekService deks, TransactionTemplate tx) {
        this.deks = deks;
        this.tx = tx;
    }

    /** 받은 키로 암호화하고, 결과를 저장할 작업을 돌려준다. 다시 불리면 nonce 도 새로 만들어야 한다. */
    @FunctionalInterface
    public interface Encryptor {
        Runnable encrypt(DekHandle dek) throws GeneralSecurityException;
    }

    /** 실제로 저장에 쓴 키의 정보를 돌려준다 (평문 키는 이미 지워진 상태). */
    public DekHandle write(String tenantId, AuditEvent ev, Encryptor encryptor) {
        ev.notAllowed(); // 재암호화는 읽기에 성공한 상태로 들어온다
        for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
            ev.dekRetries(attempt);
            DekHandle dek = deks.forEncrypt(tenantId, ev);
            try {
                ev.dek(dek);
                Runnable save = encryptor.encrypt(dek);
                boolean saved = Boolean.TRUE.equals(tx.execute(status -> {
                    if (!deks.reserveEncryption(dek.dekId())) {
                        return false;
                    }
                    save.run();
                    ev.saveAllowed();
                    return true;
                }));
                if (saved) {
                    ev.committed();
                    return dek;
                }
            } catch (RuntimeException e) {
                ev.notAllowed();
                throw e;
            } catch (GeneralSecurityException e) {
                throw new LabException(HttpStatus.INTERNAL_SERVER_ERROR, ReasonCode.ENCRYPT_FAILED);
            } finally {
                dek.destroy();
            }
        }
        throw new LabException(HttpStatus.SERVICE_UNAVAILABLE, ReasonCode.DEK_SWITCHING);
    }
}
