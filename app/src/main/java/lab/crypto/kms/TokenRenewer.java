package lab.crypto.kms;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

import lab.crypto.LabProperties;
import lab.crypto.web.LabException;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * 앱이 쓰는 KMS 토큰의 기간을 스스로 연장한다 (DESIGN.md 20절). 발급, 권한, 폐기는 앱이 할 수 없다.
 *
 * <p>시작할 때 한 번, 그 뒤로는 정한 간격마다 연장한다. 실패하면 다음 확인 때 다시 한다. PC 를 켜면 KMS 가 잠긴 채로
 * 앱이 먼저 뜨는데, 이때 실패하고 12시간을 기다리면 매일 껐다 켜는 PC 에서는 한 번도 연장하지 못한다.
 */
@Component
@ConditionalOnWebApplication // 재암호화 작업은 잠깐 실행하고 끝난다
public class TokenRenewer {

    private static final Logger log = LoggerFactory.getLogger(TokenRenewer.class);
    /** 연장했는데도 이보다 적게 남았으면 더 늘릴 수 없는 토큰이다. 새로 발급해야 한다. */
    private static final Duration TOO_SHORT = Duration.ofDays(7);

    private final KmsRegistry kms;
    private final LabProperties props;
    private final LongSupplier nanoTime;
    private final Map<String, Long> renewedAt = new ConcurrentHashMap<>();

    @Autowired
    public TokenRenewer(KmsRegistry kms, LabProperties props) {
        this(kms, props, System::nanoTime);
    }

    TokenRenewer(KmsRegistry kms, LabProperties props, LongSupplier nanoTime) {
        this.kms = kms;
        this.props = props;
        this.nanoTime = nanoTime;
    }

    @Scheduled(fixedDelayString = "${lab.kms-token-check-interval}")
    void renewIfDue() {
        // 업무 요청이 아니라는 표시. KMS 감사 기록에서 따로 센다
        try (var tag = MDC.putCloseable(RequestIdFilter.MDC_KEY, "token-renew:" + props.instanceId())) {
            kms.all().forEach(this::renewIfDue);
        }
    }

    private void renewIfDue(String kmsId, Kms target) {
        Long last = renewedAt.get(kmsId);
        if (last != null && nanoTime.getAsLong() - last < props.kmsTokenRenewInterval().toNanos()) {
            return;
        }
        try {
            target.renewToken().ifPresent(remaining -> {
                if (remaining.compareTo(TOO_SHORT) < 0) {
                    log.warn("kms token cannot be extended further, issue a new one: kms={} remaining={}", kmsId, remaining);
                } else {
                    log.info("kms token renewed: kms={} remaining={}", kmsId, remaining);
                }
            });
            renewedAt.put(kmsId, nanoTime.getAsLong());
        } catch (LabException e) { // 남은 기간 동안은 지금 토큰을 계속 쓴다. 다른 토큰으로 넘어가지 않는다
            log.warn("kms token renewal failed: kms={} reason={}", kmsId, e.reasonCode());
        }
    }
}
