package lab.crypto.audit;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import lab.crypto.auth.Actor;
import lab.crypto.dek.DekService.DekHandle;
import lab.crypto.web.LabException;
import lab.crypto.web.RequestIdFilter;

import org.slf4j.MDC;

/**
 * 업무 감사 이벤트 1건:
 * event_id, timestamp(UTC), request_id, instance_id, actor_id, actor_type, tenant_id, action, target_id,
 * kms_id, key_id/key_version, dek_id/dek_generation, dek_cache, kms_ops, result, reason_code.
 *
 * <p>요청이 끝날 때 {@link #emit()} 을 한 번 부른다. 성공한 요청인데 기록하지 못하면 예외가 나서 결과가 나가지 않는다.
 * 문서를 저장하는 작업은 같은 트랜잭션 안에서 {@link #saveAllowed()} 로 먼저 기록한다.
 *
 * <p>원문 값, 평문 DEK, 토큰, API 키는 절대 넣지 않는다.
 */
public class AuditEvent {

    private final AuditLog sink;
    private final Map<String, Object> fields = new LinkedHashMap<>();
    private final List<String> kmsOps = new ArrayList<>();
    private boolean saved;
    private boolean emitted;

    AuditEvent(AuditLog sink, String instanceId, String action, Actor actor) {
        this.sink = sink;
        fields.put("event_id", UUID.randomUUID().toString());
        fields.put("timestamp", Instant.now().toString());
        fields.put("request_id", MDC.get(RequestIdFilter.MDC_KEY));
        fields.put("instance_id", instanceId);
        actor(actor);
        fields.put("action", action);
        via();
    }

    /** 요청한 사람. 로그인처럼 시작할 때는 모르고 나중에 알게 되는 경우에 다시 부른다. */
    public AuditEvent actor(Actor actor) {
        fields.put("actor_id", actor == null ? null : actor.actorId());
        fields.put("actor_type", actor == null ? "anonymous" : "user");
        fields.put("tenant_id", actor == null ? null : actor.tenantId());
        return this;
    }

    /** 중계 서버를 거친 요청이면 그 길을 남긴다. */
    public AuditEvent via() {
        String via = MDC.get(RequestIdFilter.VIA_KEY);
        if (via != null) {
            fields.put("via", via);
        }
        return this;
    }

    /** 사용자가 아니라 재암호화 같은 내부 작업이 한 일로 표시한다. */
    AuditEvent system() {
        fields.put("actor_type", "system");
        return this;
    }

    public AuditEvent target(Object targetId) {
        fields.put("target_id", targetId == null ? null : targetId.toString());
        return this;
    }

    public AuditEvent docNo(String docNo) {
        fields.put("doc_no", docNo);
        return this;
    }

    /** 다른 회사 자료를 요청했을 때의 대상 회사. tenant_id 는 요청한 사람의 회사다. */
    public AuditEvent targetTenant(String targetTenantId) {
        fields.put("target_tenant_id", targetTenantId);
        return this;
    }

    /** 다른 회사 자료 조회를 허용한 근거. */
    public AuditEvent grant(UUID grantId) {
        fields.put("grant_id", grantId.toString());
        return this;
    }

    /** 계정 복구. 신고, 승인, 완료를 신고 번호로 잇는다. subject 는 복구할 계정이다. */
    public AuditEvent recovery(UUID recoveryId, String subject) {
        fields.put("target_id", recoveryId.toString());
        fields.put("subject", subject);
        return this;
    }

    /** 계정 정지와 해제. applied 가 false 면 원본만 바뀌고 사본에는 아직 쓰지 못했다. */
    public AuditEvent account(boolean applied) {
        fields.put("applied", applied);
        return this;
    }

    public AuditEvent dek(DekHandle dek) {
        fields.put("kms_id", dek.kmsId());
        fields.put("key_id", dek.kekName());
        fields.put("key_version", dek.kekVersion());
        fields.put("dek_id", dek.dekId().toString());
        fields.put("dek_generation", dek.generation());
        return this;
    }

    /** 데이터 키를 캐시에서 찾았는지. 이 값이 없으면 키를 쓰는 단계까지 가지 않은 요청이다. */
    public void dekCache(boolean hit) {
        fields.put("dek_cache", hit ? "hit" : "miss");
    }

    /** 설정 변경의 이전 값과 새 값, 새 버전. */
    public AuditEvent change(Object before, Object after, int version) {
        fields.put("before", before);
        fields.put("after", after);
        fields.put("version", version);
        return this;
    }

    /** 저장하는 사이 키가 바뀌어 다시 암호화한 횟수. */
    public void dekRetries(int count) {
        fields.put("dek_retries", count);
    }

    /** 이번 요청에서 KMS 호출에 성공한 기록 (예: "unwrap:tenant-a-kek:v1"). 비어 있어도 캐시로 키를 썼을 수 있다. */
    public void kmsOp(String op, String kekName, int kekVersion) {
        kmsOps.add(op + ":" + kekName + ":v" + kekVersion);
    }

    public AuditEvent allow() {
        fields.put("result", "ALLOW");
        fields.put("reason_code", null);
        return this;
    }

    public AuditEvent fail(LabException e) {
        fields.put("result", e.status().is4xxClientError() ? "DENY" : "ERROR");
        fields.put("reason_code", e.reasonCode());
        return this;
    }

    /** 문서 저장과 같은 트랜잭션에서 성공을 기록한다. 실패하면 예외가 나서 문서 저장도 함께 취소된다. */
    public void saveAllowed() {
        allow();
        sink.save(complete());
    }

    /** {@link #saveAllowed()} 를 부른 트랜잭션이 확정됐다. */
    public void committed() {
        saved = true;
    }

    /** 아직 성공하지 않은 상태로 되돌린다. 트랜잭션이 취소됐는데 성공으로 남지 않게 한다. */
    public void notAllowed() {
        fields.remove("result");
    }

    public void emit() {
        if (emitted) {
            return;
        }
        emitted = true;
        LabException refused = null;
        if (!saved) {
            try {
                sink.save(complete());
            } catch (LabException e) {
                // 거부와 오류는 원래 사유로 나간다. 성공만 막는다
                if ("ALLOW".equals(fields.get("result"))) {
                    fail(e);
                    refused = e;
                }
            }
        }
        sink.print(fields);
        if (refused != null) {
            throw refused;
        }
    }

    private Map<String, Object> complete() {
        fields.putIfAbsent("result", "ERROR");
        fields.putIfAbsent("dek_cache", null);
        fields.put("kms_ops", List.copyOf(kmsOps));
        return fields;
    }
}
