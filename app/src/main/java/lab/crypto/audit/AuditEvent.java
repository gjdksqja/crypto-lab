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
 * 업무 감사 이벤트 1건. 4회차 공통 형식의 최소판:
 * event_id, timestamp(UTC), request_id, instance_id, actor_id, actor_type, tenant_id, action, target_id,
 * kms_id, key_id/key_version, dek_id/dek_generation, dek_cache, kms_ops, result, reason_code.
 *
 * <p>원문 값, 평문 DEK, 토큰, API 키는 절대 넣지 않는다.
 */
public class AuditEvent {

    private final AuditLog sink;
    private final Map<String, Object> fields = new LinkedHashMap<>();
    private final List<String> kmsOps = new ArrayList<>();
    private boolean emitted;

    AuditEvent(AuditLog sink, String instanceId, String action, Actor actor) {
        this.sink = sink;
        fields.put("event_id", UUID.randomUUID().toString());
        fields.put("timestamp", Instant.now().toString());
        fields.put("request_id", MDC.get(RequestIdFilter.MDC_KEY));
        fields.put("instance_id", instanceId);
        fields.put("actor_id", actor == null ? null : actor.actorId());
        fields.put("actor_type", actor == null ? "anonymous" : "user");
        fields.put("tenant_id", actor == null ? null : actor.tenantId());
        fields.put("action", action);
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

    public void emit() {
        if (emitted) {
            return;
        }
        emitted = true;
        fields.putIfAbsent("result", "ERROR");
        fields.putIfAbsent("dek_cache", null);
        fields.put("kms_ops", List.copyOf(kmsOps));
        sink.write(fields);
    }
}
