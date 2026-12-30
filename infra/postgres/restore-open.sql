-- 복원한 DB 의 권한을 최신 계정 상태에 맞추고 서비스를 연다 (DESIGN.md 22.4절). scripts/backup.py 의 open_restored() 만 실행한다.
-- {state} 는 최신 계정 DB 에서 읽은 상태(JSON), {grants} 는 app-role.sql. 한 트랜잭션이라 정리만 되거나 열리기만 한 상태는 생기지 않는다.
BEGIN;

DO $$ BEGIN
    PERFORM FROM service_state WHERE hold AND verified IN ('complete', 'past') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION '문서 확인이 끝난 복구 중 상태가 아닙니다'; END IF;
END $$;

CREATE TEMP TABLE latest ON COMMIT DROP AS
SELECT key AS actor_id, value->>'status' AS status, (value->>'epoch')::int AS epoch, value->>'role' AS role,
       value->'phone_kept' AS phone_kept, value->>'last_report' AS last_report
FROM jsonb_each({state}::jsonb->'accounts');

-- 백업 뒤에 휴대폰이 그대로인가. 그사이 오른 세대 번호가 모두 휴대폰과 상관없는 일(정지 등)로 설명될 때만 그대로라고 본다.
-- 분실 신고로 올랐거나, 기록에 없이 올랐거나, 최신 쪽이 오히려 낮으면 아니다
CREATE TEMP TABLE phone ON COMMIT DROP AS
SELECT a.actor_id, l.epoch >= a.epoch AND l.epoch - a.epoch = (
           SELECT count(DISTINCT e::int) FROM jsonb_array_elements_text(l.phone_kept) e WHERE e::int > a.epoch AND e::int <= l.epoch) AS kept
FROM account_auth a JOIN latest l ON l.actor_id = a.actor_id;

-- 최신 상태에서도 쓸 수 있고 휴대폰까지 그대로인 계정만 ACTIVE 로 연다. 나머지는 모두 막힌 쪽이다
CREATE TEMP TABLE plan ON COMMIT DROP AS
SELECT a.actor_id, u.tenant_id, a.status AS before, u.role AS role_before, l.role, l.last_report AS source_request_id,
       greatest(a.epoch, coalesce(l.epoch, 0)) + 1 AS epoch, gen_random_uuid() AS recovery_id, coalesce(k.kept, false) AS phone_kept,
       CASE WHEN l.actor_id IS NULL OR 'DISABLED' IN (l.status, a.status) THEN 'DISABLED'
            WHEN l.status = 'SUSPENDED' THEN 'SUSPENDED'
            WHEN a.status IN ('ACTIVE', 'SUSPENDED') AND l.status = 'ACTIVE' AND k.kept THEN 'ACTIVE'
            ELSE 'RECOVERING' END AS after
FROM account_auth a
JOIN app_user u ON u.actor_id = a.actor_id
LEFT JOIN latest l ON l.actor_id = a.actor_id
LEFT JOIN phone k ON k.actor_id = a.actor_id;

-- 세대 번호가 오르므로 세션, 대기표, 예외 허가는 지우지 않아도 통하지 않는다. 남겨 둘 이유가 없는 것은 아래에서 지운다
UPDATE account_auth a SET status = p.after, epoch = p.epoch, changed_at = now() FROM plan p WHERE a.actor_id = p.actor_id;
UPDATE app_user u SET role = p.role FROM plan p WHERE u.actor_id = p.actor_id AND p.role IS NOT NULL AND u.role <> p.role;

UPDATE otp_credential o SET status = 'REVOKED' FROM plan p
WHERE o.actor_id = p.actor_id AND o.status <> 'REVOKED'
  AND (o.status = 'PENDING' OR p.after NOT IN ('ACTIVE', 'SUSPENDED') OR NOT p.phone_kept);
-- 백업 뒤에 쓴 숫자는 복원본에 쓴 기록이 없다. 지금 구간까지의 숫자는 모두 쓴 것으로 본다
UPDATE otp_credential SET last_step = greatest(last_step, floor(extract(epoch FROM now()) / 30)::bigint) WHERE status = 'ACTIVE';

-- 새 신고를 만들어 두면 다른 운영자의 승인과 재등록은 평소의 절차(21절) 그대로다
UPDATE account_recovery SET status = 'CANCELLED' WHERE status IN ('REPORTED', 'APPROVED');
INSERT INTO account_recovery (recovery_id, actor_id) SELECT recovery_id, actor_id FROM plan WHERE after = 'RECOVERING';

DELETE FROM spring_session;
DELETE FROM login_ticket;
DELETE FROM used_login_token;
DELETE FROM otp_enroll_code WHERE used_at IS NULL;

UPDATE tenant t SET blocked_at = CASE WHEN b.reason IS NOT NULL THEN coalesce(t.blocked_at, now()) END, blocked_reason = b.reason
FROM (SELECT t2.tenant_id, {state}::jsonb->'blocked'->>t2.tenant_id AS reason FROM tenant t2) b WHERE b.tenant_id = t.tenant_id;

INSERT INTO audit_event (event_id, at, instance_id, actor_id, actor_type, tenant_id, action, target_id, result, detail)
SELECT gen_random_uuid(), now(), 'restore', 'restore-job', 'system', tenant_id, 'restore.account', actor_id, 'ALLOW',
       jsonb_build_object('subject', actor_id, 'before', before, 'after', after, 'epoch', epoch, 'role_before', role_before,
                          'role', coalesce(role, role_before), 'source_request_id', source_request_id,
                          'recovery_id', CASE WHEN after = 'RECOVERING' THEN recovery_id END, 'kms_ops', '[]'::jsonb)
FROM plan;

{grants}

UPDATE service_state SET hold = false, reason = NULL, opened_at = clock_timestamp();

SELECT jsonb_build_object(
    'accounts', (SELECT jsonb_object_agg(actor_id, after) FROM plan),
    'phone_kept', (SELECT coalesce(jsonb_agg(actor_id ORDER BY actor_id) FILTER (WHERE phone_kept AND after IN ('ACTIVE', 'SUSPENDED')), '[]') FROM plan),
    'recoveries', (SELECT coalesce(jsonb_object_agg(actor_id, recovery_id), '{}') FROM plan WHERE after = 'RECOVERING'),
    'roles_changed', (SELECT count(*) FROM plan WHERE role <> role_before),
    'accounts_not_in_backup', (SELECT coalesce(jsonb_agg(l.actor_id), '[]') FROM latest l WHERE NOT EXISTS (SELECT FROM plan p WHERE p.actor_id = l.actor_id)));
COMMIT;
