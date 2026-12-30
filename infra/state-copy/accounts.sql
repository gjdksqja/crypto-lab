-- 지금의 계정 상태 전체를 JSON 한 줄로 만든다. 한 문장이라 모두 같은 순간의 값이다.
-- as_of 는 읽기 시작한 시각이다. 실제보다 새것으로 보이지 않게 끝난 시각을 쓰지 않는다.
SELECT jsonb_build_object(
    'format', 1,
    'as_of', to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"+00:00"'),
    'blocked', (SELECT coalesce(jsonb_object_agg(tenant_id, blocked_reason), '{}') FROM tenant WHERE blocked_at IS NOT NULL),
    'accounts', (SELECT jsonb_object_agg(a.actor_id, jsonb_build_object(
            'status', a.status, 'epoch', a.epoch, 'role', u.role,
            'credential_id', (SELECT credential_id FROM otp_credential o WHERE o.actor_id = a.actor_id AND o.status = 'ACTIVE'),
            'recovery_id', (SELECT recovery_id FROM account_recovery r WHERE r.actor_id = a.actor_id ORDER BY reported_at DESC LIMIT 1)))
        FROM account_auth a JOIN app_user u ON u.actor_id = a.actor_id));
