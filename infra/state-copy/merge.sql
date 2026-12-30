-- 업무 DB 에서 실행한다. EAM 에서 읽은 것(:eam)에 OTP 번호, 신고 번호, 차단된 회사를 붙여 JSON 한 줄로 만든다.
SELECT jsonb_build_object(
    'format', 1,
    'as_of', e.doc->'as_of',
    'blocked', (SELECT coalesce(jsonb_object_agg(tenant_id, blocked_reason), '{}') FROM tenant WHERE blocked_at IS NOT NULL),
    'accounts', (SELECT jsonb_object_agg(a.key, a.value || jsonb_build_object(
            'credential_id', (SELECT credential_id FROM otp_credential o WHERE o.actor_id = a.key AND o.status = 'ACTIVE'),
            'recovery_id', (SELECT recovery_id FROM account_recovery r WHERE r.actor_id = a.key ORDER BY reported_at DESC LIMIT 1)))
        FROM jsonb_each(e.doc->'accounts') a))
FROM (SELECT :'eam'::jsonb AS doc) e;
