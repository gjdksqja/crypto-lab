-- EAM DB 에서 실행한다. 모든 계정의 지금 상태와, 읽기 시작한 시각.
-- as_of 는 실제보다 새것으로 보이지 않게 먼저 읽은 쪽(여기)의 시작 시각을 쓴다.
SELECT jsonb_build_object(
    'as_of', to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"+00:00"'),
    'accounts', (SELECT jsonb_object_agg(actor_id, jsonb_build_object('status', status, 'epoch', epoch, 'role', role)) FROM account));
