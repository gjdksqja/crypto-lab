-- 앱(Spring Boot 서버) 전용 계정 lab_app의 권한. `python scripts/lab.py migrate`가 schema.sql 다음에 실행한다.
-- 모두 회수한 뒤 필요한 것만 다시 준다. 새 테이블이나 기능을 추가하면 여기에 권한을 직접 적어야 한다.
-- 한 트랜잭션이라 실행 중인 앱은 권한이 빠진 중간 상태를 보지 않는다.

REVOKE ALL ON DATABASE cryptolab FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, lab_app;
REVOKE UPDATE (encrypt_count) ON dek FROM lab_app;

GRANT CONNECT ON DATABASE cryptolab TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

GRANT SELECT ON tenant, app_user, access_grant, service_state TO lab_app;  -- 허가는 조회만. 앱이 스스로 허가를 만들 수 없다
GRANT SELECT, INSERT ON record TO lab_app;
GRANT SELECT, INSERT, UPDATE (encrypt_count) ON dek TO lab_app;
GRANT SELECT, UPDATE (settings, version, updated_by, updated_at) ON tenant_setting TO lab_app;
GRANT SELECT, INSERT, DELETE ON used_login_token TO lab_app;
GRANT SELECT, INSERT, DELETE ON login_ticket TO lab_app;
GRANT SELECT, UPDATE (used_at) ON otp_enroll_code TO lab_app;  -- 등록 번호는 앱이 만들 수 없다
GRANT SELECT, INSERT, UPDATE (status, last_step, failed_count, locked_until, confirmed_at) ON otp_credential TO lab_app;
GRANT SELECT ON account_auth TO lab_app;  -- 원본은 EAM 에 있다. 바꿀 일이 있으면 EAM 에 요청한다
GRANT SELECT, INSERT, UPDATE (status, approved_by, approved_at, approve_reason, completed_at) ON account_recovery TO lab_app;
GRANT INSERT ON notice TO lab_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON spring_session, spring_session_attributes TO lab_app;

-- 재암호화 작업 전용 계정 lab_reencrypt. 웹 서버(lab_app)는 저장된 암호문을 수정할 수 없고, 이 계정만 할 수 있다.
-- 바꿀 수 있는 것은 dek_id, nonce, ct 뿐이다. 새 문서 추가, 문서 번호 수정, 사용자와 허가 조회는 할 수 없다.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM lab_reencrypt;
REVOKE UPDATE (dek_id, nonce, ct) ON record FROM lab_reencrypt;
REVOKE UPDATE (encrypt_count) ON dek FROM lab_reencrypt;

GRANT CONNECT ON DATABASE cryptolab TO lab_reencrypt;
GRANT USAGE ON SCHEMA public TO lab_reencrypt;

GRANT SELECT ON tenant TO lab_reencrypt;
GRANT SELECT, UPDATE (dek_id, nonce, ct) ON record TO lab_reencrypt;
GRANT SELECT, INSERT, UPDATE (encrypt_count) ON dek TO lab_reencrypt;

-- 감사 기록: 앱과 재암호화 작업은 추가만 한다. 자기가 남긴 기록도 읽거나 고칠 수 없다.
GRANT INSERT ON audit_event TO lab_app, lab_reencrypt;

-- 감사 조회 전용 계정 lab_audit. 감사 기록을 읽기만 하고 다른 표는 볼 수 없다.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM lab_audit;
GRANT CONNECT ON DATABASE cryptolab TO lab_audit;
GRANT USAGE ON SCHEMA public TO lab_audit;
GRANT SELECT ON audit_event TO lab_audit;

-- EAM 서비스 전용 계정 lab_eam (DESIGN.md 23절). 계정 정보의 사본만 고친다. 문서, 키, OTP 는 볼 수도 없고 어느 행도 지울 수 없다.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM lab_eam;
GRANT CONNECT ON DATABASE cryptolab TO lab_eam;
GRANT USAGE ON SCHEMA public TO lab_eam;
GRANT SELECT, INSERT, UPDATE ON account_auth TO lab_eam;
GRANT SELECT (actor_id, role), UPDATE (role) ON app_user TO lab_eam;
GRANT SELECT, INSERT, UPDATE (revoked_at) ON access_grant TO lab_eam;

-- 계정 상태 사본 전용 계정 lab_state (DESIGN.md 22.3절). 필요한 칸만 읽는다. 비밀 값과 문서는 볼 수 없다. 계정 상태와 역할은 EAM DB 에서 읽는다
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM lab_state;
GRANT CONNECT ON DATABASE cryptolab TO lab_state;
GRANT USAGE ON SCHEMA public TO lab_state;
GRANT SELECT (actor_id, status, credential_id) ON otp_credential TO lab_state;
GRANT SELECT (actor_id, recovery_id, reported_at) ON account_recovery TO lab_state;
GRANT SELECT (tenant_id, blocked_at, blocked_reason) ON tenant TO lab_state;
