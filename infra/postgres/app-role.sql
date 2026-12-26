-- 앱(Spring Boot 서버) 전용 계정 lab_app의 권한. `python scripts/lab.py migrate`가 schema.sql 다음에 실행한다.
-- 모두 회수한 뒤 필요한 것만 다시 준다. 새 테이블이나 기능을 추가하면 여기에 권한을 직접 적어야 한다.
-- 한 트랜잭션이라 실행 중인 앱은 권한이 빠진 중간 상태를 보지 않는다.

REVOKE ALL ON DATABASE cryptolab FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, lab_app;
REVOKE UPDATE (encrypt_count) ON dek FROM lab_app;

GRANT CONNECT ON DATABASE cryptolab TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

GRANT SELECT ON tenant, app_user, access_grant TO lab_app;  -- 허가는 조회만. 앱이 스스로 허가를 만들 수 없다
GRANT SELECT, INSERT ON record TO lab_app;
GRANT SELECT, INSERT, UPDATE (encrypt_count) ON dek TO lab_app;
