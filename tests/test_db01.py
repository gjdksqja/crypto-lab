"""DB-01 — 앱 전용 DB 계정이 필요한 일만 할 수 있는지 확인한다 (기대 결과는 TESTS.md).

거부 시험은 lab_app 으로 접속해 트랜잭션 안에서 실행하고 항상 ROLLBACK 한다.
실행: .venv\\Scripts\\python -m pytest tests/test_db01.py -v
"""

from __future__ import annotations

import pytest

import lab

DENIED = {
    "테이블 삭제": "DROP TABLE record",
    "테이블 생성": "CREATE TABLE made_by_app (x int)",
    "테이블 변경": "ALTER TABLE record ADD COLUMN x int",
    "테이블 비우기": "TRUNCATE record",
    "암호문 수정": "UPDATE record SET ct = ct WHERE false",
    "문서 번호 수정": "UPDATE record SET doc_no = doc_no WHERE false",
    "문서 삭제": "DELETE FROM record WHERE false",
    "잠긴 데이터 키 수정": "UPDATE dek SET wrapped_dek = wrapped_dek WHERE false",
    "데이터 키 상태 수정": "UPDATE dek SET status = status WHERE false",
    "데이터 키 삭제": "DELETE FROM dek WHERE false",
    "사용자 추가": "INSERT INTO app_user (actor_id, tenant_id, api_key_sha256) VALUES ('x', 'tenant-a', 'x')",
    "사용자 회사 변경": "UPDATE app_user SET tenant_id = tenant_id WHERE false",
    "사용자 역할 변경": "UPDATE app_user SET role = role WHERE false",
    "회사 설정 추가": "INSERT INTO tenant_setting (tenant_id, settings) VALUES ('x', '{}')",
    "회사 설정 삭제": "DELETE FROM tenant_setting WHERE false",
    "설정의 회사 변경": "UPDATE tenant_setting SET tenant_id = tenant_id WHERE false",
    "회사 수정": "UPDATE tenant SET kek_name = kek_name WHERE false",
    "회사 차단 해제": "UPDATE tenant SET blocked_at = NULL, blocked_reason = NULL WHERE false",
    "예외 허가 추가": "INSERT INTO access_grant (actor_id, target_tenant_id, action, resource_type, scope, doc_no, "
                 "reason, granted_by, expires_at) VALUES ('alice', 'tenant-b', 'READ', 'contact', 'ONE', 'x', "
                 "'x', 'x', now() + interval '1 hour')",
    "예외 허가 연장": "UPDATE access_grant SET expires_at = expires_at WHERE false",
    "OTP 등록 번호 만들기": "INSERT INTO otp_enroll_code (code_sha256, actor_id, expires_at) VALUES ('x', 'alice', now())",
    "OTP 등록 번호의 주인 변경": "UPDATE otp_enroll_code SET actor_id = actor_id WHERE false",
    "잠긴 OTP 비밀 값 수정": "UPDATE otp_credential SET wrapped_secret = wrapped_secret WHERE false",
    "OTP 등록의 주인 변경": "UPDATE otp_credential SET actor_id = actor_id WHERE false",
    "OTP 등록 삭제": "DELETE FROM otp_credential WHERE false",
    "계정 상태 변경": "UPDATE account_auth SET status = status, epoch = epoch WHERE false",
    "계정 상태 행 추가": "INSERT INTO account_auth (actor_id) VALUES ('x')",
    "계정 상태 행 삭제": "DELETE FROM account_auth WHERE false",
    "분실 신고의 대상 변경": "UPDATE account_recovery SET actor_id = actor_id WHERE false",
    "분실 신고 삭제": "DELETE FROM account_recovery WHERE false",
    "알림을 보낸 것으로 표시": "UPDATE notice SET sent_at = now() WHERE false",
    "알림 삭제": "DELETE FROM notice WHERE false",
    "복구 중 해제": "UPDATE service_state SET hold = false WHERE false",
    "복구 상태 행 삭제": "DELETE FROM service_state WHERE false",
    "대기표 연장": "UPDATE login_ticket SET expires_at = expires_at WHERE false",
    "계정 생성": "CREATE ROLE made_by_app",
    "관리자로 전환": "SET ROLE lab",
    "서버 파일 읽기": "SELECT pg_read_file('PG_VERSION')",
    "서버 명령 실행": "COPY (SELECT 1) TO PROGRAM 'true'",
}
ALLOWED = {
    "문서 조회": "SELECT count(ct) FROM record",
    "데이터 키 조회": "SELECT count(wrapped_dek) FROM dek",
    "회사 설정 수정": "UPDATE tenant_setting SET settings = settings, version = version WHERE false",
    "사용 횟수 수정": "UPDATE dek SET encrypt_count = encrypt_count WHERE false",
}


def sqlstates(user: str, statements: dict[str, str], service: str = "postgres") -> dict[str, str]:
    """문장마다 별도 트랜잭션에서 실행하고 되돌린 뒤 SQLSTATE 를 돌려준다. 00000 = 성공."""
    script = []
    for i, sql in enumerate(statements.values()):
        script += ["BEGIN;", f"{sql} \\g /dev/null", f"\\echo @@{i} :SQLSTATE", "ROLLBACK;"]
    db = lab.read_env(lab.EAM_DB_ENV if service == "eam-db" else lab.PG_ENV)["POSTGRES_DB"]
    out = lab.compose("exec", "-T", service, "psql", "-U", user, "-d", db, "-q", "-t", "-A",
                      stdin="\n".join(script) + "\n", capture=True).stdout
    found = dict(line[2:].split(" ", 1) for line in out.splitlines() if line.startswith("@@"))
    return {name: found[str(i)] for i, name in enumerate(statements)}


@pytest.mark.scenario("DB-01", "앱 전용 DB 계정의 권한 경계")
def test_db01_app_role_boundary(evidence):
    # 앱이 실제로 이 계정으로 접속해 있는가 (요청을 한 번 보내 연결을 확실히 만든다)
    assert lab.create_record("alice", "DB-01 가상 문서")[0] == 201
    users = lab.psql("SELECT DISTINCT usename FROM pg_stat_activity "
                     "WHERE client_addr IS NOT NULL AND application_name LIKE 'PostgreSQL JDBC%';").splitlines()
    attrs = lab.psql("SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls "
                     "FROM pg_roles WHERE rolname = 'lab_app';")
    env_names = lab.compose("exec", "-T", "app-a", "sh", "-c", "env | cut -d= -f1", capture=True).stdout.split()
    has_admin_env = any(n.startswith("POSTGRES_") for n in env_names)
    evidence.step("앱의 DB 접속 계정", users=users, role_attributes=attrs, admin_credentials_in_app=has_admin_env)

    denied, allowed = sqlstates("lab_app", DENIED), sqlstates("lab_app", ALLOWED)
    # 대조군: 같은 방법으로 관리자가 실행하면 성공해야 "거부"가 권한 때문이라고 말할 수 있다
    harmless = {k: v for k, v in DENIED.items() if "WHERE false" in v}
    control = sqlstates("lab", harmless)
    evidence.step("lab_app 거부 시험", sqlstate=denied)
    evidence.step("lab_app 허용 시험", sqlstate=allowed)
    evidence.step("대조군: 관리자 계정으로 같은 문장", sqlstate=control)

    assert users == ["lab_app"]
    assert attrs == "f|f|f|f|f"
    assert "LAB_DB_USER" in env_names and not has_admin_env
    assert denied == dict.fromkeys(DENIED, "42501")
    assert allowed == dict.fromkeys(ALLOWED, "00000")
    assert control == dict.fromkeys(harmless, "00000")


@pytest.mark.scenario("DB-02", "재암호화 전용 DB 계정의 권한 경계")
def test_db02_reencrypt_role_boundary(evidence):
    denied = sqlstates("lab_reencrypt", {
        "문서 추가": "INSERT INTO record (record_id) VALUES (gen_random_uuid())",
        "문서 삭제": "DELETE FROM record WHERE false",
        "문서 번호 수정": "UPDATE record SET doc_no = doc_no WHERE false",
        "문서 회사 변경": "UPDATE record SET tenant_id = tenant_id WHERE false",
        "사용자 조회": "SELECT count(*) FROM app_user",
        "예외 허가 조회": "SELECT count(*) FROM access_grant",
        "데이터 키 상태 수정": "UPDATE dek SET status = status WHERE false",
        "회사 차단 해제": "UPDATE tenant SET blocked_at = NULL, blocked_reason = NULL WHERE false",
    })
    allowed = sqlstates("lab_reencrypt", {
        "암호문 교체": "UPDATE record SET dek_id = dek_id, nonce = nonce, ct = ct WHERE false",
        "문서 조회": "SELECT count(ct) FROM record",
    })
    evidence.step("lab_reencrypt 거부 시험", sqlstate=denied)
    evidence.step("lab_reencrypt 허용 시험", sqlstate=allowed)
    assert set(denied.values()) == {"42501"} and set(allowed.values()) == {"00000"}
