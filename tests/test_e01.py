"""E01~E04, E06, E07 — 계정의 원본은 EAM 에 있고, 업무 DB 에는 사본만 있다 (기대 결과는 TESTS.md, 설계는 DESIGN.md 23절).

E05(업무 DB 복원)는 test_g01.py 가 확인한다.
실행: .venv\\Scripts\\python -m pytest tests/test_e01.py -v
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest

import idp
import lab
from conftest import RUN_ID, server_log
from idp import audit_rows, call, confirm, enroll, enter, fresh_code, id_token, identify, login, reset_account, secret_of, sessions, totp
from test_c01 import answer, approve, direct, epoch, on_both, report, state, ticket
from test_db01 import sqlstates
from test_iso import can_connect

BOSS, OTHER_BOSS, TARGET = "oscar", "olga", "alice"
OK, GONE, SUSPENDED = (200, None), (401, "SESSION_REVOKED"), (403, "ACCOUNT_SUSPENDED")
NONE = "/api/records/by-doc-no/none"  # 들어갈 수 있으면 404, 아니면 401 이나 403
ENTERED = (404, "RECORD_NOT_FOUND")


@pytest.fixture(autouse=True)
def accounts():
    yield
    for actor in (TARGET, BOSS, OTHER_BOSS):
        reset_account(actor)


def move(action: str, actor: str, cookie: str | None, reason: str = "E 시험: 도용 확인"):
    return call("POST", f"/route-T1/api/accounts/{actor}/{action}", {"reason": reason}, cookie=cookie)


def origin(actor: str) -> str:
    return lab.psql(f"SELECT status, epoch FROM account WHERE actor_id = '{actor}';", service="eam-db")


def copied(actor: str) -> str:
    return lab.psql(f"SELECT status, epoch FROM account_auth WHERE actor_id = '{actor}';")


def changes(where: str) -> list[dict]:
    return [json.loads(x) for x in lab.psql(f"SELECT row_to_json(c) FROM change_log c WHERE {where} ORDER BY at;", service="eam-db").splitlines()]


def as_app(**body) -> tuple[int, dict]:
    """앱의 키로 EAM 에 직접 보낸다. 앱이 틀린 요청을 보내더라도 EAM 이 막는지 보기 위해서다."""
    return lab.http("POST", f"{lab.EAM}/changes", body, headers={"X-Eam-Key": lab.read_env(lab.EAM_APP_ENV)["LAB_EAM_KEY"]})


@pytest.mark.scenario("E01", "앱은 사본을 고칠 수 없고, 변경 요청은 거부된 것까지 EAM 에 남는다")
def test_e01_requests_only(evidence):
    app = sqlstates("lab_app", {
        "계정 상태": "UPDATE account_auth SET status = status WHERE false", "세대 번호": "UPDATE account_auth SET epoch = epoch WHERE false",
        "역할": "UPDATE app_user SET role = role WHERE false", "예외 허가": "UPDATE access_grant SET expires_at = expires_at WHERE false",
        "허가 추가": "INSERT INTO access_grant (grant_id) VALUES (gen_random_uuid())"})
    service = sqlstates("lab_eam", {
        "문서 조회": "SELECT count(*) FROM record", "데이터 키 조회": "SELECT count(*) FROM dek", "OTP 조회": "SELECT count(*) FROM otp_credential",
        "API 키 해시 조회": "SELECT api_key_sha256 FROM app_user", "계정 상태 삭제": "DELETE FROM account_auth WHERE false"})
    log_kept = sqlstates("eam_service", {
        "요청 기록 수정": "UPDATE change_log SET result = result WHERE false", "요청 기록 삭제": "DELETE FROM change_log WHERE false",
        "계정 삭제": "DELETE FROM account WHERE false"}, "eam-db")
    evidence.step("DB 권한 (42501 = 거부)", app_on_copy=app, eam_on_business_db=service, eam_on_own_log=log_kept)
    assert {*app.values(), *service.values(), *log_kept.values()} == {"42501"}

    base = {"actor_id": TARGET, "reason": "E01"}
    before = origin(TARGET), copied(TARGET)
    tried = {
        "일반 사용자가 정지 요청": as_app(**base, kind="SUSPEND", requested_by="amy", change_key=f"e01-{RUN_ID}-1"),
        "앱의 키로 역할 변경": as_app(**base, kind="SET_ROLE", role="OPERATOR", requested_by=TARGET, change_key=f"e01-{RUN_ID}-2"),
        "앱의 키로 허가 발급": as_app(**base, kind="GRANT", requested_by="manager", change_key=f"e01-{RUN_ID}-3",
                                grant={"target_tenant_id": "tenant-b", "resource_type": "contact", "hours": 1}),
        "옛 세대 번호로 분실 신고": as_app(**base, kind="REPORT_LOST", requested_by=TARGET, epoch=0, change_key=f"e01-{RUN_ID}-4"),
        "남의 분실 신고": as_app(**base, kind="REPORT_LOST", requested_by="amy", epoch=epoch(TARGET), change_key=f"e01-{RUN_ID}-5"),
    }
    codes = {k: (s, b["result"], b["reason_code"]) for k, (s, b) in tried.items()}
    logged = [(e["requested_by"], e["result"], e["reason_code"]) for e in changes(f"change_key LIKE 'e01-{RUN_ID}-%'")]
    evidence.step("EAM 이 거부한 요청", results=codes, logged=logged)
    assert [c[2] for c in codes.values()] == ["NOT_OPERATOR", "KIND_NOT_ALLOWED", "KIND_NOT_ALLOWED", "STALE_STATE", "NOT_OWNER"]
    assert len(logged) == 5 and {x[1] for x in logged} == {"DENY"} and (origin(TARGET), copied(TARGET)) == before

    no_key = {name: lab.http("POST", f"{lab.EAM}/changes", {"kind": "DISABLE"}, headers=h)[0] for name, h in
              {"키 없음": {}, "틀린 키": {"X-Eam-Key": "x" * 43}, "중계 서버의 키": {"X-Eam-Key": lab.read_env(lab.RELAY_ENV)["LAB_RELAY_KEY"]}}.items()}
    def reach(source: str, host: str, port: int) -> bool:
        return can_connect(f"crypto-lab-{source}-1", host, port, bash=source != "postgres")

    apart = {"중계 서버 -> EAM": reach("relay", "eam", 8080), "중계 서버 -> 계정 DB": reach("relay", "eam-db", 5432), "앱 -> 계정 DB": reach("app-a", "eam-db", 5432),
             "업무 DB -> 계정 DB": reach("postgres", "eam-db", 5432)}
    evidence.step("EAM 에 닿을 수 있는가", http_without_app_key=no_key, connected=apart, app_to_eam=reach("app-a", "eam", 8080))
    assert set(no_key.values()) == {401} and not any(apart.values()) and reach("app-a", "eam", 8080)

    key = f"suspend:e01-{RUN_ID}"
    twice = [as_app(kind="SUSPEND", actor_id=TARGET, requested_by=BOSS, reason="E01", change_key=key)[1] for _ in range(2)]
    reused = as_app(kind="SUSPEND", actor_id="amy", requested_by=BOSS, reason="E01", change_key=key)[1]
    rows = changes(f"change_key = '{key}'")
    evidence.step("같은 번호로 두 번, 다른 계정에 같은 번호", first_two=[(r["result"], r["applied"]) for r in twice], other=reused["reason_code"],
                  logged=[(r["actor_id"], r["result"]) for r in rows], epoch_up=epoch(TARGET) - int(before[0].split("|")[1]))
    assert twice[0]["change_id"] == twice[1]["change_id"] and reused["reason_code"] == "KEY_REUSED"
    assert [(r["actor_id"], r["result"]) for r in rows] == [(TARGET, "ALLOW"), ("amy", "DENY")] and epoch(TARGET) == int(before[0].split("|")[1]) + 1


@pytest.mark.scenario("E02", "운영자가 정지하면 다음 요청부터 막히고, 다른 운영자만 풀 수 있다")
def test_e02_suspend_and_release(evidence):
    doc = f"E02-{RUN_ID}"
    assert lab.create_record("bob", "E02 가상 문서", doc_no=doc)[0] == 201
    lab.grant_access(TARGET, "tenant-b", "E02 시험", "manager", doc_no=doc)
    grant_path = f"/api/tenants/tenant-b/records/by-doc-no/{doc}"
    boss, other, member, old = (login(id_token(a)).cookie for a in (BOSS, OTHER_BOSS, "amy", TARGET))
    t = ticket(TARGET)
    key = {"Authorization": f"Bearer {lab.api_keys()[TARGET]['api_key']}"}

    def access() -> dict:
        return {"세션 A, B": on_both(NONE, old), "예외 허가": answer(direct("app-a", "GET", grant_path, cookie=old)),
                "API 키": answer(call("GET", NONE, headers=key, base=lab.APP_A))}

    boss_key = {"Authorization": f"Bearer {lab.api_keys()[BOSS]['api_key']}"}
    refused = {"일반 사용자": move("suspend", TARGET, member), "자기 자신": move("suspend", BOSS, boss), "다른 회사 사람": move("suspend", "bob", boss),
               "없는 사람": move("suspend", "nobody", boss), "사유 없음": move("suspend", TARGET, boss, " "),
               "정지하지 않은 계정 해제": move("release", TARGET, boss),
               "운영자의 API 키": call("POST", f"/api/accounts/{TARGET}/suspend", {"reason": "x"}, headers=boss_key, base=lab.APP_A)}
    before = access()
    evidence.step("거부할 요청", results={k: answer(r) for k, r in refused.items()}, still=before)
    assert [answer(r) for r in refused.values()] == [(403, "FORBIDDEN_ROLE"), (403, "SELF_NOT_ALLOWED"), (404, "ACCOUNT_NOT_FOUND"), (404, "ACCOUNT_NOT_FOUND"),
                                                     (400, "BAD_REQUEST"), (409, "ACCOUNT_NOT_CHANGEABLE"), (403, "FORBIDDEN_ROLE")]
    assert before == {"세션 A, B": [ENTERED] * 2, "예외 허가": OK, "API 키": ENTERED}

    done = move("suspend", TARGET, boss)
    after = access() | {"받아 둔 대기표": answer(enter(t, fresh_code(TARGET))), "새 로그인": answer(login(id_token(TARGET)))}
    evidence.step("정지 직후", applied=done.body, results=after, origin=origin(TARGET), copy=copied(TARGET))
    assert done.body == {"applied": True} and origin(TARGET) == copied(TARGET) and copied(TARGET).startswith("SUSPENDED")
    assert after == {"세션 A, B": [GONE] * 2, "예외 허가": GONE, "API 키": SUSPENDED, "받아 둔 대기표": (401, "LOGIN_TICKET_INVALID"), "새 로그인": SUSPENDED}

    released = move("release", TARGET, other)
    fresh = login(id_token(TARGET)).cookie
    result = {"옛 세션": on_both(NONE, old), "새 세션": on_both(NONE, fresh), "옛 예외 허가": answer(direct("app-a", "GET", grant_path, cookie=fresh))}
    evidence.step("다른 운영자가 해제", http=released.status, results=result)
    assert released.body == {"applied": True} and result == {"옛 세션": [GONE] * 2, "새 세션": [ENTERED] * 2, "옛 예외 허가": (403, "FORBIDDEN_TENANT")}

    chain = []
    for r in (done, released):
        app = [e for e in audit_rows(r.request_id) if e["action"].startswith("account.")]
        eam = changes(f"request_id = '{r.request_id}'")
        assert len(app) == len(eam) == 1
        chain.append([app[0]["action"], app[0]["actor_id"], app[0]["target_id"], eam[0]["kind"], eam[0]["requested_by"], eam[0]["actor_id"],
                      eam[0]["before"]["status"], eam[0]["after"]["status"], eam[0]["reason"]])
    denied = [e["reason_code"] for r in list(refused.values())[1:3] for e in changes(f"request_id = '{r.request_id}'")]
    evidence.step("앱의 감사 기록과 EAM 의 기록이 같은 요청 번호로 이어짐", chain=chain, denied_in_eam=denied)
    why = "E 시험: 도용 확인"
    assert chain == [["account.suspend", BOSS, TARGET, "SUSPEND", BOSS, TARGET, "ACTIVE", "SUSPENDED", why],
                     ["account.release", OTHER_BOSS, TARGET, "RELEASE", OTHER_BOSS, TARGET, "SUSPENDED", "ACTIVE", why]]
    assert denied == ["SELF_NOT_ALLOWED", "ACCOUNT_NOT_FOUND"]

    assert lab.create_record("carol", "E02 가상 문서", doc_no=doc)[0] == 201
    carol = {"Authorization": f"Bearer {lab.api_keys()['carol']['api_key']}"}
    assert lab.block_tenant("tenant-c", "E02 시험") and not lab.block_tenant("tenant-c", "두 번째")
    blocked = answer(call("GET", f"/api/records/by-doc-no/{doc}", headers=carol, base=lab.APP_A))
    assert lab.unblock_tenant("tenant-c") and not lab.unblock_tenant("tenant-c")
    logged = [(x["kind"], x["result"]) for x in changes("tenant_id = 'tenant-c'")[-4:]]
    evidence.step("회사 긴급 차단도 EAM 을 거침", blocked=blocked, logged=logged)
    assert blocked == (403, "TENANT_BLOCKED") and logged == [("BLOCK", "ALLOW"), ("BLOCK", "DENY"), ("UNBLOCK", "ALLOW"), ("UNBLOCK", "DENY")]

    hidden = [t, *(c.split("=", 1)[1] for c in (boss, other, member, old, fresh)), *(k["api_key"] for k in lab.api_keys().values()),
              lab.read_env(lab.EAM_APP_ENV)["LAB_EAM_KEY"], json.loads(lab.EAM_ADMIN_FILE.read_text(encoding="utf-8"))["key"]]
    texts = {"EAM 기록": lab.psql("SELECT c::text FROM change_log c;", service="eam-db"), "EAM 로그": "\n".join(server_log("eam")) + lab.compose("logs", "eam", capture=True).stdout,
             "증거": json.dumps(evidence.data, ensure_ascii=False)}
    found = {k: sum(v in text for v in hidden) for k, text in texts.items()}
    evidence.step("비밀 값 검색", searched=len(hidden), found=found, log_has_request=done.request_id in texts["EAM 로그"])
    assert set(found.values()) == {0} and done.request_id in texts["EAM 로그"]


@pytest.mark.scenario("E02-lost", "정지된 사람이 휴대폰까지 잃어버렸으면 분실 절차로 넘어가고, 정지 해제로는 열리지 않는다")
def test_e02_suspended_then_lost(evidence):
    boss, old = login(id_token(BOSS)).cookie, login(id_token(TARGET)).cookie
    assert move("suspend", TARGET, boss).status == 200
    reported = report(TARGET)
    released = move("release", TARGET, boss)
    steps = {"정지된 뒤 분실 신고": (reported.status, reported.reason), "정지 해제로 열기": answer(released), "옛 세션": on_both(NONE, old)}
    evidence.step("정지 → 분실 신고 → 해제 시도", results=steps, state=state(TARGET), kinds=[x["kind"] for x in changes(f"actor_id = '{TARGET}'")][-3:])
    assert steps == {"정지된 뒤 분실 신고": (201, None), "정지 해제로 열기": (409, "ACCOUNT_NOT_CHANGEABLE"), "옛 세션": [GONE] * 2}
    assert state(TARGET) == "RECOVERING|REPORTED"


@pytest.mark.scenario("E03", "사본에 쓰지 못하면 반영 안 됨으로 답하고, 쓸 수 있게 되면 저절로 반영한다")
def test_e03_applied_later(evidence):
    boss, old = login(id_token(BOSS)).cookie, login(id_token(TARGET)).cookie
    lab.psql("REVOKE UPDATE ON account_auth FROM lab_eam;")
    try:
        done = move("suspend", TARGET, boss)
        during = {"applied": done.body.get("applied"), "origin": origin(TARGET).split("|")[0], "copy": copied(TARGET).split("|")[0], "old_session": on_both(NONE, old)}
        noted = [e["detail"]["applied"] for e in audit_rows(done.request_id) if e["action"] == "account.suspend"]
    finally:
        lab.psql("GRANT UPDATE ON account_auth TO lab_eam;")
    evidence.step("사본에 쓸 수 없는 동안 정지", http=done.status, **during, applied_in_audit=noted)
    assert during == {"applied": False, "origin": "SUSPENDED", "copy": "ACTIVE", "old_session": [ENTERED] * 2} and noted == [False]
    started = time.monotonic()
    lab.wait_for("사본 반영", lambda: copied(TARGET) == origin(TARGET), timeout=15, interval=0.2)
    seconds, after = round(time.monotonic() - started, 1), on_both(NONE, old)
    evidence.step("쓸 수 있게 된 뒤", seconds=seconds, old_session=after)
    assert after == [GONE] * 2


@pytest.mark.scenario("E04", "EAM 이 멈춰도 로그인과 업무는 계속되고, 계정 변경만 실패한다")
def test_e04_eam_down(evidence):
    boss, old = login(id_token(BOSS)).cookie, login(id_token(TARGET)).cookie
    t, code, before = ticket(TARGET), fresh_code(TARGET), (origin(TARGET), copied(TARGET))
    lab.compose("stop", "eam", capture=True)
    try:
        during = {"업무": on_both(NONE, old), "새 로그인": answer(enter(t, code)), "정지": answer(move("suspend", TARGET, boss)),
                  "분실 신고": answer(report(TARGET))}
        kept = (origin(TARGET), copied(TARGET)) == before
    finally:
        lab.compose("start", "eam", capture=True)
        lab.wait_for("EAM", lambda: lab.http("GET", f"{lab.EAM}/health")[0] == 200, interval=0.3)
    evidence.step("EAM 이 멈춘 동안", results=during, account_unchanged=kept)
    assert during == {"업무": [ENTERED] * 2, "새 로그인": OK, "정지": (503, "EAM_UNAVAILABLE"), "분실 신고": (503, "EAM_UNAVAILABLE")} and kept
    done = move("suspend", TARGET, boss)
    evidence.step("돌아온 뒤 다시 정지", http=done.status, applied=done.body.get("applied"), old_session=on_both(NONE, old))
    assert done.body == {"applied": True} and on_both(NONE, old) == [GONE] * 2


@pytest.mark.scenario("E06", "두 DB 사이에서 중간에 멈춰도 계정이 잘못 열리지 않는다")
def test_e06_half_done(evidence):
    boss, old = login(id_token(BOSS)).cookie, login(id_token(OTHER_BOSS)).cookie
    recovery = report(OTHER_BOSS).body["recovery_id"]
    assert approve(recovery, boss).status == 204
    t = ticket(OTHER_BOSS)
    secret = secret_of(enroll(t, lab.issue_enroll_code(OTHER_BOSS)))

    def otp_state() -> str:
        return lab.psql(f"SELECT status, failed_count FROM otp_credential WHERE actor_id = '{OTHER_BOSS}' AND status <> 'REVOKED';")

    lab.compose("stop", "eam", capture=True)
    try:
        r = confirm(t, totp(secret))
    finally:
        lab.compose("start", "eam", capture=True)
        lab.wait_for("EAM", lambda: lab.http("GET", f"{lab.EAM}/health")[0] == 200, interval=0.3)
    evidence.step("새 휴대폰을 확인할 때 EAM 이 멈춤", http=r.status, reason=r.reason, state=state(OTHER_BOSS), otp=otp_state())
    assert answer(r) == (503, "EAM_UNAVAILABLE") and state(OTHER_BOSS) == "RECOVERING|APPROVED" and otp_state() == "PENDING|0"

    # EAM 이 계정을 연 뒤, 업무 DB 가 확정하는 순간에 실패하게 만든다
    lab.psql("CREATE FUNCTION e06_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'E06'; END $$; "
             "CREATE CONSTRAINT TRIGGER e06 AFTER INSERT ON notice DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION e06_fail();")
    try:
        r = confirm(t, totp(secret))
    finally:
        lab.psql("DROP TRIGGER e06 ON notice; DROP FUNCTION e06_fail();")
    entered = answer(enter(ticket(OTHER_BOSS), totp(secret)))
    evidence.step("EAM 은 열었는데 업무 DB 확정에 실패", http=r.status, state=state(OTHER_BOSS), origin=origin(OTHER_BOSS).split("|")[0], otp=otp_state(),
                  login=entered, old_session=on_both("/api/settings", old))
    assert r.status >= 500 and state(OTHER_BOSS) == "ACTIVE|APPROVED" and otp_state() == "PENDING|0"
    assert entered == (403, "OTP_NOT_ENROLLED") and on_both("/api/settings", old) == [GONE] * 2

    r = confirm(t, totp(secret))
    reopened = changes(f"change_key = 'reopen:{recovery}'")
    idp._phones[OTHER_BOSS] = secret
    fresh = login(id_token(OTHER_BOSS)).cookie
    evidence.step("같은 등록으로 다시 확인", http=r.status, state=state(OTHER_BOSS), reopen_records=[x["result"] for x in reopened],
                  new_session=on_both("/api/settings", fresh), old_session=on_both("/api/settings", old))
    assert r.status == 204 and state(OTHER_BOSS) == "ACTIVE|COMPLETED" and [x["result"] for x in reopened] == ["ALLOW"]
    assert on_both("/api/settings", fresh) == [OK] * 2 and on_both("/api/settings", old) == [GONE] * 2


@contextmanager
def account_lock(actor: str):
    """로그인과 EAM 이 함께 쓰는 잠금을 시험이 먼저 잡는다. 묻는 SQL 한 줄마다 답 한 줄을 돌려주는 함수를 준다.
    EAM 은 이 잠금을 3초까지만 기다리므로 그 안에 풀어야 한다. 블록을 벗어나면 접속이 끊겨 저절로 풀린다."""
    env = lab.read_env(lab.PG_ENV)
    db = subprocess.Popen(["docker", "compose", "exec", "-T", "postgres", "psql", "-U", env["POSTGRES_USER"], "-d", env["POSTGRES_DB"], "-qtA"],
                          cwd=lab.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")

    def ask(sql: str) -> str:
        db.stdin.write(sql + "\n")
        db.stdin.flush()
        return db.stdout.readline().strip()

    try:
        assert ask(f"SELECT 'held' FROM (SELECT pg_advisory_lock(hashtextextended('account:{actor}', 0))) x;") == "held"
        yield ask
    finally:
        db.stdin.close()
        db.wait(10)
        db.stdout.close()


@pytest.mark.scenario("E07", "로그인이 계정을 확인한 뒤 저장하기 전에 정지가 끼어들어도 쓸 수 있는 세션이 남지 않는다")
def test_e07_suspended_while_logging_in(evidence):
    boss, other = login(id_token(BOSS)).cookie, login(id_token(OTHER_BOSS)).cookie
    waiting = ("SELECT count(*) FROM pg_locks w JOIN pg_locks h USING (locktype, database, classid, objid, objsubid) "
               "WHERE h.pid = pg_backend_pid() AND h.granted AND h.locktype = 'advisory' AND NOT w.granted;")

    def collide(*order: str) -> dict:
        """order 의 순서대로 잠금 앞에 줄을 세운 다음 한꺼번에 풀어 준다. PostgreSQL 은 기다린 순서대로 넘겨준다."""
        reset_account(TARGET)
        code, t, before = fresh_code(TARGET), ticket(TARGET), sessions()
        jobs = {"정지": lambda: move("suspend", TARGET, boss),
                "로그인": lambda: direct("app-a", "POST", "/auth/otp", {"ticket": t, "code": code})}
        with ThreadPoolExecutor(2) as pool, account_lock(TARGET) as ask:
            started, sent = time.monotonic(), {}
            for place, name in enumerate(order, 1):
                sent[name] = pool.submit(jobs[name])
                lab.wait_for(name, lambda: int(ask(waiting)) >= place or sent[name].done(), timeout=2, interval=0.02)
            queued, seen = int(ask(waiting)), ask(f"SELECT status FROM account_auth WHERE actor_id = '{TARGET}';")
            held = round(time.monotonic() - started, 2)
        entered, suspended = sent["로그인"].result(), sent["정지"].result()
        return {"entered": entered, "suspended": suspended, "new_sessions": len(sessions() - before), "queued": queued, "copy_while_waiting": seen,
                "held_seconds": held, "logged": [(e["action"], e["result"], e["reason_code"]) for e in audit_rows(entered.request_id)],
                "code_used": lab.psql(f"SELECT last_step > 0 FROM otp_credential WHERE actor_id = '{TARGET}' AND status = 'ACTIVE';") == "t"}

    def shown(r: dict) -> dict:
        return r | {"entered": answer(r["entered"]), "suspended": (r["suspended"].status, r["suspended"].body.get("applied"))}

    late = [collide("정지", "로그인") for _ in range(3)]
    evidence.step("정지가 먼저 줄 섬", rounds=[shown(r) for r in late])
    for r in late:
        assert (r["queued"], r["copy_while_waiting"], r["suspended"].body) == (2, "ACTIVE", {"applied": True})
        assert (answer(r["entered"]), r["new_sessions"], r["code_used"]) == (SUSPENDED, 0, False)
        assert r["logged"] == [("auth.login", "DENY", "ACCOUNT_SUSPENDED")]

    early = []
    for _ in range(3):
        r = collide("로그인", "정지")
        old = r["entered"].cookie
        r["session_after_suspend"] = old and on_both(NONE, old)
        r["released"] = move("release", TARGET, other).body
        r["session_after_release"] = old and on_both(NONE, old)
        early.append(r)
    evidence.step("로그인이 먼저 줄 섬", rounds=[shown(r) for r in early])
    for r in early:
        assert (r["queued"], r["suspended"].body, r["released"]) == (2, {"applied": True}, {"applied": True})
        assert (answer(r["entered"]), r["new_sessions"], r["code_used"]) == (OK, 1, True) and r["logged"] == [("auth.login", "ALLOW", None)]
        assert r["session_after_suspend"] == r["session_after_release"] == [GONE] * 2


@pytest.mark.scenario("C04-role", "운영자를 지정하면 지시한 사람과 이유가 남고, 빠뜨리면 지정되지 않는다")
def test_c04_role_needs_reason(evidence):
    actor, by, reason = "bob", "service-owner", f"C04 시험 {RUN_ID}: 회사 B에 운영자가 없음"

    def role() -> str:
        return lab.psql(f"SELECT role FROM app_user WHERE actor_id = '{actor}';")

    def cli(*args: str) -> int:
        return subprocess.run([sys.executable, str(lab.ROOT / "scripts" / "lab.py"), "set-role", "--actor", actor, "--role", "OPERATOR", *args],
                              capture_output=True, cwd=lab.ROOT).returncode

    assert role() == "MEMBER"
    try:
        exits = {"지시한 사람 없음": cli("--reason", reason), "이유 없음": cli("--by", by), "빈 이유": cli("--by", by, "--reason", " ")}
        keys = [f"c04-{RUN_ID}-{i}" for i in range(2)]
        direct_calls = [lab.eam_change("SET_ROLE", actor, by, key=k, role="OPERATOR", **extra)["reason_code"] for k, extra in zip(keys, ({}, {"reason": "  "}))]
        logged = [(x["result"], x["reason_code"]) for x in changes(f"change_key LIKE 'c04-{RUN_ID}-%'")]
        evidence.step("빠뜨린 요청", exit_codes=exits, eam=direct_calls, logged=logged, role=role())
        assert list(exits.values()) == [2, 2, 1] and direct_calls == ["REASON_REQUIRED"] * 2
        assert logged == [("DENY", "REASON_REQUIRED")] * 2 and role() == "MEMBER"

        done = cli("--by", by, "--reason", reason)
        rows = [(x["requested_by"], x["reason"], x["before"]["role"], x["after"]["role"]) for x in changes(f"kind = 'SET_ROLE' AND result = 'ALLOW' AND reason = '{reason}'")]
        evidence.step("둘 다 적은 요청", exit_code=done, logged=rows, role=role())
        assert done == 0 and rows == [(by, reason, "MEMBER", "OPERATOR")] and role() == "OPERATOR"
    finally:
        lab.eam_change("SET_ROLE", actor, "tests", role="MEMBER", reason="C04 시험 정리")
