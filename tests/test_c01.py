"""C01, C02, C03, C05 — 휴대폰을 잃어버린 계정의 차단, 승인, 재등록 (기대 결과는 TESTS.md).

본인확인 기관, 휴대폰, 알림을 받는 쪽은 모사한다.
실행: .venv\\Scripts\\python -m pytest tests/test_c01.py -v
"""

from __future__ import annotations

import base64
import json
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import idp
import lab
from conftest import RUN_ID, server_log
from idp import ROUTES, audit_rows, call, confirm, enroll, enter, fresh_code, id_token, identify, login, now_step, reset_account, secret_of, same_sessions, sessions, totp

TARGET, APPROVER = "olga", "oscar"  # 같은 회사의 운영자 두 명
ROUNDS = 20
REVOKED, RECOVERING = (401, "SESSION_REVOKED"), (403, "ACCOUNT_RECOVERING")
TICKET_GONE = (401, "LOGIN_TICKET_INVALID")


@pytest.fixture(autouse=True)
def accounts():
    yield
    for actor in (TARGET, APPROVER, "alice", "amy", "bob"):
        reset_account(actor)


def answer(r) -> tuple:
    return r.status, r.reason


def route(actor: str) -> str:
    return ROUTES[lab.USERS[actor]]


def ticket(actor: str) -> str:
    return identify(id_token(actor), route(actor)).body["ticket"]


def report(actor: str, by_ticket: str | None = None):
    return call("POST", f"/{route(actor)}/auth/recovery", {"ticket": by_ticket or ticket(actor)})


def approve(recovery: str, cookie: str | None, reason: str | None = "가상 본인확인: 사번과 영상 통화", via: str = "route-T1"):
    return call("POST", f"/{via}/api/recoveries/{recovery}/approve", {"reason": reason}, cookie=cookie)


def state(actor: str) -> str:
    """계정 상태와 신고 상태. 신고가 없으면 '-'."""
    return lab.psql("SELECT a.status, coalesce((SELECT status FROM account_recovery r WHERE r.actor_id = a.actor_id "
                    f"ORDER BY reported_at DESC LIMIT 1), '-') FROM account_auth a WHERE actor_id = '{actor}';")


def epoch(actor: str) -> int:
    return int(lab.psql(f"SELECT epoch FROM account_auth WHERE actor_id = '{actor}';"))


def direct(server: str, method: str, path: str, body: dict | None = None, cookie: str | None = None, tenant: str = "tenant-a"):
    """중계 서버의 키로 A 나 B 에 직접 보낸다. 어느 서버가 받을지 시험이 정하기 위해서다."""
    headers = {"X-Lab-Tenant": tenant, "X-Lab-Relay-Key": lab.read_env(lab.RELAY_ENV)["LAB_RELAY_KEY"]}
    return call(method, path, body, cookie=cookie, headers=headers, base=lab.APPS[server])


def on_both(path: str, cookie: str) -> list[tuple]:
    return [answer(direct(s, "GET", path, cookie=cookie)) for s in lab.APPS]


@pytest.mark.scenario("C01", "분실 신고 → 다른 운영자의 승인 → 새 휴대폰 → 로그인")
def test_c01_recovery(evidence):
    boss, before_epoch = login(id_token(APPROVER)).cookie, epoch(TARGET)
    fresh_code(TARGET)  # 옛 휴대폰을 등록해 둔다
    old_phone, early_code, t0 = idp._phones[TARGET], lab.issue_enroll_code(TARGET), ticket(TARGET)
    before, issued = sessions(), []

    reported = report(TARGET, t0)
    recovery = reported.body["recovery_id"]
    evidence.step("신고", http=reported.status, state=state(TARGET), epoch_up=epoch(TARGET) - before_epoch)
    assert reported.status == 201 and state(TARGET) == "RECOVERING|REPORTED" and epoch(TARGET) == before_epoch + 1

    t = ticket(TARGET)  # 본인확인은 계속 통과한다. 다시 등록하려면 필요하다
    steps = {"신고 전 대기표 + 옛 휴대폰": answer(enter(t0, totp(old_phone))), "새 대기표 + 옛 휴대폰": answer(enter(t, totp(old_phone))),
             "또 신고": answer(report(TARGET, t)), "신고 전에 받은 등록 번호": answer(enroll(t, early_code))}
    with pytest.raises(ValueError, match="승인되지 않은"):
        lab.issue_enroll_code(TARGET)
    evidence.step("승인 전", results=steps, enroll_code="발급 거부", new_sessions=len(sessions() - before))
    assert list(steps.values()) == [TICKET_GONE, RECOVERING, (409, "RECOVERY_OPEN"), (403, "ENROLL_CODE_INVALID")] and same_sessions(before)

    listed = call("GET", "/route-T1/api/recoveries", cookie=boss).body
    approved = approve(recovery, boss)
    steps = {"승인": answer(approved), "승인만 된 상태에서 옛 등록 번호": answer(enroll(t, early_code)), "옛 휴대폰": answer(enter(t, totp(old_phone)))}
    code = lab.issue_enroll_code(TARGET)
    enrolled = enroll(t, code)
    secret, step = secret_of(enrolled), now_step()
    steps |= {"새 휴대폰 등록": answer(enrolled), "확인하기 전에 새 숫자로 로그인": answer(enter(t, totp(secret, step)))}
    evidence.step("승인 → 등록, 확인 전", listed=[[r["actor_id"], r["status"]] for r in listed if r["recovery_id"] == recovery],
                  results=steps, state=state(TARGET), new_sessions=len(sessions() - before))
    assert list(steps.values()) == [(204, None), (403, "ENROLL_CODE_INVALID"), RECOVERING, (200, None), RECOVERING]
    assert state(TARGET) == "RECOVERING|APPROVED" and same_sessions(before)

    confirmed = confirm(t, totp(secret, step))
    logged_in = enter(t, totp(secret, step + 1))
    created = len(sessions() - before)
    old = enter(ticket(TARGET), totp(old_phone))
    works = answer(call("GET", "/route-T1/api/settings", cookie=logged_in.cookie))
    evidence.step("확인 → 로그인 → 옛 휴대폰", results=[answer(r) for r in (confirmed, logged_in, old)], new_session_works=works,
                  state=state(TARGET), new_sessions=created)
    assert [answer(r) for r in (confirmed, logged_in, old)] == [(204, None), (200, None), (401, "OTP_INVALID")]
    assert works == (200, None) and state(TARGET) == "ACTIVE|COMPLETED" and created == 1

    chain = [(e["action"], e["actor_id"], e["result"], e["target_id"] == recovery, e["detail"].get("subject"))
             for r in (reported, approved, confirmed) for e in audit_rows(r.request_id) if e["action"] != "auth.identity"]
    notices = lab.psql(f"SELECT kind, count(*) FROM notice WHERE recovery_id = '{recovery}' GROUP BY 1 ORDER BY 1 DESC;").splitlines()
    evidence.step("감사 기록과 알림", chain=chain, notices=notices)
    assert chain == [("recovery.report", TARGET, "ALLOW", True, TARGET), ("recovery.approve", APPROVER, "ALLOW", True, TARGET),
                     ("auth.otp.confirm", TARGET, "ALLOW", True, TARGET)]
    assert notices == ["RECOVERY_REPORTED|1", "RECOVERY_COMPLETED|1"]

    b32 = base64.b32encode(secret).decode()
    hidden = [t0, t, early_code, code, b32, logged_in.cookie.split("=", 1)[1]]
    stored = "\n".join(lab.psql(f"SELECT x::text FROM {table} x;") for table in ("account_recovery", "notice", "account_auth", "otp_enroll_code", "login_ticket"))
    stored += lab.psql("SELECT x::text FROM audit_event x WHERE at > now() - interval '10 minutes';", user="lab_audit")
    logs = "\n".join(line for s in lab.APPS for line in server_log(s))
    leaked = [sum(v in text for v in hidden) for text in (stored, logs, json.dumps(evidence.data))]
    evidence.step("대기표, 등록 번호, 비밀 값, 세션 번호를 DB, 앱 로그, 증거에서 검색", found=leaked, log_has_request=reported.request_id in logs)
    assert leaked == [0, 0, 0] and reported.request_id in logs


@pytest.mark.scenario("C02", "신고하면 그 전에 만든 세션은 A 와 B 에서 모두 거부된다")
def test_c02_old_sessions(evidence):
    old = login(id_token(TARGET)).cookie
    first = on_both("/api/settings", old)
    key = {"Authorization": f"Bearer {lab.api_keys()[TARGET]['api_key']}"}
    recovery = report(TARGET).body["recovery_id"]
    kept = lab.psql(f"SELECT count(*) > 0 FROM spring_session WHERE principal_name = '{TARGET}';") == "t"
    blocked = on_both("/api/settings", old)
    api_key = [answer(call("GET", "/api/settings", headers=key, base=b)) for b in lab.APPS.values()]
    evidence.step("신고 전 → 신고 직후", before=first, after=blocked, session_row_still_there=kept, direct_call=api_key)
    assert approve(recovery, login(id_token(APPROVER)).cookie).status == 204
    t = ticket(TARGET)
    secret = secret_of(enroll(t, lab.issue_enroll_code(TARGET)))
    assert confirm(t, totp(secret)).status == 204
    idp._phones[TARGET] = secret
    new = login(id_token(TARGET)).cookie
    old_after, new_after = on_both("/api/settings", old), on_both("/api/settings", new)
    evidence.step("복구가 끝난 뒤", old_session=old_after, new_session=new_after,
                  direct_call=answer(call("GET", "/api/settings", headers=key, base=lab.APP_A)))
    assert first == [(200, None)] * 2 and blocked == [REVOKED] * 2 and kept and api_key == [RECOVERING] * 2
    assert old_after == [REVOKED] * 2 and new_after == [(200, None)] * 2


@pytest.mark.scenario("C02-grant", "복구 전에 받은 예외 허가도 쓸 수 없다")
def test_c02_old_grant(evidence):
    doc, text = f"C02-{RUN_ID}", "C02 가상 문서"
    assert lab.create_record("bob", text, doc_no=doc)[0] == 201
    path = f"/api/tenants/tenant-b/records/by-doc-no/{doc}"

    def read(cookie: str) -> list[tuple]:
        return [(r.status, r.reason, r.body.get("value") == text) for r in (direct(s, "GET", path, cookie=cookie) for s in lab.APPS)]

    lab.grant_access("alice", "tenant-b", "C02 시험", "manager", doc_no=doc)
    old = login(id_token("alice")).cookie
    before = read(old)
    recovery = report("alice").body["recovery_id"]
    during = read(old)
    assert approve(recovery, login(id_token(APPROVER)).cookie).status == 204
    t = ticket("alice")
    secret = secret_of(enroll(t, lab.issue_enroll_code("alice")))
    assert confirm(t, totp(secret)).status == 204
    idp._phones["alice"] = secret
    new = login(id_token("alice")).cookie
    steps = {"신고 전": before, "신고 뒤 옛 세션": during, "복구 뒤 옛 세션": read(old), "복구 뒤 새 세션 + 옛 허가": read(new)}
    lab.grant_access("alice", "tenant-b", "C02 시험, 다시 발급", "manager", doc_no=doc)
    steps["새로 허가"] = read(new)
    evidence.step("다른 회사 문서 조회 (상태, 사유, 원문 받음)", results=steps)
    ok, gone, no_grant = [(200, None, True)] * 2, [(*REVOKED, False)] * 2, [(403, "FORBIDDEN_TENANT", False)] * 2
    assert list(steps.values()) == [ok, gone, gone, no_grant, ok]


@pytest.mark.scenario("C02-race", "신고와 로그인을 동시에 해도 쓸 수 있는 세션이 남지 않는다")
def test_c02_report_while_logging_in(evidence):
    outcomes, during, reopened = Counter(), Counter(), Counter()
    for i in range(ROUNDS):
        reset_account(TARGET)
        code, t_login, t_report = fresh_code(TARGET), ticket(TARGET), ticket(TARGET)
        start = threading.Barrier(2)

        def send(job):
            server, path, body, delay = job
            start.wait()
            time.sleep(delay)
            return direct(server, "POST", path, body)

        # 신고는 EAM 을 거쳐 더 오래 걸린다. 어느 쪽이 먼저 끝나는지 섞이도록 로그인을 조금씩 늦춘다
        with ThreadPoolExecutor(2) as pool:
            entered, reported = pool.map(send, [("app-a", "/auth/otp", {"ticket": t_login, "code": code}, i % 5 * 0.015),
                                                ("app-b", "/auth/recovery", {"ticket": t_report}, 0)])
        assert reported.status == 201
        outcomes[answer(entered)] += 1
        if entered.status == 200:
            during.update(on_both("/api/settings", entered.cookie))
            reset_account(TARGET)  # 복구 중에는 계정 상태만으로도 막힌다. 계정이 다시 열린 뒤에도 막히는지가 중요하다
            reopened.update(on_both("/api/settings", entered.cookie))
    evidence.step("로그인(A)과 신고(B) 동시", rounds=ROUNDS, logins={str(k): v for k, v in outcomes.items()},
                  session_during_recovery={str(k): v for k, v in during.items()}, session_after_reopen={str(k): v for k, v in reopened.items()})
    assert set(during) == set(reopened) == {REVOKED} and set(outcomes) <= {(200, None), TICKET_GONE, RECOVERING, (403, "OTP_NOT_ENROLLED"), (401, "OTP_USED")}
    assert outcomes[(200, None)] and len(outcomes) > 1  # 두 순서가 모두 나와야 의미가 있다


@pytest.mark.scenario("C03", "승인할 수 없는 사람의 승인, 중복 승인은 거부된다")
def test_c03_approval_rules(evidence):
    own, boss, member = (login(id_token(a)).cookie for a in (TARGET, APPROVER, "alice"))
    recovery, foreign = report(TARGET).body["recovery_id"], report("bob").body["recovery_id"]
    key = {"Authorization": f"Bearer {lab.api_keys()[APPROVER]['api_key']}"}
    body = {"reason": "시험"}
    tried = {"신고한 본인의 옛 세션": approve(recovery, own), "일반 사용자": approve(recovery, member), "로그인하지 않음": approve(recovery, None),
             "운영자의 API 키": call("POST", f"/api/recoveries/{recovery}/approve", body, headers=key, base=lab.APP_A),
             "다른 회사의 신고": approve(foreign, boss), "없는 신고": approve("00000000-0000-0000-0000-000000000000", boss),
             "사유 없음": approve(recovery, boss, " ")}
    results = {k: answer(r) for k, r in tried.items()}
    with pytest.raises(subprocess.CalledProcessError) as e:  # 앱의 조건이 빠지더라도 DB 가 막는다
        lab.psql(f"UPDATE account_recovery SET status = 'APPROVED', approved_by = '{TARGET}', approved_at = now(), approve_reason = 'x' "
                 f"WHERE recovery_id = '{recovery}';")
    evidence.step("거부할 승인", results=results, self_approval_in_db="recovery_not_self" in e.value.stderr, state=state(TARGET))
    assert list(results.values()) == [REVOKED, (403, "FORBIDDEN_ROLE"), (401, "UNAUTHENTICATED"), (403, "FORBIDDEN_ROLE"),
                                      (404, "RECOVERY_NOT_FOUND"), (404, "RECOVERY_NOT_FOUND"), (400, "BAD_REQUEST")]
    assert "recovery_not_self" in e.value.stderr and state(TARGET) == "RECOVERING|REPORTED"

    with pytest.raises(ValueError, match="승인되지 않은"):  # 회사 B 에는 운영자가 없다. 막힌 채로 둔다
        lab.issue_enroll_code("bob")
    evidence.step("승인할 운영자가 없는 회사의 신고", state=state("bob"), enroll_code="발급 거부")
    assert state("bob") == "RECOVERING|REPORTED"

    start = threading.Barrier(8)

    def again(i: int):
        start.wait()
        return direct(list(lab.APPS)[i % 2], "POST", f"/api/recoveries/{recovery}/approve", body, cookie=boss)

    with ThreadPoolExecutor(8) as pool:
        replies = list(pool.map(again, range(8)))
    counted = Counter(answer(r) for r in replies)
    allowed = sum(e["result"] == "ALLOW" for e in audit_rows(*(r.request_id for r in replies)) if e["action"] == "recovery.approve")
    evidence.step("같은 승인 8개를 A 와 B 에 동시에", results={str(k): v for k, v in counted.items()}, allowed_records=allowed)
    assert counted == {(204, None): 1, (409, "RECOVERY_NOT_PENDING"): 7} and allowed == 1


@pytest.mark.scenario("C03-disabled", "비활성 계정은 복구할 수 없다")
def test_c03_disabled_account(evidence):
    old, t, code = login(id_token("amy")).cookie, ticket("amy"), lab.issue_enroll_code("amy")
    assert lab.disable_account("amy")
    key = {"Authorization": f"Bearer {lab.api_keys()['amy']['api_key']}"}
    disabled = (403, "ACCOUNT_DISABLED")
    results = {"본인확인": answer(identify(id_token("amy"))), "받아 둔 대기표로 신고": answer(report("amy", t)),
               "받아 둔 대기표와 등록 번호로 등록": answer(enroll(t, code)), "옛 세션": on_both("/api/records/by-doc-no/none", old),
               "API 키": answer(call("GET", "/api/records/by-doc-no/none", headers=key, base=lab.APP_A))}
    with pytest.raises(ValueError, match="비활성"):
        lab.issue_enroll_code("amy")
    evidence.step("비활성화한 뒤", results=results, enroll_code="발급 거부", state=state("amy").split("|")[0])
    assert list(results.values()) == [disabled, TICKET_GONE, TICKET_GONE, [REVOKED] * 2, disabled]


@pytest.mark.scenario("C05", "기록하지 못하면 다시 열지 않고, 차단은 기록과 상관없이 남는다")
def test_c05_blocked_first(evidence):
    def broken(table: str, action):
        lab.psql(f"REVOKE INSERT ON {table} FROM lab_app;")
        try:
            return action()
        finally:
            lab.psql(f"GRANT INSERT ON {table} TO lab_app;")

    results = {}
    for table, reason in (("audit_event", "AUDIT_UNAVAILABLE"), ("notice", "NOTICE_UNAVAILABLE")):
        reset_account(TARGET)
        old, t = login(id_token(TARGET)).cookie, ticket(TARGET)
        r = broken(table, lambda: report(TARGET, t))
        results[table] = (answer(r), state(TARGET), on_both("/api/settings", old)) == ((503, reason), "RECOVERING|REPORTED", [REVOKED] * 2)
        evidence.step(f"신고할 때 {table} 에 쓸 수 없음", http=r.status, reason=r.reason, state=state(TARGET), old_session=on_both("/api/settings", old))
    assert all(results.values())

    reset_account(TARGET)
    old, t = login(id_token(TARGET)).cookie, ticket(TARGET)
    r = broken("account_recovery", lambda: report(TARGET, t))
    warned = any("account blocked but report not saved" in line for s in lab.APPS for line in server_log(s))
    old_after = on_both("/api/settings", old)
    evidence.step("신고를 저장할 수 없음", http=r.status, reason=r.reason, state=state(TARGET), old_session=old_after, error_log=warned)
    # 막는 것은 EAM 이 먼저 확정한다. 신고를 저장하지 못해도 계정은 막혀 있고, 다시 신고하면 이어진다 (DESIGN.md 23.4절)
    assert answer(r) == (503, "RECOVERY_NOT_SAVED") and state(TARGET).startswith("RECOVERING") and old_after == [REVOKED] * 2 and warned
    recovery = report(TARGET).body["recovery_id"]

    boss = login(id_token(APPROVER)).cookie
    r = broken("audit_event", lambda: approve(recovery, boss))
    evidence.step("승인을 기록할 수 없음", http=r.status, reason=r.reason, state=state(TARGET))
    assert answer(r) == (503, "AUDIT_UNAVAILABLE") and state(TARGET) == "RECOVERING|REPORTED"
    assert approve(recovery, boss).status == 204

    t = ticket(TARGET)
    secret = secret_of(enroll(t, lab.issue_enroll_code(TARGET)))
    for table, reason in (("audit_event", "AUDIT_UNAVAILABLE"), ("notice", "NOTICE_UNAVAILABLE")):
        r = broken(table, lambda: confirm(t, totp(secret)))
        left = lab.psql(f"SELECT status, failed_count FROM otp_credential WHERE actor_id = '{TARGET}' AND status <> 'REVOKED';")
        evidence.step(f"새 휴대폰을 확인할 때 {table} 에 쓸 수 없음", http=r.status, reason=r.reason, state=state(TARGET), otp=left, old_session=on_both("/api/settings", old))
        assert answer(r) == (503, reason) and state(TARGET) == "RECOVERING|APPROVED" and left == "PENDING|0"
        assert on_both("/api/settings", old) == [REVOKED] * 2
    r = confirm(t, totp(secret))
    evidence.step("다시 쓸 수 있게 한 뒤 같은 등록으로 확인", http=r.status, state=state(TARGET))
    assert r.status == 204 and state(TARGET) == "ACTIVE|COMPLETED"


@pytest.mark.scenario("C05-notice", "알림을 다시 보내도 받는 쪽에서 한 번만 센다")
def test_c05_notice_resend(evidence):
    arrived, counted, lose_reply = [], {}, [True]

    class Receiver(BaseHTTPRequestHandler):  # 받는 쪽 모사
        def do_POST(self):
            event = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            arrived.append(event["event_id"])
            counted[event["event_id"]] = event  # 번호가 같으면 하나로 센다
            if not lose_reply[0]:  # 응답을 잃는 경우에는 아무것도 보내지 않고 연결을 끊는다
                self.send_response(204)
                self.end_headers()

        def log_message(self, *args):
            pass

    recovery = report(TARGET).body["recovery_id"]
    event = lab.psql(f"SELECT event_id FROM notice WHERE recovery_id = '{recovery}';")

    def pending() -> str:
        return lab.psql(f"SELECT attempts, sent_at IS NULL FROM notice WHERE event_id = '{event}';")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    url = f"http://127.0.0.1:{server.server_port}/"
    server.server_close()  # 받는 쪽이 꺼져 있음
    lab.psql(f"UPDATE notice SET sent_at = now() WHERE sent_at IS NULL AND event_id <> '{event}';")  # 다른 시험이 남긴 알림은 뺀다
    steps = {"받는 쪽이 꺼짐": (lab.send_notices(url), pending())}
    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    url = f"http://127.0.0.1:{server.server_port}/"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        steps["받았지만 응답을 잃음"] = (lab.send_notices(url), pending())
        lose_reply[0] = False
        steps["다시 보냄"] = (lab.send_notices(url), pending())
        steps["한 번 더 실행"] = (lab.send_notices(url), pending())
    finally:
        server.shutdown()
        server.server_close()
    evidence.step("보내기 (보낸 수와 남은 수, 시도 횟수와 대기 중인지)", results=steps, arrived=arrived.count(event), counted=len(counted),
                  fields=sorted(counted[event]))
    assert list(steps.values()) == [((0, 1), "1|t"), ((0, 1), "2|t"), ((1, 0), "3|f"), ((0, 0), "3|f")]
    assert arrived.count(event) == 2 and list(counted) == [event]
