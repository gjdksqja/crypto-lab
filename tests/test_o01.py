"""O01 — OTP 를 등록하고, 본인확인과 숫자가 모두 맞아야 로그인된다 (기대 결과는 TESTS.md).

숫자를 쓴 기록을 지우지 않고 시험한다. 표준 시험값은 앱 단위 시험(TotpTest)이 확인한다.
실행: .venv\\Scripts\\python -m pytest tests/test_o01.py -v
"""

from __future__ import annotations

import base64

import pytest

import audit_check
import lab
from conftest import RUN_ID, server_log, temp_servers
from idp import (Reply, audit_rows, call, confirm, enroll, enter, id_token, identify, login, now_step, reset_otp, secret_of,
                 same_sessions, sessions, totp)

ACTOR, OTHER = "amy", "alice"  # amy 는 이 시험에서만 쓴다
RELAY_HEADERS = {"X-Lab-Relay-Key": "LAB_RELAY_KEY", "X-Lab-Tenant": "tenant-a"}


def ticket(actor: str = ACTOR) -> str:
    reply = identify(id_token(actor))
    assert reply.status == 200
    return reply.body["ticket"]


def register(actor: str = ACTOR) -> tuple[bytes, int]:
    """새로 등록한다. (비밀 값, 확인에 쓴 구간)"""
    reset_otp(actor)
    t, step = ticket(actor), now_step()
    secret = secret_of(enroll(t, lab.issue_enroll_code(actor)))
    assert confirm(t, totp(secret, step)).status == 204
    return secret, step


def wrong(secret: bytes) -> str:
    """지금 앞뒤 어느 구간의 숫자도 아닌 숫자."""
    near = {totp(secret, now_step() + i) for i in range(-3, 4)}
    return next(c for c in (f"{i:06d}" for i in range(10)) if c not in near)


def answer(reply: Reply) -> tuple[int, str | None]:
    return reply.status, reply.reason


def stored(actor: str = ACTOR) -> str:
    return lab.psql(f"SELECT status, count(*) FROM otp_credential WHERE actor_id = {lab.quote(actor)} AND status <> 'REVOKED' GROUP BY 1;")


@pytest.mark.scenario("O01", "본인확인, 등록, 숫자가 모두 맞아야 로그인된다")
def test_o01_enroll_and_login(evidence):
    reset_otp(ACTOR)
    before, first = sessions(), identify(id_token(ACTOR))
    t = first.body["ticket"]
    # 대기표는 업무 요청에 쓸 수 없다
    doc = f"/route-T1/api/records/by-doc-no/none-{RUN_ID}"
    tried = [answer(call("GET", doc, cookie=f"LAB_SESSION={t}")),
             answer(call("GET", doc, cookie=f"LAB_SESSION={base64.b64encode(t.encode()).decode()}")),
             answer(call("GET", doc, headers={"Authorization": f"Bearer {t}"}))]
    not_enrolled = enter(t, "123456")
    evidence.step("본인확인만 통과", http=first.status, fields=sorted(first.body), cookie_issued=first.set_cookie is not None,
                  read_with_ticket=tried, login_without_enrollment=answer(not_enrolled), new_sessions=len(sessions() - before))
    assert sorted(first.body) == ["ticket"] and first.set_cookie is None and set(tried) == {(401, "UNAUTHENTICATED")}
    assert answer(not_enrolled) == (403, "OTP_NOT_ENROLLED") and same_sessions(before)

    mine, others = lab.issue_enroll_code(ACTOR), lab.issue_enroll_code(OTHER)
    refused = {"등록 번호 없이": enroll(t, None), "틀린 등록 번호로": enroll(t, "x" * 32), "남의 등록 번호로": enroll(t, others),
               "대기표 없이": enroll("x" * 43, mine)}
    evidence.step("등록 거부", results={k: answer(r) for k, r in refused.items()},
                  secret_returned=any("otpauth_uri" in r.body for r in refused.values()), stored=stored())
    assert [answer(r) for r in refused.values()] == [(403, "ENROLL_CODE_INVALID")] * 3 + [(401, "LOGIN_TICKET_INVALID")]
    assert not any("otpauth_uri" in r.body for r in refused.values()) and stored() == ""

    given = enroll(t, mine)
    secret = secret_of(given)
    again = enroll(t, mine)
    evidence.step("맞는 등록 번호로 등록", http=given.status, secret_bytes=len(secret), stored=stored(), same_enroll_code_again=answer(again))
    assert given.status == 200 and len(secret) == 20 and stored() == "PENDING|1" and answer(again) == (403, "ENROLL_CODE_INVALID")

    step = now_step()
    pending = enter(t, totp(secret, step))
    evidence.step("확인하기 전에 맞는 숫자로 로그인", result=answer(pending), new_sessions=len(sessions() - before))
    assert answer(pending) == (403, "OTP_NOT_ENROLLED") and same_sessions(before)

    done = confirm(t, totp(secret, step))
    same = enter(t, totp(secret, step))
    assert same_sessions(before)
    entered = enter(t, totp(secret, step + 1))
    created = sessions() - before
    works = call("GET", doc, cookie=entered.cookie)
    evidence.step("등록 확인 → 같은 숫자 → 다음 구간 숫자", confirm=done.status, same_code=answer(same), next_code=answer(entered),
                  new_sessions=len(created), session_works=works.status == 404, stored=stored())
    assert done.status == 204 and answer(same) == (401, "OTP_USED") and answer(entered) == (200, None)
    assert len(created) == 1 and works.status == 404 and stored() == "ACTIVE|1"

    reused = enter(t, totp(secret, step + 1))
    evidence.step("로그인에 쓴 대기표를 다시 사용", result=answer(reused))
    assert answer(reused) == (401, "LOGIN_TICKET_INVALID")

    second = enroll(ticket(), lab.issue_enroll_code(ACTOR))
    evidence.step("이미 등록한 사람이 다시 등록", result=answer(second), stored=stored())
    assert answer(second) == (409, "OTP_ALREADY_ENROLLED") and stored() == "ACTIVE|1"

    trail = [[e["action"], e["result"], e["reason_code"], e["detail"]["kms_ops"]]
             for r in (first, given, done, same, entered) for e in audit_rows(r.request_id)]
    evidence.step("감사 기록", rows=trail)
    assert trail == [["auth.identity", "ALLOW", None, []], ["auth.otp.enroll", "ALLOW", None, ["seal:auth-otp-kek:v1"]],
                     ["auth.otp.confirm", "ALLOW", None, ["open:auth-otp-kek:v1"]],
                     ["auth.login", "DENY", "OTP_USED", ["open:auth-otp-kek:v1"]],
                     ["auth.login", "ALLOW", None, ["open:auth-otp-kek:v1"]]]

    # 비밀 값과 대기표가 어디에도 원문으로 남지 않았는가
    env = lab.read_env(lab.PG_ENV)
    dump = lab.compose("exec", "-T", "postgres", "pg_dump", "-U", env["POSTGRES_USER"], "-d", env["POSTGRES_DB"], capture=True).stdout
    places = {"DB 전체": dump, "앱 로그": "\n".join(x for a in lab.APPS for x in server_log(a)),
              "OpenBao 감사 파일": lab.compose("exec", "-T", "openbao", "cat", audit_check.KMS_LOG, capture=True).stdout}
    hidden = [t, mine, base64.b32encode(secret).decode(), base64.b64encode(secret).decode(), secret.hex()]
    hits = {place: sum(h in text for h in hidden) for place, text in places.items()}
    evidence.step("비밀 값, 대기표, 등록 번호 검색", hits=hits, actor_found=ACTOR in dump)
    assert set(hits.values()) == {0} and ACTOR in dump and entered.request_id in places["앱 로그"]

    linked = audit_check.match(1)
    # 이 시험의 요청만 본다. 감사 표에 쓰지 못하게 한 T02-session 의 요청은 키만 쓰고 기록이 없는 것이 맞다
    ours = {r.request_id for r in (given, done, same, entered)}
    unknown = [c.path for c in linked["kms_without_app"] if c.request_id in ours]
    recorded = {c.request_id for c in audit_check.kms_calls() if "auth-otp-kek" in c.path} & ours
    evidence.step("OTP 키 사용과 앱 감사 기록 맞춰 보기", kms_records=len(recorded), without_app_record=len(unknown), app_without_kms=len(linked["app_without_kms"]))
    assert recorded == ours and unknown == [] and linked["app_without_kms"] == []


@pytest.mark.scenario("O01-moved", "잠긴 비밀 값을 다른 사용자의 행으로 옮기면 풀리지 않는다")
def test_o01_secret_is_bound_to_its_owner(evidence):
    login(id_token(OTHER))  # alice 도 등록된 상태로 만든다
    secret, step = register()
    column = "SELECT wrapped_secret FROM otp_credential WHERE actor_id = '{}' AND status = 'ACTIVE';"
    update = "UPDATE otp_credential SET wrapped_secret = {}, last_step = 0, failed_count = 0 WHERE actor_id = '{}' AND status = 'ACTIVE';"
    theirs, before = lab.psql(column.format(OTHER)), sessions()
    lab.psql(update.format(lab.quote(lab.psql(column.format(ACTOR))), OTHER))
    try:
        # amy 의 비밀 값을 alice 의 행에 넣고, amy 의 휴대폰 숫자로 alice 로 로그인
        moved = enter(ticket(OTHER), totp(secret))
    finally:
        lab.psql(update.format(lab.quote(theirs), OTHER))
    normal = login(id_token(OTHER))  # 대조: 되돌리면 로그인된다
    evidence.step("amy 의 잠긴 값을 alice 의 행으로", result=answer(moved), cookie_issued=moved.set_cookie is not None, restored_login=normal.status)
    assert answer(moved) == (502, "KMS_ERROR") and moved.set_cookie is None and normal.status == 200
    assert len(sessions() - before) == 1


@pytest.mark.scenario("O01-guard", "중계 서버를 거치지 않았거나, 키 서버에 닿지 않거나, 계속 틀리면 로그인되지 않는다")
def test_o01_refusals(evidence):
    secret, step = register()
    before, t = sessions(), ticket()
    direct = {p: answer(call("POST", f"/auth/otp{p}", {"ticket": t, "code": totp(secret, step + 1)}, base=lab.APP_A))
              for p in ("", "/enroll", "/confirm")}
    evidence.step("앱에 직접", results=direct)
    assert set(direct.values()) == {(401, "UNTRUSTED_RELAY")}

    headers = RELAY_HEADERS | {"X-Lab-Relay-Key": lab.read_env(lab.RELAY_ENV)["LAB_RELAY_KEY"]}
    with temp_servers({"otp-nokms": (8083, {"LAB_OPENBAO_ADDR": "http://openbao:8299"})}) as servers:
        down = [answer(call("POST", "/auth/otp", {"ticket": t, "code": totp(secret, now_step() + 1)}, headers=headers,
                            base=servers["otp-nokms"])) for _ in range(6)]
    counted = lab.psql(f"SELECT failed_count FROM otp_credential WHERE actor_id = '{ACTOR}' AND status = 'ACTIVE';")
    evidence.step("OpenBao 에 연결할 수 없는 서버로 6번", results=down, failed_count=counted)
    assert set(down) == {(503, "KMS_UNAVAILABLE")} and counted == "0"

    guesses = [answer(enter(t, wrong(secret))) for _ in range(5)]
    right = enter(t, totp(secret, now_step() + 1))
    lab.psql("UPDATE otp_credential SET locked_until = now() - interval '1 second' "
             f"WHERE actor_id = '{ACTOR}' AND status = 'ACTIVE';")  # 15분을 기다리는 대신 DB 의 시각을 앞당긴다
    assert same_sessions(before)
    later = enter(t, totp(secret, now_step() + 1))
    evidence.step("틀린 숫자 5번 → 맞는 숫자 → 막힌 시간이 지난 뒤", wrong=guesses, right=answer(right), after_lock=answer(later),
                  new_sessions=len(sessions() - before))
    assert guesses == [(401, "OTP_INVALID")] * 5 and answer(right) == (429, "OTP_LOCKED")
    assert answer(later) == (200, None) and len(sessions() - before) == 1
