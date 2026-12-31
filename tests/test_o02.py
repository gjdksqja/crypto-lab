"""O02, O03, O04 — 숫자를 받는 시간, 같은 숫자를 두 서버에 동시에 냈을 때, 다시 시작한 뒤 (기대 결과는 TESTS.md).

구간이 바뀌는 순간은 고정한 시각으로 앱 단위 시험(TotpTest)이 확인한다.
실행: .venv\\Scripts\\python -m pytest tests/test_o02.py -v
"""

from __future__ import annotations

import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

import lab
from idp import audit_rows, call, confirm, enroll, enter, now_step, reset_otp, secret_of, same_sessions, sessions, totp
from test_o01 import ACTOR, RELAY_HEADERS, answer, register, ticket, wrong

ROUNDS = 20
CREDENTIAL = f"WHERE actor_id = '{ACTOR}' AND status = 'ACTIVE'"


def forget() -> None:
    """DB 관리자 계정으로 쓴 숫자와 틀린 횟수를 지운다. 시도마다 같은 상태에서 시작하기 위해서다."""
    lab.psql(f"UPDATE otp_credential SET last_step = 0, failed_count = 0, locked_until = NULL {CREDENTIAL};")


def early_in_step() -> int:
    """지금 구간의 번호. 요청하는 사이 구간이 바뀌면 결과가 달라지므로, 10초 넘게 남아 있을 때만 시작한다."""
    left = 30 - time.time() % 30
    if left < 10:
        time.sleep(left + 0.2)
    return now_step()


def together(jobs: list[tuple[str, str]]) -> list:
    """(대기표, 숫자)들을 A 와 B 에 번갈아 동시에 보낸다. 중계 서버가 어디로 보낼지 정하지 않도록 중계 서버의 키로 직접 보낸다."""
    headers = RELAY_HEADERS | {"X-Lab-Relay-Key": lab.read_env(lab.RELAY_ENV)["LAB_RELAY_KEY"]}
    bases, start = list(lab.APPS.values()), Barrier(len(jobs))

    def send(i: int):
        start.wait()
        return call("POST", "/auth/otp", {"ticket": jobs[i][0], "code": jobs[i][1]}, headers=headers, base=bases[i % 2])

    with ThreadPoolExecutor(len(jobs)) as pool:
        return list(pool.map(send, range(len(jobs))))


@pytest.mark.scenario("O02", "지금과 앞뒤 한 구간의 숫자만 한 번씩 받는다")
def test_o02_accepted_time(evidence):
    secret, _ = register()
    clock = float(lab.compose("exec", "-T", "app-a", "date", "+%s.%N", capture=True).stdout) - time.time()
    evidence.step("앱 서버와 시험 PC 의 시계 차이", seconds=round(clock, 1))
    assert abs(clock) < 5  # 크게 다르면 아래 결과를 믿을 수 없다

    got = {}
    for offset in (-2, -1, 0, 1, 2):
        forget()
        t, step, before = ticket(), early_in_step(), sessions()
        got[offset] = (*answer(enter(t, totp(secret, step + offset))), len(sessions() - before))
        assert now_step() == step
    evidence.step("구간별 숫자 (0 이 지금)", results={str(k): v for k, v in got.items()})
    refused, accepted = (401, "OTP_INVALID", 0), (200, None, 1)
    assert got == {-2: refused, -1: accepted, 0: accepted, 1: accepted, 2: refused}

    forget()
    step = early_in_step()
    first = enter(ticket(), totp(secret, step))
    before = sessions()
    # 쓴 숫자와, 그보다 앞 구간의 아직 쓰지 않은 숫자는 받지 않는다
    again, older = enter(ticket(), totp(secret, step)), enter(ticket(), totp(secret, step - 1))
    evidence.step("성공 → 같은 숫자 → 그 앞 구간 숫자", results=[answer(r) for r in (first, again, older)], sessions_unchanged=same_sessions(before))
    assert [answer(r) for r in (first, again, older)] == [(200, None), (401, "OTP_USED"), (401, "OTP_USED")] and same_sessions(before)


@pytest.mark.scenario("O02-expiry", "만료된 대기표, 등록 번호, 확인하지 않은 등록은 쓸 수 없다")
def test_o02_expired(evidence):
    secret, _ = register()
    before = sessions()
    past = "now() - interval '1 second'"
    forget()
    t = ticket()
    lab.psql(f"UPDATE login_ticket SET expires_at = {past} WHERE actor_id = '{ACTOR}';")
    expired, unknown = enter(t, totp(secret)), enter("x" * 43, totp(secret))
    evidence.step("맞는 숫자를 만료된 대기표, 없는 대기표로", results=[answer(expired), answer(unknown)], new_sessions=len(sessions() - before))
    assert answer(expired) == answer(unknown) == (401, "LOGIN_TICKET_INVALID") and same_sessions(before)

    reset_otp(ACTOR)
    t, code = ticket(), lab.issue_enroll_code(ACTOR)
    lab.psql(f"UPDATE otp_enroll_code SET expires_at = {past} WHERE actor_id = '{ACTOR}';")
    late = enroll(t, code)
    fresh = secret_of(enroll(t, lab.issue_enroll_code(ACTOR)))
    lab.psql(f"UPDATE otp_credential SET created_at = now() - interval '10 minutes 1 second' WHERE actor_id = '{ACTOR}' AND status = 'PENDING';")
    stale = confirm(t, totp(fresh))
    lab.psql(f"UPDATE otp_credential SET created_at = now() - interval '9 minutes' WHERE actor_id = '{ACTOR}' AND status = 'PENDING';")
    in_time = confirm(t, totp(fresh))
    evidence.step("만료된 등록 번호, 등록하고 10분 1초 뒤 확인, 9분 뒤 확인", results=[answer(late), answer(stale), answer(in_time)])
    assert [answer(late), answer(stale), answer(in_time)] == [(403, "ENROLL_CODE_INVALID"), (403, "OTP_NOT_ENROLLED"), (204, None)]


@pytest.mark.scenario("O03", "같은 숫자를 A 와 B 에 동시에 내도 한 번만 로그인된다")
def test_o03_same_code_at_once(evidence):
    secret, _ = register()

    def rounds(name: str, jobs) -> set:
        """같은 상태에서 ROUNDS 번 반복한다. 회차마다 정확히 한 번 로그인돼야 한다. 거부 사유를 돌려준다."""
        before, tried = sessions(), []
        for _ in range(ROUNDS):
            forget()
            tried.append(together(jobs()))
        created = len(sessions() - before)
        by_request = {e["request_id"]: e for e in audit_rows(*(r.request_id for replies in tried for r in replies))}
        rows = [[by_request[r.request_id] for r in replies] for replies in tried]
        logins = Counter(sum(r.status == 200 for r in replies) for replies in tried)
        allowed = Counter(sum(e["result"] == "ALLOW" for e in pair) for pair in rows)
        refused = Counter(answer(r) for replies in tried for r in replies if r.status != 200)
        evidence.step(name, rounds=ROUNDS, logins_per_round=dict(logins), allowed_records_per_round=dict(allowed), new_sessions=created,
                      winners=dict(Counter(e["instance_id"] for pair in rows for e in pair if e["result"] == "ALLOW")),
                      refused={str(k): v for k, v in refused.items()})
        assert all({e["instance_id"] for e in pair} == {"app-a", "app-b"} for pair in rows)
        assert logins == allowed == {1: ROUNDS} and created == ROUNDS
        return set(refused)

    def code(offset: int = 0) -> str:
        return totp(secret, now_step() + offset)

    def two_tickets():
        a, b, c = ticket(), ticket(), code()
        return [(a, c), (b, c)]

    def one_ticket():
        t, c = ticket(), code()
        return [(t, c), (t, c)]

    def one_ticket_two_codes():
        t = ticket()
        return [(t, code()), (t, code(1))]

    used, ticket_gone = (401, "OTP_USED"), (401, "LOGIN_TICKET_INVALID")
    assert rounds("대기표 2장, 같은 숫자", two_tickets) == {used}
    assert rounds("대기표 1장, 같은 숫자", one_ticket) <= {used, ticket_gone}
    assert rounds("대기표 1장, 서로 다른 유효한 숫자 2개", one_ticket_two_codes) <= {used, ticket_gone}


@pytest.mark.scenario("O03-guess", "틀린 숫자 20개를 동시에 보내도 5개까지만 비교한다")
def test_o03_many_guesses_at_once(evidence):
    secret, _ = register()
    forget()
    before, t, bad = sessions(), ticket(), wrong(secret)
    results = Counter(answer(r) for r in together([(t, bad)] * 20))
    right = enter(t, totp(secret))
    evidence.step("틀린 숫자 20개 동시 → 맞는 숫자", results={str(k): v for k, v in results.items()}, right=answer(right),
                  new_sessions=len(sessions() - before))
    assert results == {(401, "OTP_INVALID"): 5, (429, "OTP_LOCKED"): 15} and answer(right) == (429, "OTP_LOCKED") and same_sessions(before)


@pytest.mark.scenario("O04", "앱을 다시 시작해도 쓴 숫자는 다시 쓸 수 없다")
def test_o04_used_code_after_restart(evidence):
    secret, _ = register()
    forget()
    step = early_in_step()  # 이 숫자는 다음 구간이 끝날 때까지(40초 이상) 유효하다
    first, t = enter(ticket(), totp(secret, step)), ticket()
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lab.restart_app, lab.APPS))
    still_valid = now_step() <= step + 1
    again = enter(t, totp(secret, step))
    fresh = enter(t, totp(secret, step + 1))  # 대조: 다시 시작한 앱이 새 숫자는 받는다
    evidence.step("성공 → A, B 다시 시작 → 같은 숫자 → 새 숫자", code_still_valid=still_valid, results=[answer(r) for r in (first, again, fresh)])
    assert still_valid and [answer(r) for r in (first, again, fresh)] == [(200, None), (401, "OTP_USED"), (200, None)]
