"""O01-phone — 휴대폰 등록 명령을 모사 휴대폰으로 끝까지 실행한다 (기대 결과는 TESTS.md). 창은 띄우지 않는다.

실행: .venv\\Scripts\\python -m pytest tests/test_otp_phone.py -v
"""

from __future__ import annotations

import base64
from urllib.parse import parse_qs, urlsplit

import pytest

import lab
from idp import now_step, reset_otp, same_sessions, sessions, totp
from otp_phone import Registration

ACTOR = "amy"  # ben 은 실제 휴대폰용이라 시험에서 건드리지 않는다


def scan(uri: str) -> bytes:
    return base64.b32decode(parse_qs(urlsplit(uri).query)["secret"][0])


@pytest.mark.scenario("O01-phone", "휴대폰 등록 명령으로 등록하고 로그인한다")
def test_phone_registration(evidence, capsys):
    reset_otp(ACTOR)
    before, reg = sessions(), Registration(ACTOR)
    uri = reg.start()
    secret, step = scan(uri), now_step()
    near = {totp(secret, step + i) for i in range(-2, 4)}
    steps = {"틀린 숫자": reg.confirm(next(c for c in ("000000", *map("{:06d}".format, range(1, 10))) if c not in near)),
             "숫자가 아님": reg.confirm("12345"), "맞는 숫자": reg.confirm(totp(secret, step)),
             "같은 숫자로 로그인": reg.login(totp(secret, step)), "다음 숫자로 로그인": reg.login(totp(secret, step + 1))}
    evidence.step("등록과 로그인", results=steps, sessions_left=len(sessions() - before))
    assert list(steps.values()) == ["OTP_INVALID", "BAD_REQUEST", None, "OTP_USED", None] and same_sessions(before)

    with pytest.raises(RuntimeError, match="OTP_ALREADY_ENROLLED"):
        Registration(ACTOR).start()
    still = lab.psql(f"SELECT count(*) FROM otp_credential WHERE actor_id = '{ACTOR}' AND status = 'ACTIVE';")
    again = scan(Registration(ACTOR, again=True).start())
    left = lab.psql(f"SELECT string_agg(status, ',') FROM otp_credential WHERE actor_id = '{ACTOR}' AND status <> 'REVOKED';")
    evidence.step("다시 실행 → --again", refused="OTP_ALREADY_ENROLLED", first_kept=still == "1", new_secret=again != secret, stored=left)
    assert still == "1" and again != secret and left == "PENDING"

    out = "".join(capsys.readouterr())
    shown = parse_qs(urlsplit(uri).query)["secret"][0] in out
    evidence.step("터미널 출력에서 비밀 값 검색", found=shown)
    assert not shown
