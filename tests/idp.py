"""본인확인 기관과 휴대폰 OTP 앱의 모사, 중계 서버 호출 도구. 기관의 서명 키는 여기서만 읽는다.

결과 형식은 OIDC 의 ID 토큰(JWT, RS256)이다. 틀린 결과도 만들어야 하므로 JWT 라이브러리 없이 조립하고 서명만 라이브러리로 한다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import threading
import time
import uuid
from typing import NamedTuple
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import lab

ISSUER, AUDIENCE = "https://idp.crypto-lab.test", "crypto-lab"


def private_key():
    return serialization.load_pem_private_key(lab.IDP_KEY.read_bytes(), password=None)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def encode(part: dict) -> str:
    return b64(json.dumps(part).encode())


def rs256(data: bytes, key=None) -> bytes:
    return (key or private_key()).sign(data, padding.PKCS1v15(), hashes.SHA256())


def id_token(actor: str, sign=rs256, alg: str = "RS256", **changes) -> str:
    """서명한 본인확인 결과. changes 로 값을 바꾸고, None 이면 그 항목을 뺀다."""
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": actor, "iat": now, "exp": now + 120, "jti": str(uuid.uuid4())} | changes
    body = f"{encode({'alg': alg, 'typ': 'JWT'})}.{encode({k: v for k, v in claims.items() if v is not None})}"
    return f"{body}.{b64(sign(body.encode()))}"


class Reply(NamedTuple):
    status: int
    body: dict
    request_id: str | None
    set_cookie: str | None

    @property
    def reason(self) -> str | None:
        return self.body.get("reason_code")

    @property
    def cookie(self) -> str | None:
        """다음 요청에 그대로 보낼 쿠키."""
        return self.set_cookie.split(";")[0] if self.set_cookie else None


def call(method: str, path: str, body: dict | None = None, cookie: str | None = None, headers: dict | None = None,
         base: str = lab.RELAY) -> Reply:
    conn = http.client.HTTPConnection(base.removeprefix("http://"), timeout=30)
    try:
        sent = {"Content-Type": "application/json"} | ({"Cookie": cookie} if cookie else {}) | (headers or {})
        conn.request(method, path, json.dumps(body) if body is not None else None, sent)
        resp = conn.getresponse()
        raw = resp.read()
        return Reply(resp.status, json.loads(raw) if raw else {}, resp.getheader("X-Request-Id"), resp.getheader("Set-Cookie"))
    finally:
        conn.close()


# ---------------------------------------------------------------- 두 단계 로그인

def identify(token: str, route: str = "route-T1", **kwargs) -> Reply:
    """1단계. 성공하면 body["ticket"] 이 대기표다."""
    return call("POST", f"/{route}/auth/login", {"id_token": token}, **kwargs)


def enter(ticket: str | None, code: str, route: str = "route-T1", **kwargs) -> Reply:
    """2단계. 성공하면 세션 쿠키를 받는다."""
    return call("POST", f"/{route}/auth/otp", {"ticket": ticket, "code": code}, **kwargs)


def login(token: str, route: str = "route-T1", **kwargs) -> Reply:
    """두 단계를 이어서 한다. 1단계에서 거부되면 그 응답을 돌려준다. 숫자는 30초에 하나뿐이라, 기다리지 않으려고
    DB 관리자 계정으로 쓴 기록을 지운다. 한 번만 쓰는지는 test_o01.py 가 지우지 않고 확인한다."""
    first = identify(token, route, **kwargs)
    if first.status != 200:
        return first
    claims = token.split(".")[1]
    return enter(first.body["ticket"], fresh_code(json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))["sub"]), route, **kwargs)


def totp(secret: bytes, step: int | None = None) -> str:
    """휴대폰 앱이 보여 줄 숫자 (RFC 6238). 서버와 같은 라이브러리를 쓰지 않고 따로 계산한다. step 이 없으면 지금 구간."""
    digest = hmac.new(secret, (now_step() if step is None else step).to_bytes(8, "big"), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(int.from_bytes(digest[at:at + 4], 'big') & 0x7FFFFFFF) % 10 ** 6:06d}"


def now_step() -> int:
    return int(time.time()) // 30


def reset_otp(actor: str) -> None:
    """DB 관리자 계정으로 등록을 없앤다."""
    lab.psql(f"UPDATE otp_credential SET status = 'REVOKED' WHERE actor_id = {lab.quote(actor)} AND status <> 'REVOKED';")


def enroll(ticket: str, code: str | None, route: str = "route-T1") -> Reply:
    return call("POST", f"/{route}/auth/otp/enroll", {"ticket": ticket, "enroll_code": code})


def confirm(ticket: str, code: str, route: str = "route-T1") -> Reply:
    return call("POST", f"/{route}/auth/otp/confirm", {"ticket": ticket, "code": code})


def secret_of(reply: Reply) -> bytes:
    return base64.b32decode(parse_qs(urlsplit(reply.body["otpauth_uri"]).query)["secret"][0])


ROUTES = {"tenant-a": "route-T1", "tenant-b": "route-T2"}
_expiry: dict[str, int] = {}  # 지금까지 본 세션이 만료되는 시각 (밀리초)
_phones: dict[str, bytes] = {}  # 이번 실행에서 등록한 비밀 값. 메모리에만 두고 파일이나 증거에 남기지 않는다
_lock = threading.Lock()


def fresh_code(actor: str) -> str:
    """지금 로그인에 쓸 수 있는 숫자. 이번 실행에서 처음이면 등록부터 한다."""
    with _lock:
        if actor not in _phones:
            route = ROUTES[lab.USERS[actor]]
            reset_otp(actor)
            ticket = identify(id_token(actor), route).body["ticket"]
            secret = secret_of(enroll(ticket, lab.issue_enroll_code(actor), route))
            assert confirm(ticket, totp(secret), route).status == 204
            _phones[actor] = secret
        lab.psql("UPDATE otp_credential SET last_step = 0, failed_count = 0, locked_until = NULL "
                 f"WHERE actor_id = {lab.quote(actor)} AND status = 'ACTIVE';")
        return totp(_phones[actor])


def reset_account(actor: str) -> None:
    """복구, 정지, 비활성화를 없던 일로 하고, OTP 는 다음 로그인 때 새로 등록하게 한다. 세대 번호는 내리지 않는다."""
    a = lab.quote(actor)
    lab.psql(f"UPDATE account_recovery SET status = 'CANCELLED' WHERE actor_id = {a} AND status IN ('REPORTED', 'APPROVED');")
    lab.eam_change("ACTIVATE", actor, "tests")  # 이미 정상이면 거부되고 그대로다
    reset_otp(actor)
    _phones.pop(actor, None)


def sessions() -> set[str]:
    """지금 있는 세션. 세션 번호가 아니라 표의 기본 키라서 로그인에 쓸 수 없는 값이다."""
    rows = dict(r.split("|") for r in lab.psql("SELECT primary_id, expiry_time FROM spring_session;").splitlines())
    _expiry.update({i: int(at) for i, at in rows.items()})
    return set(rows)


def same_sessions(before: set[str]) -> bool:
    """새로 생긴 세션도, 없어진 세션도 없는가. 앱은 매분 0초에 만료된 세션을 지우므로, 만료돼서 없어진 것은 세지 않는다."""
    now = sessions()
    return now <= before and all(_expiry[i] < time.time() * 1000 for i in before - now)


def audit_rows(*request_ids: str) -> list[dict]:
    out = lab.psql("SELECT row_to_json(e) FROM audit_event e "
                   f"WHERE request_id IN ({', '.join(map(lab.quote, request_ids))});", user="lab_audit")
    return [json.loads(line) for line in out.splitlines()]
