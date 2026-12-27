"""본인확인 기관 모사와 중계 서버 호출 도구. 기관의 서명 키는 여기서만 읽는다.

결과 형식은 OIDC 의 ID 토큰(JWT, RS256)이다. 틀린 결과도 만들어야 하므로 JWT 라이브러리 없이 조립하고 서명만 라이브러리로 한다.
"""

from __future__ import annotations

import base64
import http.client
import json
import time
import uuid
from typing import NamedTuple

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


def login(token: str, route: str = "route-T1", **kwargs) -> Reply:
    return call("POST", f"/{route}/auth/login", {"id_token": token}, **kwargs)


def sessions() -> set[str]:
    """지금 있는 세션. 세션 번호가 아니라 표의 기본 키라서 로그인에 쓸 수 없는 값이다."""
    return set(lab.psql("SELECT primary_id FROM spring_session;").splitlines())


def audit_rows(request_id: str) -> list[dict]:
    out = lab.psql("SELECT row_to_json(e) FROM audit_event e "
                   f"WHERE request_id = {lab.quote(request_id)};", user="lab_audit")
    return [json.loads(line) for line in out.splitlines()]
