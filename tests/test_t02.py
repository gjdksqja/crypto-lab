"""T02 — T01 의 정상 요청에서 요건을 하나씩만 틀리게 하면 모두 거부되는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_t02.py -v
"""

from __future__ import annotations

import hashlib
import hmac
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import lab
from conftest import RUN_ID
from idp import Reply, audit_rows, call, enter, fresh_code, id_token, identify, login, private_key, rs256, same_sessions, sessions

DOC = f"T02-{RUN_ID}"


def tampered() -> str:
    """alice 로 서명한 결과에서 사용자만 amy 로 바꾼다. 같은 회사라 서명 검사만이 막을 수 있다."""
    head, _, signature = id_token("alice").split(".")
    body = id_token("amy").split(".")[1]
    return f"{head}.{body}.{signature}"


def hs256_with_public_key(data: bytes) -> bytes:
    public = private_key().public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hmac.new(public, data, hashlib.sha256).digest()


def refused(evidence, name: str, attempt, expected: tuple[int, str]) -> None:
    """거부 응답, 새 세션 0개, 거부한 감사 기록을 함께 확인한다."""
    before = sessions()
    reply: Reply = attempt()
    created = len(sessions() - before)
    rows = [[e["action"], e["result"], e["reason_code"]] for e in audit_rows(reply.request_id)]
    evidence.step(name, http=reply.status, reason=reply.reason, new_sessions=created, cookie_issued=reply.set_cookie is not None, audit=rows)
    assert (reply.status, reply.reason) == expected, name
    assert created == 0 and reply.set_cookie is None, name
    assert [r[1:] for r in rows] == [["DENY", expected[1]]], name


@pytest.mark.scenario("T02", "로그인 요건을 하나씩 틀리게 하면 세션이 만들어지지 않는다")
def test_t02_login_requirements(evidence):
    now, other = int(time.time()), rsa.generate_private_key(65537, 3072)
    direct = {"path": "/auth/login", "base": lab.APP_A}
    token_cases = {
        "다른 키로 서명": id_token("alice", sign=lambda data: rs256(data, other)),
        "서명한 뒤 사용자를 바꿈": tampered(),
        "서명 없음 (alg none)": id_token("alice", sign=lambda data: b"", alg="none"),
        "공개 키를 비밀 값으로 쓴 HS256": id_token("alice", sign=hs256_with_public_key, alg="HS256"),
        "발급한 곳이 다름": id_token("alice", iss="https://other.test"),
        "받을 곳이 다름": id_token("alice", aud="other-service"),
        "만료 시각이 없음": id_token("alice", exp=None),
        "유효기간이 너무 긺": id_token("alice", exp=now + 3600),
        "한 번 쓰는 번호가 없음": id_token("alice", jti=None),
    }

    def post(headers: dict | None = None) -> Reply:
        return call("POST", direct["path"], {"id_token": id_token("alice")}, headers=headers, base=direct["base"])

    refused(evidence, "서비스 신원: 중계 서버를 거치지 않음", post, (401, "UNTRUSTED_RELAY"))
    refused(evidence, "서비스 신원: 비밀 키가 틀림",
            lambda: post({"X-Lab-Relay-Key": "x" * 43, "X-Lab-Tenant": "tenant-a"}), (401, "UNTRUSTED_RELAY"))
    for name, token in token_cases.items():
        refused(evidence, f"본인확인: {name}", lambda: login(token), (401, "LOGIN_TOKEN_INVALID"))
    refused(evidence, "유효기간: 만료됨", lambda: login(id_token("alice", iat=now - 180, exp=now - 1)), (401, "LOGIN_TOKEN_EXPIRED"))
    refused(evidence, "소속: alice 가 route-T2 로", lambda: login(id_token("alice"), "route-T2"), (403, "ROUTE_TENANT_MISMATCH"))
    refused(evidence, "소속: 등록되지 않은 사용자", lambda: login(id_token("nobody")), (403, "ROUTE_TENANT_MISMATCH"))
    assert lab.block_tenant("tenant-b", "T02 시험")
    try:
        refused(evidence, "회사 상태: 긴급 차단 중", lambda: login(id_token("bob"), "route-T2"), (403, "TENANT_BLOCKED"))
    finally:
        lab.unblock_tenant("tenant-b")

    # 대조: 같은 방법으로 아무것도 틀리지 않으면 로그인된다
    before = sessions()
    normal = [login(id_token("alice")).status, login(id_token("bob"), "route-T2").status]
    evidence.step("대조: 정상 로그인", http=normal, new_sessions=len(sessions() - before))
    assert normal == [200, 200] and len(sessions() - before) == 2


@pytest.mark.scenario("T02-replay", "같은 본인확인 결과는 한 번만 쓸 수 있다")
def test_t02_token_used_once(evidence):
    token = id_token("alice")
    assert login(token).status == 200
    refused(evidence, "같은 결과를 다시 보냄", lambda: login(token), (401, "LOGIN_TOKEN_USED"))

    token = id_token("alice")
    refused(evidence, "다른 회사 경로로 보내 거부됨", lambda: login(token, "route-T2"), (403, "ROUTE_TENANT_MISMATCH"))
    refused(evidence, "거부된 결과를 맞는 경로로 다시 보냄", lambda: login(token), (401, "LOGIN_TOKEN_USED"))

    token, before = id_token("alice"), sessions()
    with ThreadPoolExecutor(10) as pool:
        got = sorted((r.status, r.reason) for r in pool.map(lambda _: login(token), range(10)))
    created = len(sessions() - before)
    evidence.step("같은 결과를 동시에 10번", results=got, new_sessions=created)
    assert got == [(200, None)] + [(401, "LOGIN_TOKEN_USED")] * 9 and created == 1


@pytest.mark.scenario("T02-audit", "로그인을 감사 표에 기록하지 못하면 세션을 만들지 않는다")
def test_t02_no_audit_no_session(evidence):
    before = sessions()
    lab.psql("REVOKE INSERT ON audit_event FROM lab_app;")
    try:
        reply = login(id_token("alice"))
    finally:
        lab.psql("GRANT INSERT ON audit_event TO lab_app;")
    evidence.step("감사 표에 쓸 수 없을 때 로그인", http=reply.status, reason=reply.reason, new_sessions=len(sessions() - before))
    assert (reply.status, reply.reason, reply.set_cookie) == (503, "AUDIT_UNAVAILABLE", None) and same_sessions(before)


@pytest.mark.scenario("T02-access", "로그인했어도 업무 권한이 없는 문서와 다른 경로는 거부된다")
def test_t02_access_after_login(evidence):
    texts = {"alice": "T02 회사 A 가상 본문", "bob": "T02 회사 B 가상 본문"}
    ids = {actor: lab.create_record(actor, text, doc_no=DOC)[1]["record_id"] for actor, text in texts.items()}
    cookie, own = login(id_token("alice")).cookie, f"/api/records/by-doc-no/{DOC}"
    stored = "SELECT count(*), md5(string_agg(r::text, '' ORDER BY record_id)) FROM record r;"
    records = lab.psql(stored)
    spoofed = {"X-Lab-Tenant": "tenant-b", "X-Lab-Relay-Key": "x" * 43,
               "Authorization": f"Bearer {lab.api_keys()['bob']['api_key']}"}
    cases = {
        "업무 권한: 회사 B 문서를 record_id 로": (call("GET", f"/route-T1/api/records/{ids['bob']}", cookie=cookie), (403, "FORBIDDEN_TENANT")),
        "T1 세션을 route-T2 로": (call("GET", f"/route-T2{own}", cookie=cookie), (403, "ROUTE_TENANT_MISMATCH")),
        "T1 세션을 앱에 직접": (call("GET", own, cookie=cookie, base=lab.APP_A), (401, "UNAUTHENTICATED")),
        "로그인하지 않고 헤더만 위조": (call("GET", f"/route-T2{own}", headers=spoofed), (401, "UNAUTHENTICATED")),
        "목록에 없는 경로": (call("GET", f"/route-T9{own}", cookie=cookie), (404, "ROUTE_NOT_FOUND")),
        "주소를 바꿔 쓰기": (call("GET", f"/route-T1/api/../auth/login", cookie=cookie), (404, "ROUTE_NOT_FOUND")),
    }
    for name, (reply, expected) in cases.items():
        evidence.step(name, http=reply.status, reason=reply.reason, document_returned="value" in reply.body)
    assert {name: (r.status, r.reason) for name, (r, _) in cases.items()} == {name: e for name, (_, e) in cases.items()}
    assert not any("value" in r.body for r, _ in cases.values())

    # 로그인한 사용자가 헤더를 위조해도 자기 회사 문서만 나오고, 앞의 거부 때문에 세션이 끊기지 않는다
    after = call("GET", f"/route-T1{own}", cookie=cookie, headers=spoofed)
    evidence.step("로그인한 alice 가 회사 B 헤더를 넣어 조회", http=after.status, own_company_document=after.body.get("value") == texts["alice"],
                  documents_unchanged=lab.psql(stored) == records)
    assert after.status == 200 and after.body["value"] == texts["alice"] and lab.psql(stored) == records


@pytest.mark.scenario("T02-session", "로그인 성공 기록과 세션은 함께 저장되거나 함께 취소된다")
def test_t02_login_is_all_or_nothing(evidence):
    def alive(cookie: str) -> bool:
        """세션이 살아 있으면 없는 문서라서 404, 끝났으면 401."""
        status = call("GET", f"/route-T1/api/records/by-doc-no/none-{RUN_ID}", cookie=cookie).status
        assert status in (404, 401)
        return status == 404

    old = login(id_token("alice")).cookie  # 이미 로그인한 사람이 다시 로그인하는 경우
    broken = {"세션 표": "spring_session", "세션 내용 표": "spring_session_attributes", "감사 표": "audit_event"}
    request_ids, before_all = [], sessions()
    results = {}
    for name, table in broken.items():
        before, ticket, code = sessions(), identify(id_token("alice")).body["ticket"], fresh_code("alice")
        lab.psql(f"REVOKE INSERT ON {table} FROM lab_app;")
        try:
            failed = enter(ticket, code, cookie=old)
        finally:
            lab.psql(f"GRANT INSERT ON {table} TO lab_app;")
        rows = [[e["result"], e["reason_code"]] for e in audit_rows(failed.request_id) if e["action"] == "auth.login"]
        unchanged = same_sessions(before)
        old_works = alive(old)
        counted = lab.psql("SELECT failed_count FROM otp_credential WHERE actor_id = 'alice' AND status = 'ACTIVE';")
        retry = enter(ticket, code)  # 다시 쓸 수 있게 된 뒤, 같은 대기표와 숫자로
        request_ids += [failed.request_id, retry.request_id]
        results[name] = (failed.status, failed.reason, failed.set_cookie, unchanged, old_works, rows, counted, retry.status)
        evidence.step(f"{name}에 쓸 수 없을 때 로그인", http=failed.status, reason=failed.reason, cookie_issued=failed.set_cookie is not None,
                      sessions_unchanged=unchanged, old_session_works=old_works, audit=rows, counted_as_wrong=counted, retry_http=retry.status)

    allowed = sum(e["action"] == "auth.login" and e["result"] == "ALLOW" for r in request_ids for e in audit_rows(r))
    created = len(sessions() - before_all)
    evidence.step("성공으로 기록된 로그인 수와 새 세션 수", allowed=allowed, new_sessions=created)
    session_down = (503, "SESSION_UNAVAILABLE", None, True, True, [["ERROR", "SESSION_UNAVAILABLE"]], "0", 200)
    assert results == {"세션 표": session_down, "세션 내용 표": session_down,
                       "감사 표": (503, "AUDIT_UNAVAILABLE", None, True, True, [], "0", 200)}
    assert allowed == created == 3

    again = login(id_token("alice"), cookie=old)  # 성공하면 전에 쓰던 세션은 끝난다
    after = [alive(c) for c in (old, again.cookie)]
    evidence.step("로그인한 채로 다시 로그인", http=again.status, old_session_works=after[0], new_session_works=after[1])
    assert again.status == 200 and after == [False, True]
