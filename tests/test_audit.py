"""AUD-01~03 — 앱 감사 기록: 빠짐없이 남는가, 앱이 고칠 수 없는가, 못 남기면 문서를 막는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_audit.py -v
AUD-03 은 감사 표의 추가 권한을 잠시 빼거나 표를 잠근다. 끝나면 되돌린다.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request

import pytest

import lab
from conftest import RUN_ID, server_log
from test_db01 import sqlstates

DOC, SECRET = f"AUD-{RUN_ID}", f"AUD 가상 본문 {RUN_ID}"


def call(method: str, path: str, actor: str | None = None, body: dict | None = None, base: str = lab.APP_A) -> tuple[int, str, dict]:
    """(상태, 응답 헤더의 요청 번호, 본문)"""
    headers = {"Content-Type": "application/json"}
    if actor:
        headers["Authorization"] = f"Bearer {lab.api_keys()[actor]['api_key']}"
    req = urllib.request.Request(f"{base}{path}", method=method, headers=headers,
                                 data=json.dumps(body).encode() if body else None)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.headers["X-Request-Id"], json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, e.headers["X-Request-Id"], json.loads(e.read())


def create(doc_no: str) -> tuple[int, str, dict]:
    return call("POST", "/api/records", "alice", {"doc_no": doc_no, "field_name": "contact", "value": SECRET})


def rows(request_id: str) -> list[dict]:
    out = lab.psql(f"SELECT row_to_json(a) FROM audit_event a WHERE request_id = {lab.quote(request_id)};", user="lab_audit")
    return [json.loads(line) for line in out.splitlines()]


@pytest.mark.scenario("AUD-01", "요청마다 감사 기록이 정확히 한 건 남고 원문은 들어가지 않는다")
def test_aud01_every_request_is_recorded(evidence):
    created = create(DOC)
    record_id = created[2]["record_id"]
    calls = {  # 이름: (응답, 기대 상태, 기대 결과, 기대 사유, 기대 사용자, 기록에 남을 문서 번호)
        "저장": (created, 201, "ALLOW", None, "alice", DOC),
        "문서 번호로 조회": (call("GET", f"/api/records/by-doc-no/{DOC}", "alice"), 200, "ALLOW", None, "alice", DOC),
        "내부 번호로 조회": (call("GET", f"/api/records/{record_id}", "alice"), 200, "ALLOW", None, "alice", DOC),
        "다른 회사가 내부 번호로 조회": (call("GET", f"/api/records/{record_id}", "bob"), 403, "DENY", "FORBIDDEN_TENANT", "bob", DOC),
        "없는 문서": (call("GET", f"/api/records/by-doc-no/{DOC}-none", "alice"), 404, "DENY", "RECORD_NOT_FOUND", "alice", f"{DOC}-none"),
        "문서 번호 중복": (create(DOC), 409, "DENY", "DOC_NO_CONFLICT", "alice", DOC),
        "API 키 없음": (call("GET", f"/api/records/{record_id}"), 401, "DENY", "UNAUTHENTICATED", None, None),
    }
    printed = {}
    for line in server_log("app-a"):
        if '{"event_id"' in line:
            event = json.loads(line[line.index("{"):])
            printed.setdefault(event["request_id"], []).append(event)
    ok = True
    for name, ((status, request_id, _), *expected) in calls.items():
        found = rows(request_id)
        copies = printed.get(request_id, [])
        actual = [status, *(found[0][k] for k in ("result", "reason_code", "actor_id", "doc_no"))] if found else [status]
        same_copy = [e["event_id"] for e in copies] == [r["event_id"] for r in found] and all(
            e.get(k) == found[0][k] for e in copies for k in ("result", "reason_code", "actor_id", "doc_no"))
        evidence.step(name, rows=len(found), actual=actual, stdout_copy_matches=same_copy)
        ok &= len(found) == 1 and actual == expected and same_copy
    assert ok

    other = rows(calls["다른 회사가 내부 번호로 조회"][0][1])[0]
    assert (other["tenant_id"], other["target_tenant_id"]) == ("tenant-b", "tenant-a")
    listed = lab.audit(doc=DOC, hours=1)
    evidence.step("lab.py audit --doc", rows=len(listed))
    assert len(listed) == 5

    recent = lab.psql("SELECT a::text FROM audit_event a WHERE at > now() - interval '1 hour';", user="lab_audit")
    hidden = [SECRET, "가상고객", "vault:v", *(k["api_key"] for k in lab.api_keys().values())]
    leaked = sum(text in recent for text in hidden)
    evidence.step("최근 1시간 감사 기록에서 원문, 잠긴 키, API 키 검색", rows=len(recent.splitlines()), hits=leaked,
                  doc_no_found=DOC in recent)  # 대조: 문서 번호는 같은 방법으로 찾아진다
    assert leaked == 0 and DOC in recent


@pytest.mark.scenario("AUD-02", "앱은 감사 기록을 추가만, 감사 조회 계정은 읽기만 할 수 있다")
def test_aud02_role_boundary(evidence):
    insert = ("INSERT INTO audit_event (event_id, at, instance_id, actor_type, action, result, detail) "
              "VALUES (gen_random_uuid(), now(), 'test', 'user', 'test', 'ALLOW', '{}')")
    change = {"수정": "UPDATE audit_event SET result = result WHERE false", "삭제": "DELETE FROM audit_event WHERE false",
              "비우기": "TRUNCATE audit_event", "표 삭제": "DROP TABLE audit_event"}
    read = {"읽기": "SELECT count(*) FROM audit_event"}
    others = {f"{t} 읽기": f"SELECT count(*) FROM {t}" for t in ("record", "dek", "app_user", "tenant", "access_grant")}
    denied = {"lab_app": sqlstates("lab_app", change | read), "lab_reencrypt": sqlstates("lab_reencrypt", change | read),
              "lab_audit": sqlstates("lab_audit", change | others | {"추가": insert})}
    allowed = {"lab_app": sqlstates("lab_app", {"추가": insert}), "lab_reencrypt": sqlstates("lab_reencrypt", {"추가": insert}),
               "lab_audit": sqlstates("lab_audit", read)}
    evidence.step("거부", sqlstate=denied)
    evidence.step("허용", sqlstate=allowed)
    assert all(code == "42501" for r in denied.values() for code in r.values())
    assert all(code == "00000" for r in allowed.values() for code in r.values())


@pytest.mark.scenario("AUD-03", "감사 기록을 못 남기면 문서를 보여 주지도 저장하지도 않는다")
def test_aud03_no_record_no_document(evidence):
    doc = f"{DOC}-3"
    path = f"/api/records/by-doc-no/{doc}"
    status, _, body = create(doc)
    assert status == 201

    def state() -> str:
        return lab.psql("SELECT (SELECT count(*) FROM record), (SELECT sum(encrypt_count) FROM dek);")

    def summary(result: tuple[int, str, dict]) -> list:
        return [result[0], result[2].get("reason_code"), "value" in result[2]]

    before = state()
    lab.psql("REVOKE INSERT ON audit_event FROM lab_app;")
    try:
        got = {"조회": summary(call("GET", path, "alice")), "저장": summary(create(f"{doc}-new")),
               "다른 회사 문서 요청": summary(call("GET", f"/api/records/{body['record_id']}", "bob"))}
        after = state()
    finally:
        lab.psql("GRANT INSERT ON audit_event TO lab_app;")
    evidence.step("감사 표에 쓸 수 없을 때", results=got, records_and_key_use_unchanged=before == after)
    assert got == {"조회": [503, "AUDIT_UNAVAILABLE", False], "저장": [503, "AUDIT_UNAVAILABLE", False],
                   "다른 회사 문서 요청": [403, "FORBIDDEN_TENANT", False]}
    assert before == after

    db = lab.read_env(lab.PG_ENV)
    holder = subprocess.Popen(["docker", "compose", "exec", "-T", "postgres", "psql", "-q", "-U", db["POSTGRES_USER"], "-d", db["POSTGRES_DB"],
                               "-c", "BEGIN; LOCK TABLE audit_event IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(8); ROLLBACK;"],
                              cwd=lab.ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        lab.wait_for("감사 표 잠금", lambda: lab.psql(
            "SELECT count(*) FROM pg_locks WHERE relation = 'audit_event'::regclass AND mode = 'AccessExclusiveLock' AND granted;") == "1",
            timeout=5, interval=0.2)
        started = time.monotonic()
        locked = summary(call("GET", path, "alice"))
        waited = round(time.monotonic() - started, 1)
    finally:
        holder.wait(timeout=30)
    evidence.step("감사 표가 잠겨 있을 때 조회", result=locked, seconds=waited)
    assert locked == [503, "AUDIT_UNAVAILABLE", False] and 2.5 <= waited < 6

    status, request_id, body = call("GET", path, "alice")
    evidence.step("복구 뒤 조회", status=status, text_matches=body.get("value") == SECRET, rows=len(rows(request_id)))
    assert status == 200 and body["value"] == SECRET and len(rows(request_id)) == 1
