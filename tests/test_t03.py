"""T03, T04 — 운영자가 자기 회사 설정 한 칸만 바꾸고, 나머지는 그대로인가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_t03.py -v
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

import lab
from conftest import RUN_ID
from idp import Reply, audit_rows, call, id_token, login

PATH = "/route-T1/api/settings"
DOC = f"T03-{RUN_ID}"


def stored() -> dict[str, dict]:
    """DB 에 저장된 설정 전체. {회사: 행}"""
    rows = lab.psql("SELECT row_to_json(s) FROM tenant_setting s;").splitlines()
    return {r["tenant_id"]: r for r in map(json.loads, rows)}


def documents() -> str:
    return lab.psql("SELECT count(*), md5(string_agg(r::text, '' ORDER BY record_id)) FROM record r;")


def change(cookie: str, version, changes, **extra) -> Reply:
    return call("PATCH", PATH, {"version": version, "changes": changes} | extra, cookie=cookie)


@pytest.fixture(scope="module")
def cookies() -> dict[str, str]:
    return {actor: login(id_token(actor)).cookie for actor in ("olga", "oscar", "alice")}


@pytest.mark.scenario("T03", "설정 한 칸을 바꾸면 그 칸과 버전, 수정 정보만 바뀐다")
def test_t03_change_one_field(evidence, cookies):
    before, docs = stored(), documents()
    seen = call("GET", PATH, cookie=cookies["olga"])
    old = before["tenant-a"]["settings"]["print_limit"]
    new = 50 if old != 50 else 60
    evidence.step("olga 가 설정 조회", http=seen.status, shown=sorted(seen.body["settings"]), stored=sorted(before["tenant-a"]["settings"]))
    assert seen.status == 200 and sorted(seen.body["settings"]) == ["print_limit", "retention_days"]
    assert "beta_viewer" in before["tenant-a"]["settings"] and seen.body["version"] == before["tenant-a"]["version"]

    reply = change(cookies["olga"], seen.body["version"], {"print_limit": new})
    after = stored()
    a0, a1 = before["tenant-a"], after["tenant-a"]
    changed = sorted(k for k in a1 if a1[k] != a0[k])
    changed_settings = sorted(k for k in a0["settings"].keys() | a1["settings"].keys() if a0["settings"].get(k) != a1["settings"].get(k))
    others_same = {t: after[t] == before[t] for t in before if t != "tenant-a"}
    evidence.step("출력 한도만 수정", http=reply.status, columns_changed=changed, settings_changed=changed_settings,
                  version=[a0["version"], a1["version"]], other_tenants_same=others_same, documents_same=documents() == docs)
    assert reply.status == 200 and reply.body["settings"]["print_limit"] == new == a1["settings"]["print_limit"]
    # 직전에도 olga 가 고쳤으면 updated_by 는 같은 값이다. 누가 고쳤는지는 아래에서 따로 확인한다
    assert set(changed) - {"updated_by"} == {"settings", "updated_at", "version"} and changed_settings == ["print_limit"]
    assert a1["version"] == a0["version"] + 1 == reply.body["version"] and a1["updated_by"] == "olga"
    assert all(others_same.values()) and documents() == docs

    (row,) = audit_rows(reply.request_id)
    detail = {k: row["detail"][k] for k in ("before", "after", "version", "via")}
    evidence.step("감사 기록", actor=row["actor_id"], action=row["action"], target=row["target_id"], detail=detail)
    assert (row["actor_id"], row["action"], row["target_id"], row["result"]) == ("olga", "setting.change", "print_limit", "ALLOW")
    assert detail == {"before": str(old), "after": new, "version": a1["version"], "via": "relay:tenant-a"}


@pytest.mark.scenario("T03-denied", "허용하지 않은 변경은 모두 거부되고 설정은 한 글자도 바뀌지 않는다")
def test_t03_denied(evidence, cookies):
    before, docs = stored(), documents()
    olga, alice, v = cookies["olga"], cookies["alice"], before["tenant-a"]["version"]
    doc_id = lab.psql("SELECT record_id FROM record WHERE tenant_id = 'tenant-a' ORDER BY created_at LIMIT 1;")
    bad, not_editable, role = (400, "BAD_REQUEST"), (400, "SETTING_NOT_EDITABLE"), (403, "FORBIDDEN_ROLE")
    cases = {
        "허용하지 않은 칸": (change(olga, v, {"retention_days": 1}), not_editable),
        "앱이 모르는 칸": (change(olga, v, {"beta_viewer": 1}), not_editable),
        "없는 칸 추가": (change(olga, v, {"new_field": 1}), not_editable),
        "범위 밖 (-1)": (change(olga, v, {"print_limit": -1}), bad),
        "범위 밖 (10001)": (change(olga, v, {"print_limit": 10001}), bad),
        "소수": (change(olga, v, {"print_limit": 10.5}), bad),
        "문자열": (change(olga, v, {"print_limit": "10"}), bad),
        "참/거짓": (change(olga, v, {"print_limit": True}), bad),
        "null": (change(olga, v, {"print_limit": None}), bad),
        "두 칸 한꺼번에": (change(olga, v, {"print_limit": 1, "retention_days": 1}), bad),
        "본문에 회사를 적음": (change(olga, v, {"print_limit": 1}, tenant_id="tenant-b"), bad),
        "버전 없음": (call("PATCH", PATH, {"changes": {"print_limit": 1}}, cookie=olga), bad),
        "다른 회사 경로": (call("PATCH", "/route-T2/api/settings", {"version": v, "changes": {"print_limit": 1}}, cookie=olga), (403, "ROUTE_TENANT_MISMATCH")),
        "등록되지 않은 회사 경로": (call("PATCH", "/route-T9/api/settings", {"version": v, "changes": {"print_limit": 1}}, cookie=olga), (404, "ROUTE_NOT_FOUND")),
        "일반 사용자가 설정 조회": (call("GET", PATH, cookie=alice), role),
        "일반 사용자가 설정 수정": (change(alice, v, {"print_limit": 1}), role),
        "운영자가 문서 조회": (call("GET", f"/route-T1/api/records/{doc_id}", cookie=olga), role),
        "운영자가 문서 저장": (call("POST", "/route-T1/api/records", {"doc_no": DOC, "field_name": "contact", "value": "가상"}, cookie=olga), role),
        "운영자가 API 키로 직접 문서 조회": (Reply(*lab.read_record("olga", doc_id), None, None), role),
    }
    assert lab.block_tenant("tenant-a", "T03 시험")
    try:
        cases["긴급 차단 중"] = (change(olga, v, {"print_limit": 1}), (403, "TENANT_BLOCKED"))
    finally:
        lab.unblock_tenant("tenant-a")
    for name, (reply, _) in cases.items():
        evidence.step(name, http=reply.status, reason=reply.reason, document_returned="value" in reply.body)
    evidence.step("거부한 뒤의 상태", settings_same=stored() == before, documents_same=documents() == docs)
    assert {n: (r.status, r.reason) for n, (r, _) in cases.items()} == {n: e for n, (_, e) in cases.items()}
    assert not any("value" in r.body or "settings" in r.body for r, _ in cases.values())
    assert stored() == before and documents() == docs

    # 역할 거부도 누가 무엇을 하려 했는지 남고, 키 서버는 부르지 않는다
    (row,) = audit_rows(cases["운영자가 문서 조회"][0].request_id)
    evidence.step("역할 거부의 감사 기록", actor=row["actor_id"], action=row["action"], result=row["result"], kms_ops=row["detail"]["kms_ops"])
    assert (row["actor_id"], row["action"], row["result"], row["detail"]["kms_ops"]) == ("olga", "auth.role", "DENY", [])


@pytest.mark.scenario("T04", "같은 버전을 읽은 요청은 하나만 반영되고 나머지는 충돌로 끝난다")
def test_t04_optimistic_lock(evidence, cookies):
    start = stored()["tenant-a"]
    first = change(cookies["olga"], start["version"], {"print_limit": 11})
    stale = change(cookies["oscar"], start["version"], {"print_limit": 22})
    middle = stored()["tenant-a"]
    evidence.step("같은 버전으로 차례로 수정", http=[first.status, stale.status], reason=stale.reason,
                  version=[start["version"], middle["version"]], print_limit=middle["settings"]["print_limit"])
    assert (first.status, stale.status, stale.reason) == (200, 409, "SETTING_CHANGED")
    assert middle["version"] == start["version"] + 1 and middle["settings"]["print_limit"] == 11 and middle["updated_by"] == "olga"

    with ThreadPoolExecutor(10) as pool:
        replies = list(pool.map(lambda i: change(cookies[("olga", "oscar")[i % 2]], middle["version"], {"print_limit": 100 + i}), range(10)))
    end = stored()["tenant-a"]
    won = [i for i, r in enumerate(replies) if r.status == 200]
    rows = [e for r in replies for e in audit_rows(r.request_id)]
    allowed = [e for e in rows if e["result"] == "ALLOW"]
    evidence.step("두 운영자가 동시에 10번 수정", http=sorted(r.status for r in replies), version=[middle["version"], end["version"]],
                  servers=sorted({e["instance_id"] for e in rows}), audit_allowed=len(allowed), audit_denied=len(rows) - len(allowed))
    assert sorted((r.status, r.reason) for r in replies) == [(200, None)] + [(409, "SETTING_CHANGED")] * 9
    assert end["version"] == middle["version"] + 1 and end["settings"]["print_limit"] == 100 + won[0]
    assert len(allowed) == 1 and len(rows) == 10 and {e["instance_id"] for e in rows} == {"app-a", "app-b"}


@pytest.mark.scenario("T03-atomic", "감사 기록을 못 남기면 설정도 바뀌지 않는다")
def test_t03_atomic_with_audit(evidence, cookies):
    before = stored()
    v = before["tenant-a"]["version"]
    lab.psql("REVOKE INSERT ON audit_event FROM lab_app;")
    try:
        reply = change(cookies["olga"], v, {"print_limit": 77})
    finally:
        lab.psql("GRANT INSERT ON audit_event TO lab_app;")
    unchanged = stored() == before
    again = change(cookies["olga"], v, {"print_limit": 100})  # 대조: 기록할 수 있으면 같은 버전으로 성공한다
    evidence.step("감사 표에 쓸 수 없을 때 수정", http=reply.status, reason=reply.reason, settings_same=unchanged, retry=again.status)
    assert (reply.status, reply.reason) == (503, "AUDIT_UNAVAILABLE") and unchanged and again.status == 200
