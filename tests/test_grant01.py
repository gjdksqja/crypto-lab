"""GRANT-01 — 다른 회사 자료는 유효한 예외 허가가 있을 때만 읽는다 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_grant01.py -v
"""

from __future__ import annotations

import json
import subprocess

import pytest

import lab
from conftest import RUN_ID

DENY = (403, "FORBIDDEN_TENANT")


def audit_event(request_id: str) -> dict:
    out = lab.compose("logs", "app-a", "--no-log-prefix", "--since", "2m", capture=True).stdout
    for line in out.splitlines():
        if request_id in line and line.startswith("{"):
            return json.loads(line)
    raise AssertionError("감사 이벤트를 찾지 못함")


@pytest.fixture
def docs():
    """회사 B 문서 세 건: contact 두 건, memo 한 건. 시험이 끝나면 만든 허가를 모두 회수한다."""
    nos = {k: f"G{k}-{RUN_ID}" for k in ("one", "two", "memo")}
    ids = {}
    for k, no in nos.items():
        status, body = lab.create_record("bob", f"GRANT-01 {k}", field="memo" if k == "memo" else "contact", doc_no=no)
        assert status == 201
        ids[k] = body["record_id"]
    yield nos, ids
    for grant in lab.psql(f"SELECT grant_id FROM access_grant WHERE reason = 'GRANT-01 {RUN_ID}' AND revoked_at IS NULL;", service="eam-db").splitlines():
        assert lab.revoke_access(grant)


@pytest.mark.scenario("GRANT-01", "예외 허가가 있을 때만 다른 회사 자료 조회")
def test_grant01(evidence, docs):
    nos, ids = docs
    issue = dict(reason=f"GRANT-01 {RUN_ID}", granted_by="manager")

    def read(label: str, actor: str = "alice", doc: str = nos["one"]) -> tuple[int, str | None]:
        status, body = lab.read_from_tenant(actor, "tenant-b", doc)
        ev = audit_event(body["request_id"]) if status != 200 else None
        evidence.step(label, actor=actor, target_tenant="tenant-b", doc_no=doc, status=status,
                      reason_code=body.get("reason_code"), audit_kms_ops=ev and ev["kms_ops"], audit_dek_cache=ev and ev["dek_cache"])
        if status != 200:
            assert ev["kms_ops"] == [] and ev["dek_cache"] is None
            assert ev["target_tenant_id"] == "tenant-b" and "value" not in body
        return status, body.get("reason_code") if status != 200 else body["value"]

    assert read("허가 없음") == DENY

    one = lab.grant_access("alice", "tenant-b", doc_no=nos["one"], **issue)
    assert read("ONE 허가") == (200, "GRANT-01 one")
    out = lab.compose("logs", "app-a", "--no-log-prefix", "--since", "1m", capture=True).stdout
    allowed = [json.loads(x) for x in out.splitlines() if x.startswith("{") and one in x]
    evidence.step("ONE 허가 감사 기록", grant_id=one, events=len(allowed), tenant_id=allowed[0]["tenant_id"],
                  target_tenant_id=allowed[0]["target_tenant_id"], result=allowed[0]["result"])
    assert len(allowed) == 1 and allowed[0]["result"] == "ALLOW"
    assert (allowed[0]["tenant_id"], allowed[0]["target_tenant_id"]) == ("tenant-a", "tenant-b")

    # 허가받지 않은 문서와 존재하지 않는 문서는 응답이 같다
    assert read("같은 허가로 다른 문서", doc=nos["two"]) == DENY
    assert read("없는 문서 번호", doc=f"none-{RUN_ID}") == DENY
    assert read("허가받지 않은 동료", actor="amy") == DENY
    s_id, b_id = lab.read_record("alice", ids["one"])
    evidence.step("허가가 있어도 record_id 경로", status=s_id, reason_code=b_id.get("reason_code"))
    assert (s_id, b_id["reason_code"]) == DENY

    assert lab.revoke_access(one)
    assert read("회수 직후") == DENY

    # 만료: 발급과 만료 시각을 모두 과거로 둔 허가
    lab.psql("INSERT INTO access_grant (actor_id, target_tenant_id, action, resource_type, scope, doc_no, reason, "
             f"granted_by, auth_epoch, created_at, expires_at) VALUES ('alice', 'tenant-b', 'READ', 'contact', 'ONE', '{nos['one']}', "
             f"'GRANT-01 {RUN_ID}', 'manager', (SELECT epoch FROM account_auth WHERE actor_id = 'alice'), now() - interval '2 hours', now() - interval '1 second');")
    assert read("만료된 허가") == DENY

    lab.grant_access("alice", "tenant-b", everything=True, **issue)
    assert read("ALL 허가, contact", doc=nos["two"]) == (200, "GRANT-01 two")
    assert read("ALL 허가, 다른 종류 memo", doc=nos["memo"]) == DENY


@pytest.mark.scenario("GRANT-01-auth", "새 경로와 등록하지 않은 경로도 인증 필요")
def test_grant01_new_paths_need_auth(evidence):
    for path in ("/api/tenants/tenant-b/records/by-doc-no/D7", "/api/admin"):
        status, body = lab.http("GET", f"{lab.APP_A}{path}")
        evidence.step("API 키 없이 GET", path=path, status=status, reason_code=body.get("reason_code"))
        assert (status, body["reason_code"]) == (401, "UNAUTHENTICATED")
    assert lab.http("GET", f"{lab.APP_A}/api/health")[0] == 200


@pytest.mark.scenario("GRANT-01-db", "잘못된 허가는 DB가 저장을 거부")
def test_grant01_db_constraints(evidence):
    cols = "actor_id, target_tenant_id, action, resource_type, scope, doc_no, reason, granted_by, expires_at, auth_epoch"
    bad = {
        "ONE 인데 문서 번호 없음": ("grant_scope_doc", "'ONE', NULL, 'r', 'manager', now() + interval '1 hour'"),
        "ALL 인데 문서 번호 있음": ("grant_scope_doc", "'ALL', 'D7', 'r', 'manager', now() + interval '1 hour'"),
        "ALL 24시간 초과": ("grant_period", "'ALL', NULL, 'r', 'manager', now() + interval '25 hours'"),
        "스스로 허가": ("grant_not_self", "'ONE', 'D7', 'r', 'alice', now() + interval '1 hour'"),
        "만료 없음": ("expires_at", "'ONE', 'D7', 'r', 'manager', NULL"),
    }
    for name, (constraint, values) in bad.items():
        with pytest.raises(subprocess.CalledProcessError) as e:
            lab.psql(f"BEGIN; INSERT INTO access_grant ({cols}) VALUES ('alice', 'tenant-b', 'READ', 'contact', {values}, 1); ROLLBACK;")
        evidence.step(name, rejected_by=constraint)
        assert constraint in e.value.stderr
