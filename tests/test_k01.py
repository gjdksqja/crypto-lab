"""K01 — 두 회사의 같은 문서 번호를 구별한다 (V2.1 1회차, 기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_k01.py -v
"""

from __future__ import annotations

import json
import secrets

import pytest

import lab
from conftest import RUN_ID


def audit_event(request_id: str) -> dict:
    out = lab.compose("logs", "app-a", "--no-log-prefix", "--since", "5m", capture=True).stdout
    for line in out.splitlines():
        if request_id in line and line.startswith("{"):
            return json.loads(line)
    raise AssertionError("감사 이벤트를 찾지 못함")


def db_dump() -> str:
    """DB 전체를 메모리로만 읽는다 (파일로 남기지 않음). bytea 는 16진수로 나온다."""
    env = lab.read_env(lab.PG_ENV)
    return lab.compose("exec", "-T", "postgres", "pg_dump", "-U", env["POSTGRES_USER"], "-d", env["POSTGRES_DB"],
                       capture=True).stdout


@pytest.mark.scenario("K01", "두 회사의 같은 문서 번호 저장, 앱 재시작 후 조회, DB 원문 0건")
def test_k01_same_doc_no_in_two_tenants(evidence):
    doc, only_a = f"D7-{RUN_ID}", f"A1-{RUN_ID}"
    mark = {t: secrets.token_hex(16) for t in lab.TENANTS}  # 본문 표식. 증거에는 남기지 않는다
    text = {t: f"{t} K01 본문 {mark[t]}" for t in lab.TENANTS}

    s_a, a = lab.create_record("alice", text["tenant-a"], doc_no=doc)
    s_b, b = lab.create_record("bob", text["tenant-b"], doc_no=doc)
    evidence.step("POST 같은 doc_no", doc_no=doc, status_a=s_a, status_b=s_b, record_id_a=a.get("record_id"),
                  record_id_b=b.get("record_id"), dek_id_a=a.get("dek_id"), dek_id_b=b.get("dek_id"))
    assert (s_a, s_b) == (201, 201)
    assert a["record_id"] != b["record_id"] and a["dek_id"] != b["dek_id"]

    s_dup, dup = lab.create_record("alice", "덮어쓰면 안 되는 값", doc_no=doc)
    evidence.step("POST 같은 회사에 같은 doc_no", status=s_dup, reason_code=dup.get("reason_code"))
    assert (s_dup, dup["reason_code"]) == (409, "DOC_NO_CONFLICT")

    lab.compose("restart", "app-a", capture=True)
    lab.wait_for("App A 재시작", lambda: lab.http("GET", f"{lab.APP_A}/api/health")[0] == 200, timeout=60, interval=0.5)
    evidence.step("docker compose restart app-a")

    for actor, tenant, created in (("amy", "tenant-a", a), ("ben", "tenant-b", b)):
        status, body = lab.read_doc(actor, doc)
        same = body.get("value") == text[tenant]
        evidence.step("GET by-doc-no (재시작 후)", actor=actor, doc_no=doc, status=status,
                      record_id=body.get("record_id"), own_content=same)
        assert status == 200 and same and body["record_id"] == created["record_id"]

    # 회사 A 에만 있는 번호: B 에게는 "없음"으로 보이고 키도 쓰지 않는다
    assert lab.create_record("alice", "회사 A 에만 있는 문서", doc_no=only_a)[0] == 201
    s_miss, miss = lab.read_doc("bob", only_a)
    ev = audit_event(miss["request_id"])
    evidence.step("GET 회사 A 에만 있는 doc_no", actor="bob", doc_no=only_a, status=s_miss,
                  reason_code=miss.get("reason_code"), audit_kms_ops=ev["kms_ops"], audit_result=ev["result"])
    assert (s_miss, miss["reason_code"]) == (404, "RECORD_NOT_FOUND")
    assert ev["kms_ops"] == [] and ev["result"] == "DENY"

    # 저장된 원문 0건. 먼저 이 검색 방법이 실제로 찾아내는지 확인한다 (doc_no 문자열, 암호문 16진수)
    dump = db_dump()
    ct_hex = lab.psql(f"SELECT encode(ct, 'hex') FROM record WHERE record_id = '{a['record_id']}';")
    assert doc in dump and ct_hex in dump, "덤프 검색 방법이 동작하지 않음"
    logs = lab.compose("logs", "app-a", "--no-log-prefix", "--since", "5m", capture=True).stdout
    assert doc in logs, "로그 검색 방법이 동작하지 않음"
    hits_db = sum(dump.count(m) + dump.count(m.encode().hex()) for m in mark.values())
    hits_log = sum(logs.count(m) for m in mark.values())
    evidence.step("본문 표식 검색", db_hits=hits_db, app_log_hits=hits_log, search_method_verified=True)
    assert (hits_db, hits_log) == (0, 0)
