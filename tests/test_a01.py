"""A01 — 업무 조회 10건이 키 서버 기록에도 10건으로 남는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_a01.py -v
"""

from __future__ import annotations

import time
import uuid

import pytest

import audit_check
import lab
from conftest import RUN_ID, temp_servers
from test_audit import call, rows

DOC = f"A01-{RUN_ID}"
TEMP = {"a01-nocache": (8083, {"LAB_DEK_CACHE_TTL": "0s"}),
        "a01-cache": (8084, {"LAB_DEK_CACHE_CHECK_INTERVAL": "1s"})}


@pytest.mark.scenario("A01", "캐시가 있으면 업무 조회 10건 중 1건만 키 서버 기록에 남는다")
def test_a01_app_and_kms_records(evidence):
    assert lab.create_record("alice", "A01 가상 본문", doc_no=DOC)[0] == 201
    seen = {}
    with temp_servers(TEMP) as servers:
        for name in TEMP:
            replies = []
            for _ in range(10):
                replies.append(call("GET", f"/api/records/by-doc-no/{DOC}", "alice", base=servers[name]))
                time.sleep(0.25)  # 캐시 서버가 1초마다 하는 권한 확인이 조회 사이에 끼어들게 한다
            assert all(status == 200 for status, _, _ in replies)
            seen[name] = [request_id for _, request_id, _ in replies]
    calls = audit_check.kms_calls()
    result = {}
    for name, ids in seen.items():
        events = [row for request_id in ids for row in rows(request_id)]
        linked = [c for c in calls if c.request_id in ids]
        result[name] = {"app_records": len(events), "cache_hits": sum(e["detail"]["dek_cache"] == "hit" for e in events),
                        "kms_calls": len(linked), "kms_log_lines": sum(c.lines for c in linked),
                        "rechecks_counted_apart": sum(c.request_id == f"cache-recheck:{name}" for c in calls)}
        evidence.step(name, **result[name])
        # 앱이 KMS 를 불렀다고 적은 요청과 키 서버에 남은 요청이 같은 요청인가
        assert {e["request_id"] for e in events if e["detail"]["kms_ops"]} == {c.request_id for c in linked}
    assert result["a01-nocache"] == {"app_records": 10, "cache_hits": 0, "kms_calls": 10, "kms_log_lines": 20, "rechecks_counted_apart": 0}
    rechecks = result["a01-cache"].pop("rechecks_counted_apart")
    assert result["a01-cache"] == {"app_records": 10, "cache_hits": 9, "kms_calls": 1, "kms_log_lines": 2} and rechecks > 0


@pytest.mark.scenario("A01-direct", "앱을 거치지 않은 키 사용은 짝이 없는 호출로 드러나고, 감사 파일에 비밀 값이 없다")
def test_a01_use_without_app(evidence):
    before = audit_check.match(1)
    fake = str(uuid.uuid4())
    wrapped = lab.psql("SELECT wrapped_dek FROM dek WHERE tenant_id = 'tenant-a' AND status = 'ACTIVE';")
    url = f"{lab.BAO_ADDR}/v1/transit/decrypt/tenant-a-kek"
    opened = []
    for headers in ({}, {"X-Request-Id": fake}):
        status, body = lab.http("POST", url, {"ciphertext": wrapped}, token=lab.app_token(), headers=headers)
        assert status == 200
        opened.append(body["data"]["plaintext"])
    after = audit_check.match(1)
    new = after["kms_without_app"][len(before["kms_without_app"]):]
    evidence.step("앱 토큰으로 직접 호출 2번", found=[[c.path, c.request_id == fake, c.error == ""] for c in new],
                  app_requests_without_kms_record=len(after["app_without_kms"]))
    assert [(c.path, c.request_id) for c in new] == [("transit/decrypt/tenant-a-kek", ""), ("transit/decrypt/tenant-a-kek", fake)]
    assert after["app_without_kms"] == [] and after["kms_calls_linked"] > 0

    log = lab.compose("exec", "-T", "openbao", "cat", audit_check.KMS_LOG, capture=True).stdout
    hidden = [lab.app_token(), lab.admin_token(), lab.backup_token(), lab.root_token(), "vault:v", *opened]
    leaked = sum(text in log for text in hidden)
    evidence.step("감사 파일에서 토큰, 잠긴 키, 풀린 키 검색", lines=len(log.splitlines()), hits=leaked, kek_name_found="tenant-a-kek" in log)
    assert leaked == 0 and "tenant-a-kek" in log
