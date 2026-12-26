"""K08 — 앱이 키를 캐시에 들고 있을 때 권한을 끊으면 언제 막히는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_k08.py -v
"""

from __future__ import annotations

import json
import time
from contextlib import contextmanager

import pytest

import lab
from conftest import RUN_ID, server_log, temp_servers
from test_session1 import wait_bao_responds

CHECK = 3  # 초
OK, BLOCKED, FORBIDDEN = (200, None), (403, "TENANT_BLOCKED"), (403, "FORBIDDEN_TENANT")


@contextmanager
def kms_denies(kek: str):
    """OpenBao 정책에서 앱의 이 KEK 사용 권한만 뺀다. 끝나면 저장소의 정책으로 되돌린다."""
    policy = (lab.POLICIES / "app-crypto.hcl").read_text(encoding="utf-8")
    deny = "".join(f'\npath "transit/{op}/{kek}" {{ capabilities = ["deny"] }}\n' for op in ("decrypt", "datakey/plaintext"))

    def put(text: str) -> None:
        status, _ = lab.http("PUT", f"{lab.BAO_ADDR}/v1/sys/policies/acl/app-crypto", {"policy": text}, token=lab.root_token())
        assert status == 204

    try:
        put(policy + deny)
        yield
    finally:
        put(policy)


@pytest.fixture(scope="module")
def servers():
    with temp_servers({
        "k08-check": (8083, {"LAB_DEK_CACHE_CHECK_INTERVAL": f"{CHECK}s"}),
        "k08-nocheck": (8084, {"LAB_DEK_CACHE_CHECK_INTERVAL": "1h"}),
    }) as base:
        yield base


@pytest.fixture
def ctx(servers):
    """회사 A, B 문서를 하나씩 만들고 모든 서버의 캐시에 두 회사 키를 올린다."""
    docs = {"alice": f"K08a-{RUN_ID}-{time.monotonic_ns()}", "bob": f"K08b-{RUN_ID}-{time.monotonic_ns()}"}
    for actor, no in docs.items():
        assert lab.create_record(actor, "K08 가상 본문", doc_no=no)[0] == 201

    def read(server: str, actor: str = "bob") -> tuple[int, str | None]:
        status, body = lab.read_doc(actor, docs[actor], base=servers[server])
        assert status == 200 or "value" not in body
        return status, body.get("reason_code")

    def last_cache(server: str, actor: str = "bob") -> str | None:
        events = [json.loads(x) for x in server_log(server) if x.startswith("{") and docs[actor] in x]
        return events[-1]["dek_cache"]

    for s in servers:
        for actor in docs:
            assert read(s, actor) == OK and read(s, actor) == OK
            assert last_cache(s, actor) == "hit"
    return servers, docs, read, last_cache


@pytest.mark.scenario("K08-grant", "캐시에 키가 있어도 예외 허가를 회수하면 바로 거부")
def test_k08_grant_revoked(evidence, ctx):
    servers, docs, *_ = ctx
    grant = lab.grant_access("alice", "tenant-b", f"K08 {RUN_ID}", "manager", doc_no=docs["bob"])

    def read(base: str) -> tuple[int, str | None]:
        status, body = lab.http("GET", f"{base}/api/tenants/tenant-b/records/by-doc-no/{docs['bob']}",
                                headers={"Authorization": f"Bearer {lab.api_keys()['alice']['api_key']}"})
        return status, body.get("reason_code")

    before = {s: read(lab.APPS[s]) for s in lab.APPS}
    assert lab.revoke_access(grant)
    after = {s: read(lab.APPS[s]) for s in lab.APPS}
    evidence.step("허가 있음", result=before)
    evidence.step("회수 후 첫 요청", result=after)
    assert before == dict.fromkeys(lab.APPS, OK) and after == dict.fromkeys(lab.APPS, FORBIDDEN)


@pytest.mark.scenario("K08-block", "캐시에 키가 있어도 회사 긴급 차단은 모든 서버에서 바로 적용")
def test_k08_tenant_blocked(evidence, ctx):
    servers, _, read, last_cache = ctx
    assert lab.block_tenant("tenant-b", f"K08 {RUN_ID}")
    try:
        blocked = {s: read(s) for s in servers}
        used_key = {s: last_cache(s) for s in servers}
        writes = {s: lab.create_record("bob", "차단 중 저장", base=b)[1].get("reason_code") for s, b in servers.items()}
        others = {s: read(s, "alice") for s in servers}
        time.sleep(CHECK + 1)
        removed = any("cached DEK removed: tenant=tenant-b" in x and "TENANT_BLOCKED" in x for x in server_log("k08-check"))
    finally:
        lab.unblock_tenant("tenant-b")
    back = {s: read(s) for s in servers}
    reloaded = last_cache("k08-check")
    evidence.step("차단 후 첫 조회", result=blocked, dek_cache=used_key)
    evidence.step("차단 후 저장", reason_code=writes)
    evidence.step("다른 회사(A) 조회", result=others)
    evidence.step("확인 간격 뒤 캐시의 키 제거", server="k08-check", removed=removed)
    evidence.step("해제 후 첫 조회", result=back, k08_check_dek_cache=reloaded)
    assert blocked == dict.fromkeys(servers, BLOCKED) and used_key == dict.fromkeys(servers, None)
    assert writes == dict.fromkeys(servers, "TENANT_BLOCKED")
    assert others == dict.fromkeys(servers, OK)
    assert removed and back == dict.fromkeys(servers, OK) and reloaded == "miss"


@pytest.mark.scenario("K08-kms", "KMS 에서 앱 권한만 회수했을 때 남는 시간")
def test_k08_kms_revoked(evidence, ctx):
    _, _, read, last_cache = ctx
    with kms_denies("tenant-b-kek"):
        start = time.monotonic()
        while (result := read("k08-check")) == OK and time.monotonic() - start < CHECK + 5:
            time.sleep(0.2)
        seconds = round(time.monotonic() - start, 1)
        control = read("k08-nocheck"), last_cache("k08-nocheck")
        other = read("k08-check", "alice"), last_cache("k08-check", "alice")
    restored = read("k08-check")
    evidence.step("3초마다 확인하는 서버", result=result, blocked_after_seconds=seconds)
    evidence.step("확인하지 않는 서버 (대조군)", result=control[0], dek_cache=control[1])
    evidence.step("같은 서버의 회사 A 키", result=other[0], dek_cache=other[1])
    evidence.step("KMS 권한 복구 후", result=restored)
    assert result == (502, "KMS_FORBIDDEN") and seconds <= CHECK + 2
    assert control == (OK, "hit") and other == (OK, "hit")
    assert restored == OK


@pytest.mark.scenario("K08-down", "KMS 가 꺼진 것과 거부한 것을 구분")
def test_k08_kms_down_keeps_key(evidence, ctx):
    _, _, read, last_cache = ctx
    failures = lambda: sum("KMS I/O failure" in x for x in server_log("k08-check"))  # noqa: E731
    before = failures()
    try:
        lab.compose("stop", "-t", "3", "openbao", capture=True)
        lab.wait_for("확인 실패 2회", lambda: failures() >= before + 2, timeout=30, interval=0.5)
        result = read("k08-check"), last_cache("k08-check")
    finally:
        lab.compose("start", "openbao", capture=True)
        wait_bao_responds()
        lab.unseal()
    evidence.step("KMS 중지, 확인이 2번 이상 실패한 뒤 조회", result=result[0], dek_cache=result[1])
    assert result == (OK, "hit")
