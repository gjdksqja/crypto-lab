"""K04 — 키 캐시, KMS-01 — KMS 선택 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_k04.py -v
유지 시간만 다른 임시 서버 두 대를 띄운다. 이미지와 나머지 설정은 app-b 와 같다.
"""

from __future__ import annotations

import json
import subprocess
import time

import pytest

import lab
from conftest import RUN_ID
from test_session1 import wait_bao_responds

SHORT_TTL = 15  # 초
TEMP = {"k04-nocache": ("0s", 8083), "k04-short": (f"{SHORT_TTL}s", 8084)}
BASE = lab.APPS | {name: f"http://127.0.0.1:{port}" for name, (_, port) in TEMP.items()}


@pytest.fixture(scope="module")
def temp_apps():
    names = [f"crypto-lab-{n}" for n in TEMP]
    try:
        for (name, (ttl, port)), container in zip(TEMP.items(), names):
            lab.compose("run", "-d", "--rm", "--no-deps", "--name", container, "-p", f"127.0.0.1:{port}:8080",
                        "-e", f"LAB_DEK_CACHE_TTL={ttl}", "-e", f"LAB_INSTANCE_ID={name}", "app-b", capture=True)
        for name in TEMP:
            lab.wait_app(name, BASE[name])
        yield
    finally:
        subprocess.run(["docker", "rm", "-f", *names], capture_output=True)


def key_use(server: str, doc_no: str) -> list[tuple[str | None, int]]:
    """이 서버의 감사 기록에서 문서 조회 순서대로 (캐시 결과, 키 서버 호출 수)."""
    container = f"crypto-lab-{server}" + ("-1" if server in lab.APPS else "")
    out = subprocess.run(["docker", "logs", "--since", "3m", container], capture_output=True, encoding="utf-8").stdout
    events = [json.loads(x) for x in out.splitlines() if x.startswith("{") and doc_no in x]
    assert all(e["instance_id"] == server for e in events)
    return [(e["dek_cache"], len(e["kms_ops"])) for e in events if e["action"] == "record.read"]


@pytest.mark.scenario("K04", "키 캐시: 호출 수, 만료, 키 서버 중지")
def test_k04_cache(evidence, temp_apps):
    doc, doc_b = f"K04-{RUN_ID}", f"K04b-{RUN_ID}"
    text = "K04 가상 본문"
    _, created = lab.create_record("alice", text, doc_no=doc)
    assert lab.create_record("bob", "K04 회사 B 본문", doc_no=doc_b)[0] == 201
    rid = created["record_id"]

    def read(server: str, actor: str = "alice", no: str = doc) -> tuple[int, str | None]:
        status, body = lab.read_doc(actor, no, base=BASE[server])
        if status == 200 and actor == "alice":
            assert body["value"] == text
        assert status == 200 or "value" not in body
        return status, body.get("reason_code")

    ok, down = (200, None), (503, "KMS_UNAVAILABLE")

    # 1) 호출 수: A 는 이미 키를 들고 있고 B 는 빈 상태에서 시작
    lab.restart_app("app-b")
    assert read("app-a") == ok and key_use("app-a", doc)[-1] == ("hit", 0)
    for server in ("k04-nocache", "app-b"):
        assert [read(server) for _ in range(10)] == [ok] * 10
        use = key_use(server, doc)
        evidence.step("같은 문서 10번 조회", server=server, kms_calls=sum(n for _, n in use),
                      cache_hits=sum(c == "hit" for c, _ in use), first=use[0][0])
        assert use == ([("miss", 1)] * 10 if server == "k04-nocache" else [("miss", 1)] + [("hit", 0)] * 9)

    # 2) 조회를 계속해도 만료가 늦춰지지 않는다
    start = time.monotonic()
    timeline = []
    while (at := time.monotonic() - start) < SHORT_TTL + 2:
        assert read("k04-short") == ok
        timeline.append(round(at, 1))
        time.sleep(1)
    misses = [t for t, (c, _) in zip(timeline, key_use("k04-short", doc)) if c == "miss"]
    evidence.step("짧은 유지 시간 서버를 1초마다 조회", ttl_seconds=SHORT_TTL, reads=len(timeline), missed_at_seconds=misses)
    assert len(misses) == 2 and misses[0] == 0 and SHORT_TTL <= misses[1] <= SHORT_TTL + 2

    # 3) 키 서버 중지. 방금 다시 적재했으므로 아직 유지 시간 안이다
    loaded_after = start + misses[1]
    try:
        lab.compose("stop", "-t", "3", "openbao", capture=True)
        age = time.monotonic() - loaded_after
        assert age < SHORT_TTL - 2, f"중지가 오래 걸려 시험할 구간이 없음: {age:.1f}초"
        short_loaded = read("k04-short")
        s_write, _ = lab.create_record("alice", "K04 중지 중 저장", base=lab.APP_B)
        s_other, b_other = lab.read_record("bob", rid, base=lab.APP_B)
        actual = {
            "유지 시간 안 (짧은 서버)": short_loaded,
            "키가 캐시에 있음 (B)": read("app-b"),
            "키가 캐시에 있음, 저장 (B)": (s_write, None),
            "다른 회사 사용자 (B)": (s_other, b_other.get("reason_code")),
            "캐시에 없는 회사 키 (B)": read("app-b", "bob", doc_b),
            "캐시 없는 서버": read("k04-nocache"),
        }
        time.sleep(max(0.0, loaded_after + SHORT_TTL + 2 - time.monotonic()))
        actual["유지 시간 지남 (짧은 서버)"] = read("k04-short")
    finally:
        lab.compose("start", "openbao", capture=True)
        wait_bao_responds()
        lab.unseal()
    actual["복구 후 (짧은 서버)"] = read("k04-short")
    for name, (status, reason) in actual.items():
        evidence.step(f"키 서버 중지: {name}", status=status, reason_code=reason)
    assert actual == {
        "유지 시간 안 (짧은 서버)": ok,
        "키가 캐시에 있음 (B)": ok,
        "키가 캐시에 있음, 저장 (B)": (201, None),
        "다른 회사 사용자 (B)": (403, "FORBIDDEN_TENANT"),
        "캐시에 없는 회사 키 (B)": down,
        "캐시 없는 서버": down,
        "유지 시간 지남 (짧은 서버)": down,
        "복구 후 (짧은 서버)": ok,
    }


@pytest.mark.scenario("KMS-01", "등록하지 않은 KMS 가 적힌 데이터 키는 거부")
def test_kms01_unknown_kms(evidence, temp_apps):
    doc = f"KMS01-{RUN_ID}"
    _, created = lab.create_record("alice", "KMS-01 가상 본문", doc_no=doc)
    where = f"WHERE dek_id = '{created['dek_id']}'"
    before = lab.psql(f"SELECT kms_id FROM dek {where};")
    try:
        lab.psql(f"UPDATE dek SET kms_id = 'not-registered' {where};")
        status, body = lab.read_doc("alice", doc, base=BASE["k04-nocache"])
    finally:
        lab.psql(f"UPDATE dek SET kms_id = {lab.quote(before)} {where};")
    s_after, _ = lab.read_doc("alice", doc, base=BASE["k04-nocache"])
    evidence.step("등록하지 않은 KMS 로 바꾼 뒤 조회", status=status, reason_code=body.get("reason_code"))
    evidence.step("원래 KMS 로 되돌린 뒤 조회", kms_id=before, status=s_after)
    assert before == "openbao-main"
    assert (status, body["reason_code"]) == (503, "KMS_NOT_CONFIGURED") and "value" not in body
    assert s_after == 200
