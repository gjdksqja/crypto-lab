"""TOK-01, TOK-02 — OpenBao 토큰의 연장, 폐기, 교체 (기대 결과는 TESTS.md, 설계는 DESIGN.md 20절).

실행: .venv\\Scripts\\python -m pytest tests/test_tok.py -v
"""

from __future__ import annotations

import threading
import time
from collections import Counter

import pytest

import lab
from conftest import RUN_ID, server_log, temp_servers
from idp import audit_rows, call, id_token, login

PERIOD = 25  # 초. 실제 30일을 기다릴 수 없어 짧은 주기 토큰으로 본다
SERVER = "tok-short"


def read(base: str, doc: str) -> tuple[int, str | None]:
    status, body = lab.read_doc("alice", doc, base=base)
    return status, body.get("reason_code")


@pytest.mark.scenario("TOK-01", "앱이 자기 토큰을 연장하고, 토큰을 폐기하면 다른 토큰으로 넘어가지 않고 막힌다")
def test_tok01_renew_and_revoke(evidence, monkeypatch):
    real = lab.token_state(lab.app_token())
    evidence.step("실제 앱 토큰", period_days=real["period"] / 86400, days_left=round(real["ttl"] / 86400, 1), policies=real["policies"])
    assert real["period"] == 30 * 86400 and real["ttl"] > 29 * 86400 and real["explicit_max_ttl"] == 0

    doc = f"TOK01-{RUN_ID}"
    assert lab.create_record("alice", "TOK-01 가상 본문", doc_no=doc)[0] == 201
    renewed, left_alone = (lab.issue_token("app", period=f"{PERIOD}s")["token"] for _ in range(2))
    issued = time.monotonic()
    monkeypatch.setenv("LAB_OPENBAO_TOKEN", renewed)
    try:
        with temp_servers({SERVER: (8083, {"LAB_OPENBAO_TOKEN": None, "LAB_KMS_TOKEN_RENEW_INTERVAL": "3s",
                                           "LAB_KMS_TOKEN_CHECK_INTERVAL": "1s", "LAB_DEK_CACHE_CHECK_INTERVAL": "2s"})}) as servers:
            assert read(servers[SERVER], doc) == (200, None)
            time.sleep(max(0.0, issued + PERIOD + 5 - time.monotonic()))
            alive, expired = lab.token_state(renewed), lab.token_state(left_alone)
            evidence.step("발급 후 주기보다 오래 지난 뒤", seconds=round(time.monotonic() - issued), period=PERIOD,
                          renewed_by_app_alive=alive is not None, not_renewed_alive=expired is not None, read=read(servers[SERVER], doc))
            assert alive and expired is None and read(servers[SERVER], doc) == (200, None)

            lab.revoke_token(renewed)
            revoked = time.monotonic()
            while read(servers[SERVER], doc)[0] == 200 and time.monotonic() - revoked < 15:
                time.sleep(0.2)
            blocked_after = round(time.monotonic() - revoked, 1)
            time.sleep(4)  # 연장을 다시 시도하는 간격보다 길게 기다려도 계속 막혀 있어야 한다
            after, others = read(servers[SERVER], doc), {n: read(b, doc) for n, b in lab.APPS.items()}
            log = server_log(SERVER)
            refused = [x for x in log if "kms token renewal failed" in x and "KMS_FORBIDDEN" in x]
            evidence.step("토큰 폐기 뒤", blocked_after_seconds=blocked_after, cache_check_seconds=2, read=after,
                          renewal_refused=len(refused) > 0, other_servers=others)
            assert blocked_after < 15 and after == (502, "KMS_FORBIDDEN") and refused
            assert set(others.values()) == {(200, None)}
            leaked = [t for t in (renewed, lab.app_token()) if t in "\n".join(log)]
            evidence.step("서버 로그에서 찾은 토큰", found=len(leaked))
            assert not leaked
    finally:
        for token in (renewed, left_alone):
            if lab.token_state(token):
                lab.revoke_token(token)


@pytest.mark.scenario("TOK-02", "요청을 받는 중에 토큰을 바꿔도 실패가 없고, 옛 토큰은 거부된다")
def test_tok02_rotate_without_downtime(evidence):
    doc = f"TOK02-{RUN_ID}"
    assert lab.create_record("alice", "TOK-02 가상 본문", doc_no=doc)[0] == 201
    cookie = login(id_token("alice")).cookie
    replies, stop = [], threading.Event()

    def keep_reading() -> None:
        while not stop.is_set():
            try:
                r = call("GET", f"/route-T1/api/records/by-doc-no/{doc}", cookie=cookie)
                replies.append((r.status, r.reason, r.request_id))
            except OSError as e:
                replies.append((0, type(e).__name__, None))
            time.sleep(0.05)

    old = {name: read() for name, read in lab.TOKEN_READERS.items()}
    threads = [threading.Thread(target=keep_reading) for _ in range(4)]
    for t in threads:
        t.start()
    try:
        time.sleep(1)
        started = time.monotonic()
        for name in old:
            lab.rotate_token(name)
        seconds = round(time.monotonic() - started, 1)
        time.sleep(1)
    finally:
        stop.set()
        for t in threads:
            t.join()
    counts = Counter(r[:2] for r in replies)
    served = Counter(row["instance_id"] for r in replies[:20] + replies[-20:] for row in audit_rows(r[2]))
    evidence.step("토큰 세 개를 바꾸는 동안 중계 서버로 조회", rotate_seconds=seconds, requests=len(replies),
                  responses={str(k): v for k, v in counts.items()}, served_by=dict(served))
    assert set(counts) == {(200, None)} and len(replies) > 100

    refused = {name: lab.http("GET", f"{lab.BAO_ADDR}/v1/auth/token/lookup-self", token=t)[0] for name, t in old.items()}
    changed = {name: lab.TOKEN_READERS[name]() != t for name, t in old.items()}
    works = {"app": all(lab.reads_documents(b) for b in lab.APPS.values()), "kms-admin": lab.kek_version("tenant-a") > 0}
    strays = lab.stray_tokens()
    evidence.step("교체 뒤", old_tokens=refused, changed=changed, new_tokens_work=works, tokens_without_owner=len(strays))
    assert set(refused.values()) == {403} and all(changed.values()) and all(works.values()) and strays == []


@pytest.mark.scenario("TOK-02-fail", "새 토큰이 동작하지 않으면 교체를 멈추고 옛 토큰으로 되돌린다")
def test_tok02_bad_new_token(evidence, monkeypatch):
    before = {name: read() for name, read in lab.TOKEN_READERS.items()}
    issue = lab.issue_token
    wrong = {"app": "backup", "kms-admin": "app-crypto", "backup": "app-crypto"}  # 권한이 잘못된 토큰이 발급된 상황
    monkeypatch.setattr(lab, "issue_token", lambda name: issue(name, policies=[wrong[name]]))
    messages = {}
    for name in before:
        with pytest.raises(RuntimeError) as e:
            lab.rotate_token(name)
        messages[name] = str(e.value)
    same = {name: lab.TOKEN_READERS[name]() == t and lab.token_state(t) is not None for name, t in before.items()}
    reads = {n: lab.reads_documents(b) for n, b in lab.APPS.items()}
    strays = lab.stray_tokens()
    evidence.step("권한이 틀린 토큰으로 교체 시도", refused=messages, old_token_kept=same, servers_read_documents=reads,
                  tokens_without_owner=len(strays))
    assert all(same.values()) and all(reads.values()) and strays == []
