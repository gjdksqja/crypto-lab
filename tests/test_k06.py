"""K06 — 데이터 키를 바꾸는 순간 다른 서버가 저장하고 있으면? (기대 결과는 TESTS.md)

실행: .venv\\Scripts\\python -m pytest tests/test_k06.py -v
앱에 시험용 코드를 넣지 않는다. 밖에서 DB 잠금을 걸어 B 를 정확한 지점에 세운다.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import lab
from conftest import RUN_ID, server_log

TENANT, ACTOR = "tenant-c", "carol"


class Session:
    """열린 채로 유지하는 관리자 DB 세션. 트랜잭션을 잡고 있는 동안 다른 요청을 세워 둘 수 있다."""

    def __enter__(self):
        env = lab.read_env(lab.PG_ENV)
        self.p = subprocess.Popen(
            ["docker", "compose", "exec", "-T", "postgres", "psql", "-U", env["POSTGRES_USER"], "-d", env["POSTGRES_DB"],
             "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1"],
            cwd=lab.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1)
        return self

    def run(self, sql: str) -> list[str]:
        self.p.stdin.write(sql + "\n\\echo @done\n")
        self.p.stdin.flush()
        lines = []
        while (line := self.p.stdout.readline().strip()) != "@done":
            assert self.p.poll() is None, "DB 세션이 끊김"
            lines += [line] if line else []
        return lines

    def __exit__(self, *_):
        self.p.stdin.close()  # 끝나지 않은 트랜잭션은 되돌려진다
        self.p.wait(timeout=10)


def wait_b_blocked() -> None:
    ip = subprocess.run(["docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "crypto-lab_db-net").IPAddress}}', "crypto-lab-app-b-1"],
                        capture_output=True, text=True).stdout.strip()
    lab.wait_for("B 가 잠금에서 멈춤", lambda: lab.psql(
        f"SELECT count(*) FROM pg_stat_activity WHERE client_addr = '{ip}' AND wait_event_type = 'Lock';") == "1",
        timeout=5, interval=0.1)


def current_dek() -> str:
    """현재 키. 없으면 문서를 하나 저장해 만들게 한다."""
    assert lab.create_record(ACTOR, "K06 준비", base=lab.APP_A)[0] == 201
    return lab.psql(f"SELECT dek_id FROM dek WHERE tenant_id = '{TENANT}' AND status = 'ACTIVE';")


def created_event(server: str, doc_no: str) -> dict:
    return [json.loads(x) for x in server_log(server) if x.startswith("{") and doc_no in x and "record.create" in x][-1]


@pytest.mark.scenario("K06-before-check", "B 가 키 확인 직전에 멈춘 사이 전환 확정")
def test_k06_switch_wins(evidence):
    old, doc, text = current_dek(), f"K06a-{RUN_ID}", "K06 가상 본문"
    with ThreadPoolExecutor() as pool, Session() as db:  # 실패해도 잠금을 먼저 푼 뒤 나머지를 기다린다
        db.run(f"BEGIN; SELECT 1 FROM dek WHERE dek_id = '{old}' FOR UPDATE;")
        write = pool.submit(lab.create_record, ACTOR, text, "contact", doc, lab.APP_B)
        wait_b_blocked()
        before = int(db.run(f"UPDATE dek SET status = 'RETIRED' WHERE dek_id = '{old}'; COMMIT; "
                            f"SELECT count(*) FROM record WHERE dek_id = '{old}';")[-1])
        status, body = write.result(timeout=15)
    grew = lab.docs_using(old) - before
    s_a, on_a = lab.read_doc(ACTOR, doc, base=lab.APP_A)
    retries = created_event("app-b", doc).get("dek_retries")
    evidence.step("전환 확정 뒤 B 재개", status=status, reason_code=body.get("reason_code"), used_old_dek=body.get("dek_id") == old,
                  dek_retries=retries, old_dek_new_documents=grew, readable_on_a=s_a)
    assert status == 201 and body["dek_id"] != old and retries == 1
    assert grew == 0
    assert (s_a, on_a["value"]) == (200, text)


@pytest.mark.scenario("K06-after-check", "B 가 키 확인 뒤 저장 직전에 멈춘 사이 전환 시도")
def test_k06_write_wins(evidence):
    old, doc = current_dek(), f"K06b-{RUN_ID}"
    with ThreadPoolExecutor() as pool, Session() as db:
        db.run("BEGIN; LOCK TABLE record IN EXCLUSIVE MODE;")  # 조회는 되고 저장만 기다린다
        write = pool.submit(lab.create_record, ACTOR, "K06 가상 본문", "contact", doc, lab.APP_B)
        wait_b_blocked()
        switch = pool.submit(lab.switch_dek, TENANT)
        time.sleep(1.5)
        waited = not switch.done()
        if not waited:
            switch.result()
        db.run("COMMIT;")
        status, body = write.result(timeout=15)
        _, at_switch = switch.result(timeout=15)
    grew = lab.docs_using(old) - at_switch
    evidence.step("B 가 멈춘 동안 전환 시도", switch_waited_for_b=waited, status=status, used_old_dek=body.get("dek_id") == old,
                  old_dek_documents_after_switch=grew)
    assert grew == 0, f"전환이 확정된 뒤 옛 키로 저장된 문서 {grew}건"
    assert waited and status == 201 and body["dek_id"] == old


@pytest.mark.scenario("K06-load", "A 와 B 가 계속 저장하는 동안 세 번 전환")
def test_k06_switch_under_load(evidence):
    current_dek()
    stop, results = threading.Event(), []

    def writer(n: int) -> None:
        i = 0
        while not stop.is_set():
            server = ("app-a", "app-b")[n % 2]
            no = f"K06c-{RUN_ID}-{n}-{i}"
            status, body = lab.create_record(ACTOR, no, doc_no=no, base=lab.APPS[server])
            results.append((server, no, status, body.get("dek_id"), body.get("reason_code")))
            i += 1
            time.sleep(0.02)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    switches = []
    try:
        for _ in range(3):
            time.sleep(0.7)
            switches.append(lab.switch_dek(TENANT))
        time.sleep(0.7)
    finally:
        stop.set()
        for t in threads:
            t.join()
    grew = [lab.docs_using(dek) - count for dek, count in switches]
    failed = [r for r in results if r[2] != 201]
    events = [json.loads(x) for s in lab.APPS for x in server_log(s) if x.startswith("{") and f"K06c-{RUN_ID}" in x]
    retried = sum(bool(e.get("dek_retries")) for e in events)
    with ThreadPoolExecutor(8) as pool:
        unreadable = sum(b.get("value") != r[1] for r, (_, b) in
                         zip(results, pool.map(lambda r: lab.read_doc(ACTOR, r[1]), results)) if r[2] == 201)
    evidence.step("저장 중 전환", writes=len(results), failed=len(failed), reasons=sorted({str(r[4]) for r in failed}), switches=len(switches),
                  dek_generations_used=len({r[3] for r in results if r[3]}), writes_retried=retried,
                  old_dek_documents_after_each_switch=grew, unreadable=unreadable)
    assert grew == [0, 0, 0]
    assert failed == [] and unreadable == 0
