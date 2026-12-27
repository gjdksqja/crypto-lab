"""ISO — 컨테이너 하나를 서버 한 대로 볼 수 있을 만큼 네트워크, 메모리, 볼륨이 나뉘어 있는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_iso.py -v
"""

from __future__ import annotations

import json
import subprocess

import pytest

import lab
from conftest import RUN_ID, server_log, temp_servers

DB, KMS, A, B = (f"crypto-lab-{n}-1" for n in ("postgres", "openbao", "app-a", "app-b"))


def run(*cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *cmd], capture_output=True, encoding="utf-8", timeout=60)


def inspect(container: str) -> dict:
    return json.loads(run("inspect", container).stdout)[0]


def networks(container: str) -> dict[str, dict]:
    return inspect(container)["NetworkSettings"]["Networks"]


def can_connect(source: str, host: str, port: int, bash: bool | None = None) -> bool:
    """source 컨테이너 안에서 TCP 접속을 시도한다. 앱 이미지에는 nc 가 없어 bash 를 쓴다."""
    if source in (A, B) if bash is None else bash:
        return run("exec", source, "timeout", "2", "bash", "-c", f"</dev/tcp/{host}/{port}").returncode == 0
    return run("exec", source, "nc", "-z", "-w", "2", host, str(port)).returncode == 0


@pytest.mark.scenario("ISO-01", "DB 와 키 서버는 서로 접속할 수 없고 앱만 양쪽에 닿는다")
def test_iso01_network(evidence):
    def routes(source: str, target: str, name: str) -> dict[str, str]:
        ips = [n["IPAddress"] for n in networks(target).values()]
        gateways = [n["Gateway"] for n in networks(source).values() if n["Gateway"]]
        return {"이름": name, **{f"IP {i}": ip for i, ip in enumerate(ips)}, "PC 우회": "host.docker.internal",
                **{f"게이트웨이 {i}": g for i, g in enumerate(gateways)}}

    db_to_kms = {k: can_connect(DB, h, 8200) for k, h in routes(DB, KMS, "openbao").items()}
    kms_to_db = {k: can_connect(KMS, h, 5432) for k, h in routes(KMS, DB, "postgres").items()}
    app = {f"{s[11:16]} -> {h}": can_connect(s, h, p) for s in (A, B) for h, p in (("postgres", 5432), ("openbao", 8200))}
    # 접속 시도 자체가 고장 나서 "막힘"으로 보이는 것이 아닌지 확인하는 대조
    probe_works = {"DB": can_connect(DB, "127.0.0.1", 5432), "OpenBao": can_connect(KMS, "127.0.0.1", 8200)}
    evidence.step("DB -> OpenBao", connected=db_to_kms)
    evidence.step("OpenBao -> DB", connected=kms_to_db)
    evidence.step("앱 -> DB, OpenBao (대조)", connected=app)
    evidence.step("접속 확인 도구 동작 (대조)", connected=probe_works)
    assert all(probe_works.values()) and all(app.values())
    assert not any(db_to_kms.values()) and not any(kms_to_db.values())


@pytest.mark.scenario("ISO-02", "메모리는 컨테이너마다 따로이고, 한 대의 문제가 다른 대로 번지지 않는다")
def test_iso02_memory(evidence):
    limits = {c: [run("exec", c, "cat", f"/sys/fs/cgroup/memory.{f}").stdout.strip() for f in ("max", "swap.max")]
              for c in (DB, KMS, A, B)}
    evidence.step("컨테이너 안에서 본 한도 (메모리, 스왑)", limits=limits)
    assert all(m.isdigit() and s == "0" for m, s in limits.values())

    def restarts() -> list:
        return [inspect(c)["State"]["StartedAt"] for c in (DB, KMS, A, B)]

    before = restarts()
    with temp_servers({"iso-hog": (8083, {})}):
        hog = run("exec", "crypto-lab-iso-hog", "sh", "-c", "head -c 2G /dev/zero | tail -c 2G > /dev/null; "
                  "grep '^oom_kill ' /sys/fs/cgroup/memory.events")
        healthy = {n: lab.http("GET", f"{base}/api/health")[0] for n, base in lab.APPS.items()}
    kills = int((hog.stdout.split() or ["", "0"])[-1])
    evidence.step("임시 서버가 한도를 넘김", killed_inside=kills, other_servers=healthy, others_restarted=restarts() != before)
    assert kills >= 1 and set(healthy.values()) == {200} and restarts() == before

    doc = f"ISO02-{RUN_ID}"
    assert lab.create_record("alice", "ISO-02 가상 본문", doc_no=doc)[0] == 201

    def read(server: str) -> tuple[int, str]:
        status, _ = lab.read_doc("alice", doc, base=lab.APPS[server])
        events = [json.loads(x) for x in server_log(server) if x.startswith("{") and doc in x and "record.read" in x]
        return status, events[-1]["dek_cache"]

    warm = [read("app-a"), read("app-a"), read("app-b"), read("app-b")]
    run("kill", A)
    b_alone = read("app-b")
    lab.compose("start", "app-a", capture=True)
    lab.wait_app("app-a", lab.APP_A)
    a_again = read("app-a")
    evidence.step("A 강제 종료", b_while_a_down=b_alone, a_after_restart=a_again)
    assert warm[1] == warm[3] == b_alone == (200, "hit") and a_again == (200, "miss")


@pytest.mark.scenario("ISO-03", "볼륨은 서버마다 따로이고 서로의 볼륨은 보이지 않는다")
def test_iso03_volume(evidence):
    volumes = {c: sorted(m["Name"] for m in inspect(c)["Mounts"] if m["Type"] == "volume") for c in (DB, KMS, A, B)}
    paths = {DB: "/var/lib/postgresql/data", KMS: "/openbao/file"}
    visible = {f"{c} : {owner}": run("exec", c, "sh", "-c", f"[ -n \"$(ls -A {p} 2>/dev/null)\" ]").returncode == 0
               for c in (DB, KMS, A, B) for owner, p in paths.items()}
    evidence.step("컨테이너별 볼륨", volumes=volumes)
    evidence.step("데이터 폴더가 보이는가 (컨테이너 : 데이터 주인)", visible=visible)
    assert volumes == {DB: ["crypto-lab_postgres-data"], KMS: ["crypto-lab_openbao-audit", "crypto-lab_openbao-data"], A: [], B: []}
    assert {k for k, v in visible.items() if v} == {f"{DB} : {DB}", f"{KMS} : {KMS}"}
