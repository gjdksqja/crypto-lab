"""T01 — 중계 서버를 거쳐 로그인하고 자기 회사 문서만 읽는다 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_t01.py -v
"""

from __future__ import annotations

import re
import subprocess

import pytest

import lab
from conftest import RUN_ID
from idp import audit_rows, call, id_token, login, sessions
from test_iso import A, B, DB, KMS, can_connect, networks

RELAY = "crypto-lab-relay-1"
DOC = f"T01-{RUN_ID}"
READ = f"/route-T1/api/records/by-doc-no/{DOC}"


def relay_log() -> dict[str, dict]:
    """중계 서버가 전달한 요청. {요청 번호: 항목}"""
    out = subprocess.run(["docker", "logs", "--since", "3m", RELAY], capture_output=True, encoding="utf-8").stdout
    found = [dict(re.findall(r"(\w+)=(\S+)", line)) for line in out.splitlines() if " relayed " in line]
    return {e["request_id"]: e for e in found}


@pytest.mark.scenario("T01", "신뢰한 중계 서버와 유효한 본인확인 결과로 로그인해 자기 회사 문서만 읽는다")
def test_t01_login_and_read(evidence):
    texts = {"alice": "T01 회사 A 가상 본문", "bob": "T01 회사 B 가상 본문"}
    saved = {actor: lab.create_record(actor, text, doc_no=DOC) for actor, text in texts.items()}
    assert [s for s, _ in saved.values()] == [201, 201]

    before = sessions()
    entered = login(id_token("alice"))
    created = sessions() - before
    flags = sorted(p.strip() for p in entered.set_cookie.split(";")[1:])
    evidence.step("route-T1 로 로그인", http=entered.status, who=entered.body, new_sessions=len(created), cookie_flags=flags)
    assert entered.status == 200 and entered.body == {"actor_id": "alice", "tenant_id": "tenant-a"} and len(created) == 1
    assert {"HttpOnly", "Secure", "SameSite=Strict"} <= set(flags)

    reads = [call("GET", READ, cookie=entered.cookie) for _ in range(4)]
    own = [r.status == 200 and r.body["value"] == texts["alice"] and r.body["record_id"] == saved["alice"][1]["record_id"] for r in reads]
    rows = [audit_rows(r.request_id) for r in reads]
    servers = [e["instance_id"] for (e,) in rows]
    evidence.step("같은 번호를 4번 조회", http=[r.status for r in reads], own_company_document=own, served_by=servers)
    assert own == [True] * 4 and set(servers) == {"app-a", "app-b"}

    # 중계 서버 로그와 앱 감사 기록이 요청 번호로 이어지는가
    relayed, login_rows = relay_log(), audit_rows(entered.request_id)
    joined = [{"route": relayed[r.request_id]["route"], "tenant": relayed[r.request_id]["tenant"], "status": relayed[r.request_id]["status"],
               "app": [[e["action"], e["result"], e["actor_id"], e["tenant_id"], e["detail"]["via"]] for e in audit_rows(r.request_id)]}
              for r in (entered, *reads)]
    evidence.step("중계 서버 로그와 앱 감사 기록 대조", joined=joined,
                  logins=len(login_rows), document_reads=sum(len(r) for r in rows))
    assert joined == [{"route": "route-T1", "tenant": "tenant-a", "status": "200",
                       "app": [[action, "ALLOW", "alice", "tenant-a", "relay:tenant-a"]]}
                      for action in ("auth.login", *["record.read"] * 4)]

    left = call("POST", "/route-T1/auth/logout", cookie=entered.cookie)
    again = call("GET", READ, cookie=entered.cookie)
    evidence.step("로그아웃 뒤 같은 쿠키로 조회", http=[left.status, again.status], reason=again.reason,
                  sessions_left=len(sessions() & created))
    assert (left.status, again.status, again.reason) == (204, 401, "UNAUTHENTICATED") and not sessions() & created


@pytest.mark.scenario("T01-expiry", "쓰지 않은 세션은 30분, 계속 쓴 세션도 8시간 뒤에는 끝난다")
def test_t01_session_expiry(evidence):
    assert lab.create_record("alice", "T01 가상 본문", doc_no=f"{DOC}-x")[0] == 201
    path, ms = f"/route-T1/api/records/by-doc-no/{DOC}-x", 60_000
    # 실제로 기다리지 않고 DB 에 적힌 시각을 앞당긴다. 경계 1분 전과 1분 뒤를 비교한다
    cases = {
        "미사용 29분": (f"last_access_time = last_access_time - {29 * ms}, expiry_time = expiry_time - {29 * ms}", 200),
        "미사용 31분": (f"last_access_time = last_access_time - {31 * ms}, expiry_time = expiry_time - {31 * ms}", 401),
        "로그인한 지 7시간 59분": (f"creation_time = creation_time - {479 * ms}", 200),
        "로그인한 지 8시간 1분": (f"creation_time = creation_time - {481 * ms}", 401),
    }
    got = {}
    for name, (change, _) in cases.items():
        before = sessions()
        cookie = login(id_token("alice")).cookie
        (session,) = sessions() - before
        assert call("GET", path, cookie=cookie).status == 200
        lab.psql(f"UPDATE spring_session SET {change} WHERE primary_id = {lab.quote(session)};")
        got[name] = call("GET", path, cookie=cookie).status
        lab.psql(f"DELETE FROM spring_session WHERE primary_id = {lab.quote(session)};")
    evidence.step("세션 시각을 앞당긴 뒤 조회", http=got)
    assert got == {name: expected for name, (_, expected) in cases.items()}


@pytest.mark.scenario("T01-network", "중계 서버는 앱에만 닿고 DB 와 키 서버에는 닿지 않는다")
def test_t01_relay_network(evidence):
    gateways = [n["Gateway"] for n in networks(RELAY).values() if n["Gateway"]]

    def routes(target: str, name: str) -> list[str]:
        return [name, *(n["IPAddress"] for n in networks(target).values()), "host.docker.internal", *gateways]

    blocked = {f"{name} ({host})": can_connect(RELAY, host, port, bash=True)
               for target, name, port in ((DB, "postgres", 5432), (KMS, "openbao", 8200)) for host in routes(target, name)}
    # 대조: 접속 확인 도구가 고장 나서 "막힘"으로 보이는 것이 아닌가
    reached = {host: can_connect(RELAY, host, 8080, bash=True) for host in ("app-a", "app-b")}
    env = subprocess.run(["docker", "exec", RELAY, "sh", "-c", "env | cut -d= -f1"], capture_output=True, text=True).stdout.split()
    secrets = sorted(n for n in env if n.startswith(("LAB_", "POSTGRES")))
    evidence.step("중계 서버 -> DB, OpenBao", connected=blocked)
    evidence.step("중계 서버 -> 앱 (대조)", connected=reached)
    evidence.step("중계 서버가 가진 설정 이름", names=secrets)
    assert not any(blocked.values()) and all(reached.values()) and secrets == ["LAB_RELAY_KEY"]
