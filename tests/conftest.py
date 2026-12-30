"""pytest 공통 설정 — 실행 중인 실습 환경(App A, OpenBao, PostgreSQL)을 대상으로 한다."""

from __future__ import annotations

import json
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import lab  # noqa: E402

RUN_ID = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
RUN_DIR = lab.RESULTS / "runs" / RUN_ID
PAIR_TENANT, PAIR_ACTOR = "tenant-c", "carol"  # B02, B03 에서 키를 바꾸는 회사


@pytest.fixture(scope="session", autouse=True)
def environment_ready():
    if not lab.API_KEYS.exists():
        pytest.exit("API 키가 없습니다. 먼저 `python scripts/lab.py all` 을 실행하세요.", returncode=2)
    for name, base in lab.APPS.items():
        if lab.http("GET", f"{base}/api/health")[0] != 200:
            pytest.exit(f"{name} 가 응답하지 않습니다. `python scripts/lab.py status` 로 확인하세요.", returncode=2)
    if lab.http("GET", f"{lab.RELAY}/health")[0] != 200:
        pytest.exit("중계 서버가 응답하지 않습니다. `python scripts/lab.py app` 으로 켜세요.", returncode=2)


class Pairs(NamedTuple):
    first: Path                # K0 + D0 폴더
    second: Path               # K1 + D1 폴더
    old_docs: dict[str, str]   # K0 전에 저장한 문서 {번호: 원문}
    new_docs: dict[str, str]   # KEK 교체 뒤 새 데이터 키로 저장한 문서
    kek: tuple[int, int]
    grant: str                 # 첫 백업 때는 유효했고 그 뒤에 회수한 예외 허가 (alice -> 회사 C 의 첫 문서)
    original: tuple            # 두 번째 백업을 받은 때의 원본 상태


@pytest.fixture(scope="session")
def pairs(tmp_path_factory) -> Pairs:
    """B02, B03 이 함께 쓰는 백업 두 세트. 그 사이에 원본에서 KEK 교체, 문서 저장, 허가 회수를 한다."""
    import backup

    def save(kind: str) -> dict[str, str]:
        docs = {f"B02-{RUN_ID}-{kind}{i}": f"B02 가상 본문 {kind} {i}" for i in range(3)}
        for no, text in docs.items():
            assert lab.create_record(PAIR_ACTOR, text, doc_no=no)[0] == 201
        return docs

    old_docs, kek0 = save("old"), lab.kek_version(PAIR_TENANT)
    grant = lab.grant_access("alice", PAIR_TENANT, "B03 시험", "manager", doc_no=next(iter(old_docs)))
    first = backup.backup(tmp_path_factory.mktemp("first"))
    kek1 = lab.rotate_kek(PAIR_TENANT)
    lab.switch_dek(PAIR_TENANT)  # 다음 저장에서 새 KEK 버전으로 잠근 데이터 키가 만들어진다. 옛 데이터 키는 재포장하지 않는다
    new_docs = save("new")
    assert lab.revoke_access(grant)
    second = backup.backup(tmp_path_factory.mktemp("second"))
    return Pairs(first, second, old_docs, new_docs, (kek0, kek1), grant, (backup.db_state(), backup.kek_versions()))


def open_without_cleanup() -> None:
    """복원 환경을 정리하지 않고 억지로 연다. 막혀 있을 때는 볼 수 없는 것(되살아난 권한, DB 권한)을 확인하는 시험에서만 쓴다."""
    import backup
    lab.psql("UPDATE service_state SET hold = false;", backup.RESTORE)


@contextmanager
def temp_servers(specs: dict[str, tuple[int, dict[str, str | None]]]):
    """app-b 와 같은 이미지·설정에 환경 변수만 다른 임시 서버. {이름: (포트, 환경 변수)}
    값이 None 이면 이 프로세스의 환경 변수를 넘긴다. 토큰이 명령줄이나 오류 메시지에 남지 않게 할 때 쓴다."""
    names = [f"crypto-lab-{n}" for n in specs]
    try:
        for name, (port, env) in specs.items():
            flags = [x for k, v in {**env, "LAB_INSTANCE_ID": name}.items() for x in ("-e", k if v is None else f"{k}={v}")]
            lab.compose("run", "-d", "--rm", "--no-deps", "--name", f"crypto-lab-{name}",
                        "-p", f"127.0.0.1:{port}:8080", *flags, "app-b", capture=True)
        for name, (port, _) in specs.items():
            lab.wait_app(name, f"http://127.0.0.1:{port}")
        yield lab.APPS | {name: f"http://127.0.0.1:{port}" for name, (port, _) in specs.items()}
    finally:
        subprocess.run(["docker", "rm", "-f", *names], capture_output=True)


def server_log(server: str) -> list[str]:
    container = f"crypto-lab-{server}" + ("-1" if server in lab.APPS else "")
    return subprocess.run(["docker", "logs", "--since", "3m", container],
                          capture_output=True, encoding="utf-8").stdout.splitlines()


class Evidence:
    """비민감 증거 기록: 요청 경로, 행위자, 응답 코드, reason_code, 식별자. 원문·키·토큰은 넣지 않는다."""

    def __init__(self, scenario_id: str, title: str):
        self.data = {
            "scenario_id": scenario_id,
            "title": title,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "steps": [],
        }

    def step(self, desc: str, **fields) -> None:
        forbidden = {"value", "plaintext", "token", "api_key", "key", "ciphertext", "wrapped_dek"}
        leaked = forbidden & fields.keys()
        assert not leaked, f"증거에 민감 필드를 넣으려 했습니다: {leaked}"
        self.data["steps"].append({"step": desc, **fields})

    def save(self) -> None:
        """최신 결과(results/session1/<ID>.json)와 실행별 보관본(results/session1/runs/<RUN_ID>/<ID>.json)을 함께 쓴다.
        실패한 실행의 증거가 다음 실행에 덮어써져 사라지지 않게 하기 위해서다."""
        self.data["finished_at"] = datetime.now(timezone.utc).isoformat()
        text = json.dumps(self.data, indent=2, ensure_ascii=False)
        for directory in (lab.RESULTS, RUN_DIR):
            directory.mkdir(parents=True, exist_ok=True)
            (directory / f"{self.data['scenario_id']}.json").write_text(text, encoding="utf-8")


@pytest.fixture
def evidence(request):
    marker = request.node.get_closest_marker("scenario")
    ev = Evidence(*marker.args)
    yield ev
    ev.save()


def pytest_configure(config):
    config.addinivalue_line("markers", "scenario(id, title): TESTS.md 시나리오 ID와 제목")
