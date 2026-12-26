"""pytest 공통 설정 — 실행 중인 실습 환경(App A, OpenBao, PostgreSQL)을 대상으로 한다."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import lab  # noqa: E402

RUN_ID = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
RUN_DIR = lab.RESULTS / "runs" / RUN_ID


@pytest.fixture(scope="session", autouse=True)
def environment_ready():
    if not lab.API_KEYS.exists():
        pytest.exit("API 키가 없습니다. 먼저 `python scripts/lab.py all` 을 실행하세요.", returncode=2)
    for name, base in lab.APPS.items():
        if lab.http("GET", f"{base}/api/health")[0] != 200:
            pytest.exit(f"{name} 가 응답하지 않습니다. `python scripts/lab.py status` 로 확인하세요.", returncode=2)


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
