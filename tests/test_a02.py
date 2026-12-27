"""A02 — 경보 규칙 D01, D02 가 정한 정답대로 판정하는가 (정답은 규칙 코드보다 먼저 TESTS.md 에 적었다).

실행: .venv\\Scripts\\python -m pytest tests/test_a02.py -v
"""

from __future__ import annotations

from typing import NamedTuple

import pytest

import audit_check
import lab
from audit_check import Event, alerts


def denied(i: int, second: int, tenant: str = "T1", reason: str = "FORBIDDEN_TENANT", target: str = "x") -> Event:
    return Event(f"e{i}", second * 1_000_000, tenant, "U1", "record.read", "DENY", reason, target)


def read(i: int, second: int, target: str, actor: str = "U1") -> Event:
    return Event(f"r{i}", second * 1_000_000, "T1", actor, "record.read", "ALLOW", "", target)


class Case(NamedTuple):
    events: list[Event]
    expected: list[tuple[str, int]]  # (규칙, 묶인 수)
    incident: bool                   # 사람이 정한 정답: 실제로 문제가 있는 상황인가 (가정)


CASES = {
    "D01-a": Case([denied(1, 0), denied(2, 120), denied(3, 299)], [("D01", 3)], True),
    "D01-b": Case([denied(1, 0), denied(2, 120), denied(3, 299), denied(3, 299)], [("D01", 3)], True),
    "D01-c": Case([denied(1, 0), denied(2, 120), denied(3, 300)], [], False),
    "D01-d": Case([denied(1, 0), denied(2, 120), denied(3, 299, tenant="T2")], [], False),
    "D01-e": Case([denied(1, 0), denied(2, 120)], [], False),
    "D01-f": Case([denied(i, i * 5, target="same") for i in range(3)], [("D01", 3)], False),
    "D01-g": Case([denied(i, i * 5, reason="RECORD_NOT_FOUND") for i in range(3)], [], True),
    "D02-a": Case([read(i, i * 10, f"d{i}") for i in range(19)], [], False),
    "D02-b": Case([read(i, i * 10, f"d{i}") for i in range(20)], [("D02", 20)], True),
    "D02-c": Case([read(i, i * 10, "d0") for i in range(30)], [], False),
    "D02-d": Case([read(0, 0, "d0"), *(read(i, 581 + i, f"d{i}") for i in range(1, 20))], [], False),
    "D02-e": Case([read(i, i, f"d{i}") for i in range(25)], [("D02", 25)], False),
    "D02-f": Case([read(i, i * 10, f"d{i}", actor=f"U{i % 2}") for i in range(20)], [], True),
}


@pytest.mark.scenario("A02", "합성 사건 13가지에 대한 D01, D02 판정과 오탐, 미탐")
def test_a02_rules(evidence):
    tally, wrong = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}, []
    for name, case in CASES.items():
        got = [(a.rule, a.count) for a in alerts(reversed(case.events))]  # 늦게 도착해 순서가 섞여도 같은 결과여야 한다
        kind = ("TP" if case.incident else "FP") if got else ("FN" if case.incident else "TN")
        tally[kind] += 1
        evidence.step(name, alerts=got, expected=case.expected, incident=case.incident, outcome=kind)
        if got != case.expected:
            wrong.append(name)
    precision, recall = tally["TP"] / (tally["TP"] + tally["FP"]), tally["TP"] / (tally["TP"] + tally["FN"])
    evidence.step("집계 (합성 사건, 정답은 가정)", **tally, precision=precision, recall=recall)
    assert wrong == [] and tally == {"TP": 3, "FP": 2, "FN": 2, "TN": 6} and (precision, recall) == (0.6, 0.6)

    # 이어지는 사건은 하나로 묶고, 끊겼다가 다시 시작하면 새 경보가 된다
    burst = [denied(i, i * 10) for i in range(6)]
    again = burst + [denied(100 + i, 3600 + i * 10) for i in range(3)]
    grouped = [[a.count for a in alerts(events)] for events in (burst, again)]
    evidence.step("이어진 거부 6번 / 한 시간 뒤 3번 더", alerts=grouped)
    assert grouped == [[6], [6, 3]]


@pytest.mark.scenario("A02-app", "실제 앱의 감사 기록에서도 경보가 나온다")
def test_a02_with_real_records(evidence):
    ids = lab.psql("SELECT record_id FROM record WHERE tenant_id = 'tenant-a' AND created_by = 'alice' "
                   "ORDER BY created_at LIMIT 20;").splitlines()  # 시드 문서
    started = int(lab.psql("SELECT (extract(epoch FROM now()) * 1000000)::bigint;"))
    refused = [lab.read_record("ben", ids[0])[0] for _ in range(3)]
    allowed = [lab.read_record("amy", record_id)[0] for record_id in ids]
    assert refused == [403] * 3 and allowed == [200] * 20
    found = {(a.rule, a.tenant, a.actor): a for a in alerts(audit_check.load(1)) if a.last_us >= started}
    evidence.step("ben 이 회사 A 문서 3번 요청, amy 가 서로 다른 문서 20건 조회",
                  alerts=[[a.rule, a.tenant, a.actor, a.count] for a in found.values()])
    assert found[("D01", "tenant-b", "ben")].count >= 3 and found[("D02", "tenant-a", "amy")].count >= 20
