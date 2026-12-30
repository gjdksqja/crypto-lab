"""B03 — 옛 키(K0)와 옛 DB(D0)를 함께 복원하면 일관된 과거 시점이 되는가, 무엇이 빠지는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_b03.py -v
백업 두 세트는 B02 와 함께 쓴다 (conftest.py 의 pairs). 복원 환경은 시험이 끝나면 지운다.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import backup
import lab
from conftest import PAIR_ACTOR as ACTOR, PAIR_TENANT as TENANT, RUN_ID, open_without_cleanup


@pytest.mark.scenario("B03", "옛 키 백업 + 옛 DB 백업: 문서는 모두 읽히지만 백업 뒤의 변경은 없다")
def test_b03_past_point(evidence, pairs):
    backup.restore_down()
    try:
        started = datetime.now(timezone.utc)
        done = backup.restore(pairs.first)
        result = backup.compare(done["manifest"])
        verified = datetime.now(timezone.utc)
        verdict = backup.verdict(result)
        evidence.step("K0 + D0 복원", seconds=done["seconds"], kek_version_restored=lab.kek_version(TENANT, backup.RESTORE_BAO),
                      kek_version_original=pairs.kek[1])
        evidence.step("원본과 비교", verdict=verdict, **result)
        assert verdict == "past" and result["missing_kek"] == [] and result["documents_without_key"] == 0
        assert result["documents_after_backup"] == {TENANT: len(pairs.new_docs)}
        assert result["documents_differ"] == len(pairs.new_docs) and result["differ_for_other_reason"] == {}
        assert result["tables_changed_since"] == ["dek", "record", "access_grant"]
        assert result["kek_rotated_since"] == [lab.TENANTS[TENANT]]

        open_without_cleanup()
        old, new = ([lab.read_doc(ACTOR, no, base=backup.RESTORE_APP) for no in docs] for docs in (pairs.old_docs, pairs.new_docs))
        old_ok = [(s, b.get("value")) for s, b in old] == [(200, text) for text in pairs.old_docs.values()]
        evidence.step("백업 전에 저장한 문서", status=[s for s, _ in old], text_matches=old_ok)
        evidence.step("백업 뒤에 저장한 문서", results=[[s, b.get("reason_code")] for s, b in new])
        assert old_ok and all((s, b["reason_code"]) == (404, "RECORD_NOT_FOUND") for s, b in new)

        shared = next(iter(pairs.old_docs))
        by_grant = {name: lab.read_from_tenant("alice", TENANT, shared, base=base)[0]
                    for name, base in (("original", lab.APP_A), ("restored", backup.RESTORE_APP))}
        evidence.step("백업 뒤에 회수한 예외 허가로 조회", status=by_grant, listed=result["access_reopened"])
        assert by_grant == {"original": 403, "restored": 200} and result["access_reopened"] == [f"grant {pairs.grant}"]

        manifest = done["manifest"]
        now = backup.recovery(manifest, started, verified)
        day_late = datetime.fromisoformat(manifest["created_at"]) + timedelta(hours=25)
        late = backup.recovery(manifest, day_late, day_late + timedelta(minutes=11))
        evidence.step("복구 목표와 비교 (실측)", rpo_hours=24, rto_minutes=10, **now)
        evidence.step("25시간 전 백업, 검증까지 11분인 경우 (계산만)", **late)
        assert now["rpo_met"] and now["rto_met"] and not late["rpo_met"] and not late["rto_met"]

        write = lab.create_record("alice", "과거 시점에서 저장", doc_no=f"B03-{RUN_ID}-write", base=backup.RESTORE_APP)[0]
        unchanged = backup.db_state(backup.RESTORE) == manifest["tables"]
        evidence.step("승인 전 저장 시도", status=write, restored_db_unchanged=unchanged)
        assert write == 500 and unchanged
    finally:
        backup.restore_down()
    same = (backup.db_state(), backup.kek_versions()) == pairs.original
    evidence.step("원본", unchanged=same)
    assert same
