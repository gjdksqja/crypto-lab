"""B02 — 옛 키 백업(K0)과 새 DB 백업(D1)을 섞어 복원하면 무엇이 안 풀리고, 그것을 알아채는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_b02.py -v
원본에서는 가상 회사 C 의 KEK 와 데이터 키만 한 세대 올린다. 복원 환경은 시험이 끝나면 지운다.
"""

from __future__ import annotations

import shutil
from typing import NamedTuple

import pytest

import backup
import lab
from conftest import RUN_ID

TENANT, ACTOR, KEK = "tenant-c", "carol", "tenant-c-kek"


class Pairs(NamedTuple):
    first: object              # K0 + D0 폴더
    second: object             # K1 + D1 폴더
    old_docs: dict[str, str]   # K0 전에 저장한 문서 {번호: 원문}
    new_docs: dict[str, str]   # KEK 교체 뒤 새 데이터 키로 저장한 문서
    kek: tuple[int, int]
    original: tuple            # 두 번째 백업을 받은 때의 원본 상태


@pytest.fixture(scope="module")
def pairs(tmp_path_factory) -> Pairs:
    def save(kind: str) -> dict[str, str]:
        docs = {f"B02-{RUN_ID}-{kind}{i}": f"B02 가상 본문 {kind} {i}" for i in range(3)}
        for no, text in docs.items():
            assert lab.create_record(ACTOR, text, doc_no=no)[0] == 201
        return docs

    old_docs, kek0 = save("old"), lab.kek_version(TENANT)
    first = backup.backup(tmp_path_factory.mktemp("first"))
    kek1 = lab.rotate_kek(TENANT)
    lab.switch_dek(TENANT)  # 다음 저장에서 새 KEK 버전으로 잠근 데이터 키가 만들어진다. 옛 데이터 키는 재포장하지 않는다
    new_docs = save("new")
    second = backup.backup(tmp_path_factory.mktemp("second"))
    return Pairs(first, second, old_docs, new_docs, (kek0, kek1), (backup.db_state(), backup.kek_versions()))


@pytest.mark.scenario("B02-files", "옛 키 파일을 새 백업 폴더에 섞어 넣으면 복원 전에 거부한다")
def test_b02_mixed_folder(evidence, pairs, tmp_path):
    mixed = tmp_path / "mixed"
    shutil.copytree(pairs.second, mixed)
    shutil.copy(pairs.first / backup.KEY_FILE, mixed / backup.KEY_FILE)
    with pytest.raises(RuntimeError, match="목록과 다릅니다: openbao") as e:
        backup.restore(mixed)
    evidence.step("섞인 폴더 복원", rejected=str(e.value))


@pytest.mark.scenario("B02", "옛 키 백업 + 새 DB 백업: 새 KEK 버전이 필요한 문서만 실패하고 부분 복구로 판정")
def test_b02_old_keys_new_db(evidence, pairs):
    backup.restore_down()
    try:
        done = backup.restore(pairs.second, keys=pairs.first)
        result = backup.compare(done["manifest"])
        verdict = backup.verdict(result)
        evidence.step("K0 + D1 복원", seconds=done["seconds"], kek_version_needed=pairs.kek[1],
                      kek_version_restored=lab.kek_version(TENANT, backup.RESTORE_BAO))
        evidence.step("원본과 비교", verdict=verdict, **result)
        assert result["tables_match_manifest"] and result["missing_kek"] == [KEK]
        assert result["documents_differ"] == result["documents_without_key"] == len(pairs.new_docs)
        assert result["differ_for_other_reason"] == {} and result["readable_without_key"] == 0
        assert result["fixed_documents_correct"] == result["fixed_documents"] and verdict == "partial"

        def read(docs: dict[str, str]) -> list[tuple]:
            return [lab.read_doc(ACTOR, no, base=backup.RESTORE_APP) for no in docs]

        old, new = read(pairs.old_docs), read(pairs.new_docs)
        old_ok = [(s, b.get("value")) for s, b in old] == [(200, text) for text in pairs.old_docs.values()]
        evidence.step("키 백업 전에 저장한 문서", status=[s for s, _ in old], text_matches=old_ok)
        evidence.step("KEK 교체 뒤에 저장한 문서", results=[[s, b.get("reason_code")] for s, b in new],
                      text_returned=any("value" in b for _, b in new))
        assert old_ok and all(s == 502 and b["reason_code"] == "KMS_ERROR" and "value" not in b for s, b in new)

        # 회사 C 는 키가 없어서 거부된다. 저장을 막아 둔 것 자체는 키가 멀쩡한 회사 A 로 확인한다
        writes = {actor: lab.create_record(actor, "부분 복구 상태에서 저장", doc_no=f"B02-{RUN_ID}-write", base=backup.RESTORE_APP)[0]
                  for actor in (ACTOR, "alice")}
        unchanged = backup.db_state(backup.RESTORE) == done["manifest"]["tables"]
        read_only = "read-only transaction" in lab.compose("logs", "--no-log-prefix", "app-a", "postgres",
                                                           project=backup.RESTORE, capture=True).stdout
        evidence.step("부분 복구 상태에서 저장 시도", status=writes, refused_as_read_only=read_only, restored_db_unchanged=unchanged)
        assert writes == {ACTOR: 502, "alice": 500} and read_only and unchanged
    finally:
        backup.restore_down()
    same = (backup.db_state(), backup.kek_versions()) == pairs.original
    evidence.step("원본", unchanged=same)
    assert same
