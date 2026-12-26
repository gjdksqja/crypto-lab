"""K05 — KEK 회전, 재포장, 데이터 키 세대 전환, 재암호화에서 각각 무엇이 바뀌는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_k05.py -v
키 교체 시험용 가상 회사 C 에서만 실행한다.
"""

from __future__ import annotations

import pytest

import lab
from conftest import RUN_ID

TENANT, ACTOR = "tenant-c", "carol"
DEK_COLS = ("tenant_id", "generation", "kms_id", "kek_name", "kek_version", "wrapped_dek", "status")
REC_COLS = ("tenant_id", "doc_no", "field_name", "dek_id", "fmt_ver", "nonce", "ct", "created_by", "created_at")


def snapshot(table: str, key: str, cols: tuple[str, ...]) -> dict[str, dict[str, str]]:
    """행마다 칸별 해시. 잠긴 키와 암호문 자체는 시험 출력에 남기지 않는다."""
    hashes = ", ".join(f"md5({c}::text)" for c in cols)
    rows = lab.psql(f"SELECT {key}, {hashes} FROM {table} WHERE tenant_id = '{TENANT}';").splitlines()
    return {r.split("|")[0]: dict(zip(cols, r.split("|")[1:])) for r in rows}


def changed(before: dict, after: dict) -> set[str]:
    """전에 있던 행에서 값이 달라진 칸 이름."""
    assert before.keys() <= after.keys(), "행이 사라짐"
    return {c for k, row in before.items() for c in row if row[c] != after[k][c]}


@pytest.mark.scenario("K05", "키 교체 네 단계에서 바뀌는 것과 그대로인 것")
def test_k05_key_change_steps(evidence):
    docs = {f"K05-{RUN_ID}-{i}": f"K05 가상 본문 {i}" for i in range(5)}
    for no, text in docs.items():
        assert lab.create_record(ACTOR, text, doc_no=no)[0] == 201

    def state() -> tuple[dict, dict, int]:
        return snapshot("dek", "dek_id", DEK_COLS), snapshot("record", "record_id", REC_COLS), lab.kek_version(TENANT)

    def all_readable() -> bool:
        lab.restart_app("app-b")  # 캐시로 읽히는 것이 아니라 잠긴 키를 실제로 풀 수 있는지 본다
        return all(lab.read_doc(ACTOR, no, base=lab.APP_B)[1].get("value") == text for no, text in docs.items())

    deks0, recs0, kek0 = state()

    lab.rotate_kek(TENANT)
    deks1, recs1, kek1 = state()
    ok1 = all_readable()
    evidence.step("1. KEK 회전", kek_version=[kek0, kek1], dek_changed=sorted(changed(deks0, deks1)),
                  record_changed=sorted(changed(recs0, recs1)), old_documents_readable=ok1)
    assert kek1 == kek0 + 1 and deks1 == deks0 and recs1 == recs0 and ok1

    count = lab.rewrap(TENANT)
    deks2, recs2, _ = state()
    versions = lab.psql(f"SELECT DISTINCT kek_version, split_part(wrapped_dek, ':', 2) FROM dek WHERE tenant_id = '{TENANT}';")
    ok2 = all_readable()
    evidence.step("2. 재포장", rewrapped=count, dek_changed=sorted(changed(deks1, deks2)), stored_versions=versions,
                  record_changed=sorted(changed(recs1, recs2)), old_documents_readable=ok2)
    assert changed(deks1, deks2) == {"wrapped_dek", "kek_version"} and versions == f"{kek1}|v{kek1}"
    assert recs2 == recs1 and ok2

    old, _ = lab.switch_dek(TENANT)
    _, new_doc = lab.create_record(ACTOR, "K05 전환 뒤 새 문서", doc_no=f"K05-{RUN_ID}-new")
    deks3, recs3, _ = state()
    old_gen, new_gen = (int(lab.psql(f"SELECT generation FROM dek WHERE dek_id = '{d}';")) for d in (old, new_doc["dek_id"]))
    ok3 = all_readable()
    evidence.step("3. 데이터 키 세대 전환", generation=[old_gen, new_gen], dek_changed=sorted(changed(deks2, deks3)),
                  record_changed=sorted(changed(recs2, recs3)), old_documents_readable=ok3)
    assert new_gen == old_gen + 1 and changed(deks2, deks3) == {"status"}
    assert changed(recs2, recs3) == set() and ok3

    first = lab.reencrypt(TENANT, limit=2)
    rest = lab.reencrypt(TENANT)
    again = lab.reencrypt(TENANT)
    deks4, recs4, _ = state()
    ok4 = all_readable()
    in_use = lab.psql(f"SELECT DISTINCT dek_id FROM record WHERE tenant_id = '{TENANT}';").splitlines()
    evidence.step("4. 재암호화", first_run=first, resumed=rest, third_run=again, dek_changed=sorted(changed(deks3, deks4)),
                  record_changed=sorted(changed(recs3, recs4)), old_documents_readable=ok4, deks_in_use=len(in_use))
    assert first["converted"] == 2 and first["remaining"] == rest["converted"] and rest["remaining"] == 0
    assert again == {"converted": 0, "failed": 0, "remaining": 0} and first["failed"] == rest["failed"] == 0
    assert changed(recs3, recs4) == {"dek_id", "nonce", "ct"} and ok4
    assert in_use == [new_doc["dek_id"]]
