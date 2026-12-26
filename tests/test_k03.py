"""K03 — DB에서 한 항목만 바꾸면 복호화가 거부되는지, 어느 단계에서 막히는지 확인한다 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_k03.py -v
"""

from __future__ import annotations

import json
import uuid

import pytest

import lab
from conftest import RUN_ID

COLUMNS = "tenant_id, doc_no, field_name, dek_id, fmt_ver, nonce, ct"


def reached_key(request_id: str) -> bool:
    """데이터 키를 쓰는 단계까지 갔는지. 캐시 적중이면 kms_ops 는 비어 있으므로 dek_cache 로 판단한다."""
    out = lab.compose("logs", "app-a", "--no-log-prefix", "--since", "2m", capture=True).stdout
    for line in out.splitlines():
        if request_id in line and line.startswith("{"):
            return json.loads(line)["dek_cache"] is not None
    raise AssertionError("감사 이벤트를 찾지 못함")


@pytest.mark.scenario("K03", "DB에서 한 항목만 변경하면 복호화 거부, 막힌 단계 확인")
def test_k03_one_item_changed(evidence):
    doc, other, moved = (f"K03{x}-{RUN_ID}" for x in ("a", "b", "c"))
    text = "K03 가상 본문"
    _, target = lab.create_record("alice", text, doc_no=doc)
    _, source = lab.create_record("alice", "K03 다른 문서", doc_no=other)
    _, foreign = lab.create_record("bob", "K03 회사 B 문서", doc_no=other)
    rid, new_rid = target["record_id"], str(uuid.uuid4())

    # 원본 값을 DB 임시 사본에 보관해 매번 되돌린다
    backup = f"k03_{RUN_ID.lower()}"
    lab.psql(f"CREATE TABLE {backup} AS SELECT record_id, {COLUMNS} FROM record WHERE record_id = '{rid}';")

    at_aad, before_key = True, False
    cases = [  # (바꾼 것, SET 절, 조회자, 조회할 번호, 데이터 키까지 갔는지)
        ("field_name", "field_name = 'memo'", "alice", doc, at_aad),
        ("record_id", f"record_id = '{new_rid}'", "alice", doc, at_aad),
        ("nonce+ct (같은 회사 다른 문서에서 복사)",
         f"(nonce, ct) = (SELECT nonce, ct FROM record WHERE record_id = '{source['record_id']}')", "alice", doc, at_aad),
        ("tenant_id", "tenant_id = 'tenant-b'", "ben", doc, before_key),
        ("dek_id (회사 B 의 DEK)", f"dek_id = '{foreign['dek_id']}'", "alice", doc, before_key),
        ("fmt_ver", "fmt_ver = 2", "alice", doc, before_key),
    ]
    results = []
    try:
        for item, change, actor, no, expected_reach in cases:
            lab.psql(f"UPDATE record SET {change} WHERE record_id = '{rid}';")
            status, body = lab.read_doc(actor, no)
            reach = reached_key(body["request_id"]) if "request_id" in body else None
            lab.psql(f"UPDATE record r SET record_id = b.record_id, ({COLUMNS}) = "
                     f"(b.tenant_id, b.doc_no, b.field_name, b.dek_id, b.fmt_ver, b.nonce, b.ct) "
                     f"FROM {backup} b WHERE r.record_id IN ('{rid}', '{new_rid}');")
            s_back, b_back = lab.read_doc("alice", doc)
            restored = s_back == 200 and b_back["value"] == text
            evidence.step("DB 한 항목 변경 후 조회", changed=item, actor=actor, status=status,
                          reason_code=body.get("reason_code"), reached_dek=reach, response_has_value="value" in body,
                          readable_after_restore=restored)
            results.append((item, status, body.get("reason_code"), reach, "value" in body, restored,
                            (500, "DECRYPT_FAILED", expected_reach, False, True)))

        lab.psql(f"UPDATE record SET doc_no = '{moved}' WHERE record_id = '{rid}';")
        s_moved, b_moved = lab.read_doc("alice", moved)
        evidence.step("doc_no 만 변경 후 새 번호로 조회 (AAD 에 없는 값)", status=s_moved,
                      same_content=b_moved.get("value") == text)
    finally:
        lab.psql(f"DROP TABLE {backup};")

    for item, *actual, expected in results:
        assert tuple(actual) == expected, item
    assert s_moved == 200 and b_moved["value"] == text
