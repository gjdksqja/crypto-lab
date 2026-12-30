"""B01 — 같은 때 받은 키 백업과 DB 백업을 빈 환경에 복원하면 원본과 같은가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_b01.py -v
원본은 읽기만 한다. 복원 환경(crypto-lab-restore)은 시험이 끝나면 지운다.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import urllib.error

import pytest

import backup
import lab
from conftest import open_without_cleanup
from test_iso import can_connect, networks

R_DB, R_KMS, R_APP = (f"crypto-lab-restore-{n}-1" for n in ("postgres", "openbao", "app-a"))
DB, KMS = "crypto-lab-postgres-1", "crypto-lab-openbao-1"


@pytest.fixture(scope="module")
def saved(tmp_path_factory):
    """원본 상태와 그때 받은 백업. 시험용 백업은 임시 폴더에 두고 실제 백업 폴더는 건드리지 않는다."""
    before = (backup.db_state(), backup.kek_versions())
    return before, backup.backup(tmp_path_factory.mktemp("backup"))


@pytest.mark.scenario("B01-token", "백업 토큰은 스냅샷만 받을 수 있고, 다른 토큰은 스냅샷을 받을 수 없다")
def test_b01_backup_token(evidence):
    def snapshot(token: str) -> int:
        try:
            backup.bao_bytes("GET", f"{lab.BAO_ADDR}/v1/sys/storage/raft/snapshot", token)
            return 200
        except urllib.error.HTTPError as e:
            return e.code

    def call(method: str, path: str) -> int:
        return lab.http(method, f"{lab.BAO_ADDR}/v1/{path}", {} if method == "POST" else None, token=lab.backup_token())[0]

    snapshots = {"backup": snapshot(lab.backup_token()), "app": snapshot(lab.app_token()), "kms-admin": snapshot(lab.admin_token())}
    others = {p: call(m, p) for m, p in (("GET", "transit/keys/tenant-a-kek"), ("POST", "transit/decrypt/tenant-a-kek"),
                                         ("POST", "transit/datakey/plaintext/tenant-a-kek"),
                                         ("POST", "sys/storage/raft/snapshot-force"))}
    evidence.step("토큰별 스냅샷", status=snapshots)
    evidence.step("백업 토큰으로 다른 작업", status=others)
    assert snapshots == {"backup": 200, "app": 403, "kms-admin": 403} and set(others.values()) == {403}


@pytest.mark.scenario("B01-files", "백업 파일은 읽을 수 없고, 바뀌면 복원 전에 거부한다")
def test_b01_files(evidence, saved, tmp_path):
    _, source = saved
    raw = b"".join((source / n).read_bytes() for n in (backup.DB_FILE, backup.KEY_FILE))
    plain = backup.decrypt((source / backup.DB_FILE).read_bytes())
    words = [b"tenant-a", b"K05-", b"vault:v"]
    # 덤프는 압축돼 있어 회사 이름이 표 이름처럼 그대로 보이지 않을 수 있다. 덤프 형식 표시(PGDMP)로 대조한다
    evidence.step("암호화한 파일에서 찾은 문자열", found=[w.decode() for w in [*words, b"PGDMP"] if w in raw],
                  dump_header_after_decrypt=plain[:5].decode())
    assert plain[:5] == b"PGDMP" and not any(w in raw for w in [*words, b"PGDMP"])

    results = {}
    for name in (backup.DB_FILE, backup.KEY_FILE):
        bad = tmp_path / name
        shutil.copytree(source, bad)
        data = bytearray((bad / name).read_bytes())
        data[len(data) // 2] ^= 1
        (bad / name).write_bytes(data)
        with pytest.raises(RuntimeError, match="목록과 다릅니다"):
            backup.restore(bad)
        manifest = json.loads((bad / "manifest.json").read_text(encoding="utf-8"))
        manifest["files"][name] = hashlib.sha256(data).hexdigest()  # 해시까지 맞춰 놓은 공격자
        (bad / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        with pytest.raises(RuntimeError, match="openssl cms 실패"):
            backup.restore(bad)
        results[name] = "거부 (해시), 거부 (복호화)"
    evidence.step("1바이트 변조", result=results)


@pytest.mark.scenario("B01", "짝이 맞는 키와 DB 백업을 빈 환경에 복원")
def test_b01_restore(evidence, saved):
    before, source = saved
    backup.restore_down()  # 앞선 실행이 남긴 복원 환경만 지운다. 원본은 다른 프로젝트라 영향이 없다
    try:
        done = backup.restore(source)
        result = backup.compare(done["manifest"])
        evidence.step("복원", seconds=done["seconds"], versions=done["manifest"]["versions"],
                      needed_kek_versions=done["manifest"]["needed_kek_versions"])
        evidence.step("원본, 고정 문서와 비교", **result)
        assert done["manifest"]["tables"] == before[0]
        audit = {"at_backup": done["manifest"]["audit_events"], "restored": done["audit_events"]}
        evidence.step("감사 기록 건수", **audit)
        assert audit["restored"] >= audit["at_backup"] > 0
        assert backup.verdict(result) == "complete" and result["readable"] > 0

        outside = {f"{c[19:-2]} -> {h}:{p}": can_connect_any(c, h, p) for c in (R_DB, R_KMS, R_APP)
                   for h, p in ((ip(KMS), 8200), (ip(DB), 5432), ("host.docker.internal", 8200), ("host.docker.internal", 8081))}
        inside = {"app -> 복원한 OpenBao": can_connect_any(R_APP, "openbao", 8200),
                  "app -> 복원한 DB": can_connect_any(R_APP, "postgres", 5432)}
        evidence.step("복원 환경에서 원본으로 접속", connected=outside)
        evidence.step("복원 환경 안에서 접속 (대조)", connected=inside)
        assert len(outside) == 12 and not any(outside.values()) and all(inside.values())

        open_without_cleanup()
        key = lab.api_keys()["alice"]["api_key"]
        status, _ = lab.http("POST", f"{backup.RESTORE_APP}/api/records",
                             {"doc_no": "B01-write", "field_name": "contact", "value": "승인 전 저장"},
                             headers={"Authorization": f"Bearer {key}"})
        unchanged = backup.db_state(backup.RESTORE) == before[0]
        can_modify = lab.psql("SELECT has_column_privilege('lab_app', 'record', 'ct', 'UPDATE');", backup.RESTORE)
        evidence.step("승인 전 저장 시도", status=status, restored_db_unchanged=unchanged, app_can_modify_ciphertext=can_modify)
        assert status == 500 and unchanged and can_modify == "f"

        with pytest.raises(RuntimeError, match="이미 있습니다"):
            backup.restore(source)
    finally:
        backup.restore_down()
    after = (backup.db_state(), backup.kek_versions())
    evidence.step("원본", unchanged=after == before)
    assert after == before


def ip(container: str) -> str:
    return next(iter(networks(container).values()))["IPAddress"]


def can_connect_any(source: str, host: str, port: int) -> bool:
    return can_connect(source, host, port, bash=source == R_APP)
