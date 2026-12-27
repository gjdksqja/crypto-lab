"""키와 DB 를 한 세트로 백업하고, 원본과 분리된 환경에 복원해 비교한다 (DESIGN.md 15절).

`python scripts/lab.py backup | restore | restore-down` 으로 실행한다.
암호화하지 않은 백업은 디스크에 쓰지 않는다. 메모리로 받아 바로 암호화한다 (실습 크기라서 가능하다).
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import subprocess
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

import lab

BACKUPS = lab.ROOT.parent / "crypto-lab-backups"  # 저장소, 비밀 폴더와 분리. Docker 볼륨도 아니다
PUBLIC = lab.SECRETS / "backup-public.pem"        # 비밀 아님
PRIVATE = lab.SECRETS / "backup-private.pem"      # 복원할 때만 사용

RESTORE = ("-p", "crypto-lab-restore", "-f", "compose.yaml", "-f", "compose.restore.yaml")
RESTORE_BAO = "http://127.0.0.1:8300"
RESTORE_APP = "http://127.0.0.1:8181"

DB_FILE, KEY_FILE = "db.dump.cms", "openbao.snap.cms"
TABLES = ("tenant", "app_user", "dek", "record", "access_grant", "tenant_setting")  # audit_event 는 조회만 해도 늘어나므로 건수만 따로 본다
AUDIT_COUNT = "SELECT count(*) FROM audit_event;"

# 복구 목표 (DESIGN.md 15.4절). 실습에서 정한 값이다
RPO = timedelta(hours=24)    # 잃어도 되는 시간: 마지막 백업부터 장애까지
RTO = timedelta(minutes=10)  # 복구에 써도 되는 시간: 복원 시작부터 검증이 끝날 때까지


# ---------------------------------------------------------------- 도구

def openssl(*args: str, data: bytes = b"", key_file: Path | None = None) -> bytes:
    """앱 이미지의 openssl 을 네트워크 없는 컨테이너에서 실행한다. 실패하면 나온 내용을 버린다."""
    mount = ["-v", f"{key_file}:/key.pem:ro"] if key_file else []
    out = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", *mount, "--entrypoint", "openssl",
                          "crypto-lab-app:local", *args], input=data, capture_output=True)
    if out.returncode:
        raise RuntimeError(f"openssl {args[0]} 실패: exit {out.returncode}")
    return out.stdout


def encrypt(data: bytes) -> bytes:
    if not PRIVATE.exists():
        private = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072")
        public = openssl("req", "-x509", "-key", "/dev/stdin", "-subj", "/CN=crypto-lab-backup", "-days", "3650", data=private)
        lab.write_secret(PRIVATE, private.decode())
        lab.write_secret(PUBLIC, public.decode())
        lab.log("백업 암호화 키 생성 (crypto-lab-secrets/)")
    return openssl("cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER", "-recip", "/key.pem", data=data, key_file=PUBLIC)


def decrypt(data: bytes) -> bytes:
    return openssl("cms", "-decrypt", "-binary", "-inform", "DER", "-inkey", "/key.pem", data=data, key_file=PRIVATE)


def compose_bytes(*args: str, data: bytes | None = None, project: tuple[str, ...] = ()) -> bytes:
    out = subprocess.run(["docker", "compose", *project, "exec", "-T", *args], cwd=lab.ROOT, input=data, capture_output=True)
    if out.returncode:
        raise RuntimeError(f"{args[1]} 실패: exit {out.returncode} {out.stderr.decode(errors='replace')[:300]}")
    return out.stdout


def bao_bytes(method: str, url: str, token: str, data: bytes | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, method=method, headers={"X-Vault-Token": token})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def db_state(project: tuple[str, ...] = (), tables: Iterable[str] = TABLES) -> dict[str, str]:
    """표마다 '행 수:내용 해시'. 내용 자체는 남기지 않는다."""
    sql = " UNION ALL ".join(f"SELECT '{t}', count(*) || ':' || md5(coalesce(string_agg(x::text, E'\\n' ORDER BY x::text), '')) "
                             f"FROM {t} x" for t in tables)
    return dict(line.split("|", 1) for line in lab.psql(sql + ";", project).splitlines())


def kek_versions(addr: str = lab.BAO_ADDR) -> dict[str, int]:
    return {kek: lab.kek_version(tenant, addr) for tenant, kek in lab.TENANTS.items()}


# ---------------------------------------------------------------- 백업

def backup(root: Path = BACKUPS) -> Path:
    if not root.exists():
        root.mkdir(parents=True)
        if root == BACKUPS:  # 현재 사용자, SYSTEM, 관리자 그룹만
            me = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
            subprocess.run(["icacls", str(root), "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F",
                            "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"], check=True, capture_output=True)
    env = lab.read_env(lab.PG_ENV)
    before, audit_events = (db_state(), kek_versions()), int(lab.psql(AUDIT_COUNT))
    dump = compose_bytes("postgres", "pg_dump", "-Fc", "-U", env["POSTGRES_USER"], "-d", env["POSTGRES_DB"])
    # 키는 DB 다음에 받는다. 덤프에 든 데이터 키를 풀 KEK 버전이 스냅샷에 반드시 있게 하기 위해서다
    snapshot = bao_bytes("GET", f"{lab.BAO_ADDR}/v1/sys/storage/raft/snapshot", lab.backup_token())
    if (db_state(), kek_versions()) != before:
        raise RuntimeError("백업하는 동안 데이터나 키가 바뀌었습니다. 다시 실행하세요")
    files = {DB_FILE: encrypt(dump), KEY_FILE: encrypt(snapshot)}
    needed = lab.psql("SELECT kek_name, max(kek_version) FROM dek GROUP BY kek_name ORDER BY kek_name;").splitlines()
    manifest = {
        "format": 1,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "versions": {"openbao": lab.seal_status()["version"], "postgres": lab.psql("SHOW server_version;")},
        "tables": before[0],
        "audit_events": audit_events,  # 백업하는 동안에도 늘 수 있으므로 최소 건수
        "needed_kek_versions": {k: int(v) for k, v in (r.split("|") for r in needed)},
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    }
    target = root / datetime.now().strftime("%Y-%m-%d_%H%M%S")
    partial = root / (target.name + ".partial")  # 다 쓴 뒤에 이름을 바꾼다. 쓰다 만 폴더를 백업으로 오해하지 않게
    partial.mkdir()
    for name, data in files.items():
        (partial / name).write_bytes(data)
    (partial / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    partial.rename(target)
    return target


def check_files(source: Path) -> dict:
    """복원을 시작하기 전에 파일이 목록과 같은지 확인한다."""
    manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
    if manifest["format"] != 1:
        raise RuntimeError(f"모르는 백업 형식: {manifest['format']}")
    for name in (DB_FILE, KEY_FILE):
        if hashlib.sha256((source / name).read_bytes()).hexdigest() != manifest["files"][name]:
            raise RuntimeError(f"백업 파일이 목록과 다릅니다: {name}")
    return manifest


# ---------------------------------------------------------------- 복원

def restore(source: Path, keys: Path | None = None) -> dict:
    """빈 환경에 복원한다. 원본에는 아무것도 쓰지 않는다. 비교는 compare() 가 한다.
    keys: 키만 다른 백업에서 가져올 때 그 폴더. 짝이 안 맞을 수 있으므로 일부러 지정할 때만 쓴다."""
    started = time.monotonic()
    manifest = check_files(source)
    if keys:
        check_files(keys)
    dump, snapshot = decrypt((source / DB_FILE).read_bytes()), decrypt(((keys or source) / KEY_FILE).read_bytes())
    volumes = subprocess.run(["docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project=crypto-lab-restore"],
                             capture_output=True, text=True, check=True).stdout.split()
    if volumes:
        raise RuntimeError("복원 환경이 이미 있습니다. 먼저 restore-down 을 실행하세요")

    lab.compose("up", "-d", "--no-build", "--wait", "openbao", "postgres", project=RESTORE, capture=True)
    lab.compose("up", "-d", "--no-deps", "door", project=RESTORE, capture=True)
    restore_keys(snapshot)
    env = lab.read_env(lab.PG_ENV)
    lab.create_db_accounts(RESTORE)
    compose_bytes("postgres", "pg_restore", "--exit-on-error", "--single-transaction", "-U", env["POSTGRES_USER"],
                  "-d", env["POSTGRES_DB"], data=dump, project=RESTORE)
    # 백업 목록과의 비교는 표를 지금 모양으로 고치기 전에 한다. 고치면 칸이 늘어 예전 백업의 해시와 달라진다
    manifest["restored_tables"] = db_state(RESTORE, manifest["tables"])
    # 예전 백업에 없는 표를 만들고, 덤프에 없는 DB 자체의 권한을 다시 적용한다.
    # 승인 전에는 앱이 문서, 데이터 키, 회사 설정을 바꿀 수 없다. 조회 기록은 남겨야 하므로 감사 표에 추가하는 권한은 둔다
    lab.psql("SET client_min_messages = warning;\n"
             + "\n".join((lab.PG_SQL / name).read_text(encoding="utf-8") for name in ("schema.sql", "app-role.sql"))
             + "\nREVOKE INSERT ON record, dek FROM lab_app;\nREVOKE UPDATE (encrypt_count) ON dek FROM lab_app;"
             + "\nREVOKE UPDATE (settings, version, updated_by, updated_at) ON tenant_setting FROM lab_app;", RESTORE)
    audit_events = int(lab.psql(AUDIT_COUNT, RESTORE))
    if audit_events < manifest.get("audit_events", 0):  # 감사 표가 생기기 전의 백업에는 이 값이 없다
        raise RuntimeError(f"감사 기록이 모자랍니다: {audit_events}건 / {manifest['audit_events']}건 이상")
    # 원본의 앱 토큰은 백업 뒤에 바뀌었을 수 있고, 그러면 복원한 OpenBao 는 그 토큰을 모른다. 복원 환경 전용으로 새로 발급한다
    os.environ["LAB_RESTORE_TOKEN"] = lab.issue_token("app", RESTORE_BAO)["token"]
    try:
        lab.compose("up", "-d", "--no-build", "--no-deps", "app-a", project=RESTORE, capture=True)
    finally:
        del os.environ["LAB_RESTORE_TOKEN"]
    lab.wait_app("복원한 앱", RESTORE_APP)
    return {"manifest": manifest, "seconds": round(time.monotonic() - started, 1), "audit_events": audit_events}


def restore_keys(snapshot: bytes) -> None:
    """빈 OpenBao 를 임시로 초기화한 뒤 스냅샷으로 통째로 바꾼다. 그다음에는 원래 unseal 키로만 열린다."""
    lab.wait_for("복원용 OpenBao 응답", lambda: lab.http("GET", f"{RESTORE_BAO}/v1/sys/init")[0] == 200, interval=0.5)
    status, temp = lab.http("PUT", f"{RESTORE_BAO}/v1/sys/init", {"secret_shares": 1, "secret_threshold": 1})
    if status != 200:
        raise RuntimeError(f"복원용 OpenBao 초기화 실패: HTTP {status}")
    lab.http("PUT", f"{RESTORE_BAO}/v1/sys/unseal", {"key": temp["keys_base64"][0]})
    lab.wait_for("복원용 OpenBao 준비", lambda: lab.http("GET", f"{RESTORE_BAO}/v1/sys/health")[0] == 200, interval=0.5)
    bao_bytes("POST", f"{RESTORE_BAO}/v1/sys/storage/raft/snapshot-force", temp["root_token"], snapshot)
    lab.compose("restart", "openbao", project=RESTORE, capture=True)
    lab.unseal(RESTORE_BAO)


def read_all(base: str, rows: list[list[str]]) -> dict[str, tuple]:
    """모든 문서를 그 회사 사용자로 읽는다. {record_id: (상태, 사유 코드, 원문)}. 결과는 메모리에서만 비교한다.
    일꾼마다 연결 하나를 계속 쓴다. 문서마다 새로 연결하면 수천 건에서 PC 의 포트가 모자란다.
    연결이 안 되면 예외로 멈춘다. 못 읽은 것을 '문서가 다름'으로 세지 않기 위해서다."""
    keys = lab.api_keys()
    reader = {tenant: keys[actor]["api_key"] for actor, tenant in reversed(lab.USERS.items())}

    def read(part: list[list[str]]) -> dict[str, tuple]:
        conn = http.client.HTTPConnection(base.removeprefix("http://"), timeout=30)
        try:
            found = {}
            for record_id, tenant, *_ in part:
                conn.request("GET", f"/api/records/{record_id}", headers={"Authorization": f"Bearer {reader[tenant]}"})
                resp = conn.getresponse()
                body = json.loads(resp.read())
                found[record_id] = (resp.status, body.get("reason_code"), body.get("value"))
            return found
        finally:
            conn.close()

    with ThreadPoolExecutor(8) as pool:
        return {k: v for part in pool.map(read, [rows[i::8] for i in range(8)]) for k, v in part.items()}


def reopened_access() -> list[str]:
    """원본에서는 회수하거나 차단했는데 복원본에서는 다시 열린 것. 과거로 돌아가면 그 뒤의 회수도 사라진다."""
    sql = ("SELECT 'grant ' || grant_id FROM access_grant WHERE expires_at > now() AND revoked_at IS {0} "
           "UNION ALL SELECT 'tenant ' || tenant_id FROM tenant WHERE blocked_at IS {0};")
    closed, opened = lab.psql(sql.format("NOT NULL")), lab.psql(sql.format("NULL"), RESTORE)
    return sorted(set(closed.splitlines()) & set(opened.splitlines()))


def compare(manifest: dict) -> dict:
    """복원한 환경을 백업 목록, 원본, 고정 문서와 비교한다."""
    keks, original_keks = kek_versions(RESTORE_BAO), kek_versions()
    tables, original_tables = db_state(RESTORE), db_state()
    # 데이터 키를 잠근 KEK 버전이 복원한 OpenBao 에 없는 문서. 읽어 보기 전에 DB 만으로 계산한다
    known = ", ".join(f"({lab.quote(k)}, {v})" for k, v in keks.items())
    no_key = set(lab.psql("SELECT r.record_id FROM record r JOIN dek d USING (dek_id) "
                          f"LEFT JOIN (VALUES {known}) k(name, version) ON k.name = d.kek_name "
                          "WHERE d.kek_version > coalesce(k.version, 0);", RESTORE).splitlines())
    listing = "SELECT record_id, tenant_id, extract(epoch FROM created_at) FROM record;"
    rows, copied = ([r.split("|") for r in lab.psql(listing, where).splitlines()] for where in ((), RESTORE))
    original, restored = read_all(lab.APP_A, rows), read_all(RESTORE_APP, rows)
    differ = {k for k in original if original[k] != restored[k]}
    # 백업 뒤에 저장한 문서: 복원본에 없고, 복원본의 가장 최근 문서보다 나중에 저장했다. 더 오래된 문서가 없으면 설명되지 않는 차이다
    copied_ids, newest = {r[0] for r in copied}, max((float(r[2]) for r in copied), default=0.0)
    after = {r[0]: r for r in rows if r[0] not in copied_ids and float(r[2]) > newest
             and restored[r[0]][:2] == (404, "RECORD_NOT_FOUND")}
    saved_at = sorted(datetime.fromtimestamp(float(r[2]), timezone.utc).isoformat(timespec="seconds") for r in after.values())
    seeds = json.loads((lab.RESULTS / "seed-manifest.json").read_text(encoding="utf-8"))
    return {
        "tables_match_manifest": manifest["restored_tables"] == manifest["tables"],
        "tables_changed_since": [t for t in TABLES if tables[t] != original_tables[t]],
        "kek_rotated_since": [k for k, v in original_keks.items() if keks[k] != v],
        "missing_kek": [k for k, v in manifest["needed_kek_versions"].items() if keks.get(k, 0) < v],
        "documents": len(rows),
        "documents_differ": len(differ),
        "documents_without_key": len(no_key),
        "documents_after_backup": dict(Counter(r[1] for r in after.values())),  # {회사: 건수}
        "documents_after_backup_saved_at": [saved_at[0], saved_at[-1]] if saved_at else [],  # 처음과 마지막
        "documents_only_in_restored": len(copied_ids - original.keys()),
        "access_reopened": reopened_access(),
        # 키가 없는 것과 백업 뒤에 저장한 것으로 설명되지 않는 차이. {"원본 상태 -> 복원본 상태": 건수}
        "differ_for_other_reason": dict(Counter(f"{original[k][:2]} -> {restored[k][:2]}" for k in differ - no_key - after.keys())),
        "readable_without_key": sum(restored.get(k, (0,))[0] == 200 for k in no_key),
        "readable": sum(v[0] == 200 for v in restored.values()),
        "unreadable_in_both": sum(original[k][0] != 200 and restored[k][0] != 200 for k in original),
        "fixed_documents": len(seeds),
        "fixed_documents_correct": sum(restored.get(s["record_id"]) == (200, None, lab.seed_value(s["tenant_id"], s["seed_index"]))
                                       for s in seeds),
    }


def verdict(r: dict) -> str:
    """complete: 원본과 같음. past: 백업한 때까지는 맞고 그 뒤의 변경만 없음. partial: 키가 없어 못 읽는 문서가 있음.
    mismatch: 설명되지 않는 차이가 있음."""
    if (not r["tables_match_manifest"] or r["differ_for_other_reason"] or r["readable_without_key"]
            or r["documents_only_in_restored"]):
        return "mismatch"
    if r["missing_kek"] or r["documents_without_key"]:
        return "partial"
    if r["fixed_documents_correct"] != r["fixed_documents"]:
        return "mismatch"
    return "past" if r["tables_changed_since"] or r["kek_rotated_since"] else "complete"


def recovery(manifest: dict, started: datetime, verified: datetime) -> dict:
    """복구 목표와 비교. 복원을 시작한 때를 장애가 난 때로 본다."""
    lost, spent = started - datetime.fromisoformat(manifest["created_at"]), verified - started
    return {"restore_point": manifest["created_at"],
            "lost_minutes": round(lost.total_seconds() / 60, 1), "rpo_met": lost <= RPO,
            "seconds_to_verified": round(spent.total_seconds(), 1), "rto_met": spent <= RTO}


def restore_down() -> None:
    lab.compose("down", "-v", "--remove-orphans", project=RESTORE, capture=True)


def find(name: str) -> Path:
    path = BACKUPS / name
    if not (path / "manifest.json").exists():
        raise SystemExit(f"[lab] 백업을 찾을 수 없습니다: {name}")
    return path


VERDICTS = {
    "complete": "원본과 일치. 확인이 끝나면 restore-down",
    "past": "과거 시점으로 복원됨: 백업 뒤의 변경은 들어 있지 않음. 빠진 문서와 다시 열린 권한(access_reopened)을 확인하고 결정하세요",
    "partial": "부분 복구: 키가 없어 못 읽는 문서가 있음. 서비스에 열지 말고, 짝이 맞는 키 백업을 찾으세요",
    "mismatch": "원본과 다름. 서비스에 쓰지 마세요",
}


def main(step: str, source: str | None, keys: str | None = None) -> None:
    if step == "backup":
        path = backup()
        size = sum(f.stat().st_size for f in path.iterdir())
        lab.log(f"백업 완료: {path} ({size / 1024:.0f} KB)")
    elif step == "restore-down":
        restore_down()
        lab.log("복원 환경 삭제. 원본과 백업 파일은 그대로")
    else:
        found = sorted(p for p in BACKUPS.glob("*") if (p / "manifest.json").exists() and not p.name.endswith(".partial"))
        if not (source or found):
            raise SystemExit("[lab] 백업이 없습니다")
        path, key_path = find(source or found[-1].name), find(keys) if keys else None
        lab.log(f"복원 시작: {path.name}" + (f", 키만 {keys}" if keys else ""))
        started = datetime.now(timezone.utc)
        done = restore(path, key_path)
        result = compare(done["manifest"])
        result |= recovery(done["manifest"], started, datetime.now(timezone.utc))
        lab.log(f"복원 {done['seconds']}초, 앱 {RESTORE_APP} (문서 저장 불가), 감사 기록 {done['audit_events']}건")
        for k, v in result.items():
            lab.log(f"  {k}: {v}")
        lab.log(f"판정 {verdict(result)}: {VERDICTS[verdict(result)]}")
        if verdict(result) != "complete":
            raise SystemExit(1)
