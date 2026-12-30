"""키와 DB 를 한 세트로 백업하고, 원본과 분리된 환경에 복원해 비교한다 (DESIGN.md 15절).

`python scripts/lab.py backup | backup-accounts | restore | restore-open | restore-down` 으로 실행한다.
암호화하지 않은 백업은 디스크에 쓰지 않는다. 메모리로 받아 바로 암호화한다 (실습 크기라서 가능하다).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import subprocess
import time
import urllib.request
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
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

DB_FILE, KEY_FILE, EAM_FILE = "db.dump.cms", "openbao.snap.cms", "eam.dump.cms"  # EAM 은 계정 서비스를 나눈 뒤의 백업에만 있다
# 비교하는 표 (DESIGN.md 22.5절). 세션, 대기표, 쓴 본인확인 결과는 복원하면 버리므로 뺀다. audit_event 는 조회만 해도 늘어나므로 건수만 따로 본다
TABLES = ("tenant", "app_user", "dek", "record", "access_grant", "tenant_setting",
          "account_auth", "account_recovery", "otp_credential", "otp_enroll_code", "notice")
EAM_TABLES = ("account", "access_grant", "change_log", "tenant_block")
IGNORED = {"otp_credential": ("last_step", "failed_count", "locked_until")}  # 로그인할 때마다 바뀌는 칸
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


def db_state(project: tuple[str, ...] = (), tables: Iterable[str] = TABLES, service: str = "postgres") -> dict[str, str]:
    """표마다 '행 수:내용 해시'. 내용 자체는 남기지 않는다."""
    def row(table: str) -> str:
        return f"(to_jsonb(x) - ARRAY{list(IGNORED[table])})::text" if table in IGNORED else "x::text"

    sql = " UNION ALL ".join(f"SELECT '{t}', count(*) || ':' || md5(coalesce(string_agg({row(t)}, E'\\n' ORDER BY {row(t)}), '')) "
                             f"FROM {t} x" for t in tables)
    return dict(line.split("|", 1) for line in lab.psql(sql + ";", project, service=service).splitlines())


def kek_versions(addr: str = lab.BAO_ADDR) -> dict[str, int]:
    return {kek: lab.kek_version(kek, addr) for kek in (*lab.TENANTS.values(), lab.OTP_KEK)}


# ---------------------------------------------------------------- 백업

def backup(root: Path = BACKUPS) -> Path:
    if not root.exists():
        lab.private_folder(root) if root == BACKUPS else root.mkdir(parents=True)
    env = lab.read_env(lab.PG_ENV)
    eam_env = lab.read_env(lab.EAM_DB_ENV)

    def state() -> tuple:
        return db_state(), kek_versions(), db_state(tables=EAM_TABLES, service="eam-db")

    before, audit_events = state(), int(lab.psql(AUDIT_COUNT))
    dump = compose_bytes("postgres", "pg_dump", "-Fc", "-U", env["POSTGRES_USER"], "-d", env["POSTGRES_DB"])
    accounts = compose_bytes("eam-db", "pg_dump", "-Fc", "-U", eam_env["POSTGRES_USER"], "-d", eam_env["POSTGRES_DB"])
    # 키는 DB 다음에 받는다. 덤프에 든 데이터 키를 풀 KEK 버전이 스냅샷에 반드시 있게 하기 위해서다
    snapshot = bao_bytes("GET", f"{lab.BAO_ADDR}/v1/sys/storage/raft/snapshot", lab.backup_token())
    if state() != before:
        raise RuntimeError("백업하는 동안 데이터나 키가 바뀌었습니다. 다시 실행하세요")
    files = {DB_FILE: encrypt(dump), KEY_FILE: encrypt(snapshot), EAM_FILE: encrypt(accounts)}
    needed = lab.psql("SELECT kek_name, max(kek_version) FROM dek GROUP BY kek_name UNION ALL "
                      # 잠긴 값은 vault:v<버전>:... 형식이다
                      "SELECT kek_name, max(ltrim(split_part(wrapped_secret, ':', 2), 'v')::int) FROM otp_credential "
                      "WHERE status <> 'REVOKED' GROUP BY kek_name ORDER BY 1;").splitlines()
    manifest = {
        "format": 2,  # 1: 계정 서비스를 나누기 전 (EAM_FILE 없음)
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "versions": {"openbao": lab.seal_status()["version"], "postgres": lab.psql("SHOW server_version;")},
        "tables": before[0],
        "eam_tables": before[2],
        "audit_events": audit_events,  # 백업하는 동안에도 늘 수 있으므로 최소 건수
        "needed_kek_versions": {k: int(v) for k, v in (r.split("|") for r in needed)},
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    }
    return save(root, "", files, manifest)


def save(root: Path, suffix: str, files: dict[str, bytes], manifest: dict) -> Path:
    target = root / (datetime.now().strftime("%Y-%m-%d_%H%M%S") + suffix)
    partial = root / (target.name + ".partial")  # 다 쓴 뒤에 이름을 바꾼다. 쓰다 만 폴더를 백업으로 오해하지 않게
    partial.mkdir()
    for name, data in files.items():
        (partial / name).write_bytes(data)
    (partial / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    partial.rename(target)
    return target


def dump_accounts() -> tuple[bytes, dict[str, str], datetime]:
    """(계정 DB 의 덤프, 표마다의 해시, 기준 시각)"""
    as_of, env = datetime.now(timezone.utc), lab.read_env(lab.EAM_DB_ENV)
    before = db_state(tables=EAM_TABLES, service="eam-db")
    dump = compose_bytes("eam-db", "pg_dump", "-Fc", "-U", env["POSTGRES_USER"], "-d", env["POSTGRES_DB"])
    if db_state(tables=EAM_TABLES, service="eam-db") != before:
        raise RuntimeError("계정 DB 를 읽는 동안 계정이 바뀌었습니다. 다시 실행하세요")
    return dump, before, as_of


def backup_accounts(root: Path = BACKUPS) -> Path:
    """계정 DB 만 백업한다. 전체 백업보다 훨씬 작고 빨라서 자주 할 수 있다."""
    if not root.exists():
        lab.private_folder(root) if root == BACKUPS else root.mkdir(parents=True)
    dump, tables, as_of = dump_accounts()
    files = {EAM_FILE: encrypt(dump)}
    return save(root, "_accounts", files, {"format": "accounts", "created_at": as_of.isoformat(), "eam_tables": tables,
                                           "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}})


def last_accounts() -> tuple[str, float] | None:
    """계정 DB 가 든 가장 최근 백업의 (이름, 지난 초)."""
    found = [(json.loads(p.read_text(encoding="utf-8")), p.parent.name) for p in BACKUPS.glob("*/manifest.json") if not p.parent.name.endswith(".partial")]
    made = [(datetime.fromisoformat(m["created_at"]), name) for m, name in found if EAM_FILE in m["files"]]
    return (max(made)[1], (datetime.now(timezone.utc) - max(made)[0]).total_seconds()) if made else None


def check_files(source: Path, needed: tuple[str, ...] = (DB_FILE, KEY_FILE)) -> dict:
    """복원을 시작하기 전에 파일이 목록과 같은지 확인한다."""
    manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
    if manifest["format"] not in (1, 2, "accounts"):
        raise RuntimeError(f"모르는 백업 형식: {manifest['format']}")
    if not set(needed) <= manifest["files"].keys():
        raise RuntimeError(f"이 백업에는 {', '.join(sorted(set(needed) - manifest['files'].keys()))} 이 없습니다")
    for name in manifest["files"]:
        if hashlib.sha256((source / name).read_bytes()).hexdigest() != manifest["files"][name]:
            raise RuntimeError(f"백업 파일이 목록과 다릅니다: {name}")
    return manifest


# ---------------------------------------------------------------- 복원

def restore(source: Path, keys: Path | None = None) -> dict:
    """빈 환경에 "복구 중" 상태로 복원한다. 원본에는 아무것도 쓰지 않는다. 비교는 compare(), 정리하고 여는 일은 open_restored() 가 한다.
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
    tokens = clean_tokens()
    env = lab.read_env(lab.PG_ENV)
    lab.create_db_accounts(RESTORE)
    with old_role("postgres"):
        compose_bytes("postgres", "pg_restore", "--exit-on-error", "--single-transaction", "-U", env["POSTGRES_USER"],
                      "-d", env["POSTGRES_DB"], data=dump, project=RESTORE)
    # 백업 목록과의 비교는 표를 지금 모양으로 고치기 전에 한다. 고치면 칸이 늘어 예전 백업의 해시와 달라진다
    manifest["restored_tables"] = db_state(RESTORE, manifest["tables"])
    # 예전 백업에 없는 표를 만들고, 덤프에 없는 DB 자체의 권한을 다시 적용한다.
    # 승인 전에는 앱이 문서, 데이터 키, 회사 설정을 바꿀 수 없다. 조회 기록은 남겨야 하므로 감사 표에 추가하는 권한은 둔다
    lab.psql("SET client_min_messages = warning;\n"
             + "\n".join((lab.PG_SQL / name).read_text(encoding="utf-8") for name in ("schema.sql", "app-role.sql"))
             + "\nREVOKE INSERT ON record, dek FROM lab_app;\nREVOKE UPDATE (encrypt_count) ON dek FROM lab_app;"
             + "\nREVOKE UPDATE (settings, version, updated_by, updated_at) ON tenant_setting FROM lab_app;"
             # 앱을 켜기 전에 막는다. 백업에는 원본의 "열림" 상태가 들어 있다
             + "\nUPDATE service_state SET hold = true, reason = '복원 뒤 확인 중', verified = NULL, opened_at = NULL, "
             + f"backup_at = {lab.quote(manifest['created_at'])};", RESTORE)
    restore_accounts(source, manifest)
    audit_events = int(lab.psql(AUDIT_COUNT, RESTORE))
    if audit_events < manifest.get("audit_events", 0):  # 감사 표가 생기기 전의 백업에는 이 값이 없다
        raise RuntimeError(f"감사 기록이 모자랍니다: {audit_events}건 / {manifest['audit_events']}건 이상")
    with secret_env(LAB_RESTORE_TOKEN=_restored["app"]):
        lab.compose("up", "-d", "--no-build", "--no-deps", "app-a", project=RESTORE, capture=True)
    lab.wait_app("복원한 앱", RESTORE_APP)
    return {"manifest": manifest, "seconds": round(time.monotonic() - started, 1), "audit_events": audit_events,
            "tokens": tokens}


@contextmanager
def old_role(service: str):
    """예전 백업에는 지금은 없앤 DB 계정(lab_state)에 준 권한이 들어 있다. 넣는 동안만 이름을 만들고 지운다. 로그인은 할 수 없다."""
    lab.psql("CREATE ROLE lab_state NOLOGIN;", RESTORE, service=service)
    try:
        yield
    finally:
        lab.psql("DROP OWNED BY lab_state; DROP ROLE lab_state;", RESTORE, service=service)


def put_accounts(dump: bytes, tables: dict[str, str]) -> None:
    """복원 환경의 계정 DB 내용을 덤프로 통째로 바꾼다. 비교는 표를 지금 모양으로 고치기 전에 한다."""
    env = lab.read_env(lab.EAM_DB_ENV)
    with old_role("eam-db"):
        compose_bytes("eam-db", "pg_restore", "--clean", "--if-exists", "--exit-on-error", "--single-transaction", "-U", env["POSTGRES_USER"],
                      "-d", env["POSTGRES_DB"], data=dump, project=RESTORE)
    if db_state(RESTORE, tables, "eam-db") != tables:
        raise RuntimeError("복원한 계정 DB 가 원래 내용과 다릅니다")


def restore_accounts(source: Path, manifest: dict) -> None:
    """백업 세트의 계정 DB 를 복원한다. EAM 서비스는 아직 켜지 않는다. 켜면 옛 계정 상태를 업무 DB 에 쓸 수 있기 때문이다."""
    if EAM_FILE not in manifest["files"]:
        return lab.eam_database(RESTORE)  # 계정 서비스를 나누기 전의 백업. 열 때 최신 계정으로 채운다
    dump = decrypt((source / EAM_FILE).read_bytes())
    lab.eam_database(RESTORE, lambda: put_accounts(dump, manifest["eam_tables"]))


@contextmanager
def secret_env(**values: str):
    """자식 프로세스에 비밀 값을 넘기는 동안만 환경 변수로 둔다. 명령줄에 적으면 다른 프로세스가 볼 수 있다."""
    os.environ.update(values)
    try:
        yield
    finally:
        for name in values:
            del os.environ[name]


_restored: dict[str, str] = {}  # 복원한 OpenBao 에서 새로 발급한 앱 토큰. 메모리에만 둔다


def clean_tokens() -> dict[str, int]:
    """복원한 OpenBao 에 되살아난 토큰을 모두 폐기하고 정책을 저장소의 파일로 맞춘다 (DESIGN.md 20.3절).
    백업 뒤에 무엇을 폐기했는지 따지지 않는다. 새로 발급한 것만 남긴다. root 토큰도 마지막에 폐기한다."""
    root, api = lab.root_token(), f"{RESTORE_BAO}/v1"

    def call(method: str, path: str, body: dict | None = None, token: str = root, ok: tuple[int, ...] = (200, 204)) -> dict:
        status, found = lab.http(method, f"{api}/{path}", body, token=token)
        if status not in ok:
            raise RuntimeError(f"복원한 OpenBao 정리 실패: {method} {path.split('/')[-1]} HTTP {status}")
        return found.get("data") or {}

    files = {p.stem: p.read_text(encoding="utf-8") for p in lab.POLICIES.glob("*.hcl")}
    for name, policy in files.items():
        call("PUT", f"sys/policies/acl/{name}", {"policy": policy})
    extra = set(call("LIST", "sys/policies/acl")["keys"]) - files.keys() - {"root", "default"}
    for name in extra:
        call("DELETE", f"sys/policies/acl/{name}")

    if any(call("GET", f"sys/policies/acl/{name}")["policy"] != policy for name, policy in files.items()):
        raise RuntimeError("복원한 OpenBao 의 정책이 저장소의 파일과 다릅니다")

    fresh = {name: lab.issue_token(name, RESTORE_BAO) for name in ("app", "kms-admin")}
    keep = {f["accessor"] for f in fresh.values()} | {lab.token_state(root, RESTORE_BAO)["accessor"]}
    revived = set(call("LIST", "auth/token/accessors")["keys"]) - keep
    for accessor in revived:
        call("POST", "auth/token/revoke-accessor", {"accessor": accessor})
    if set(call("LIST", "auth/token/accessors")["keys"]) != keep:
        raise RuntimeError("복원한 OpenBao 에 폐기되지 않은 토큰이 남았습니다")
    call("POST", "auth/token/revoke-self", {})
    call("GET", "auth/token/lookup-self", ok=(403,))
    _restored["app"], lab.RESTORED_ADMIN[RESTORE_BAO] = fresh["app"]["token"], fresh["kms-admin"]["token"]
    return {"revoked": len(revived) + 1, "policies_removed": len(extra)}


def restore_keys(snapshot: bytes) -> None:
    """빈 OpenBao 를 임시로 초기화한 뒤 스냅샷으로 통째로 바꾼다. 그다음에는 원래 unseal 키로만 열린다."""
    lab.wait_for("복원용 OpenBao 응답", lambda: lab.http("GET", f"{RESTORE_BAO}/v1/sys/init")[0] == 200, interval=0.5)
    status, temp = lab.init_bao(RESTORE_BAO)
    if status != 200:
        raise RuntimeError(f"복원용 OpenBao 초기화 실패: HTTP {status}")
    lab.http("PUT", f"{RESTORE_BAO}/v1/sys/unseal", {"key": temp["keys_base64"][0]})
    lab.wait_for("복원용 OpenBao 준비", lambda: lab.http("GET", f"{RESTORE_BAO}/v1/sys/health")[0] == 200, interval=0.5)
    bao_bytes("POST", f"{RESTORE_BAO}/v1/sys/storage/raft/snapshot-force", temp["root_token"], snapshot)
    lab.compose("restart", "openbao", project=RESTORE, capture=True)
    lab.unseal(RESTORE_BAO)


def verify_documents(service: str, project: tuple[str, ...] = ()) -> dict[str, tuple]:
    """모든 문서를 풀어 보는 작업(VerifyJob)을 실행한다. {record_id: (상태, 사유 코드, 원문의 HMAC)}.
    끝까지 돌지 않았으면 예외로 멈춘다. 못 읽은 것을 '문서가 다름'으로 세지 않기 위해서다."""
    out = lab.compose("run", "--rm", "--no-deps", "-T", "-e", "LAB_VERIFY_KEY", "-e", "LAB_INSTANCE_ID=verify-job", service,
                      "--spring.main.web-application-type=none", "--lab.job=verify", project=project, capture=True, check=False)
    lines = [line.split() for line in out.stdout.splitlines() if line.startswith("VERIFY")]
    found = {r[1]: (int(r[2]), None if r[3] == "-" else r[3], None if r[4] == "-" else r[4]) for r in lines if r[0] == "VERIFY"}
    if out.returncode or not lines or lines[-1] != ["VERIFY-END", str(len(found))]:
        raise RuntimeError(f"문서 확인 작업 실패: exit {out.returncode}, 확인한 문서 {len(found)}건")
    return found


def fingerprint(key: bytes, record_id: str, value: str) -> str:
    return hmac.new(key, f"{record_id}\n{value}".encode(), hashlib.sha256).hexdigest()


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
    key = secrets.token_bytes(32)  # 비교할 때마다 새로 만든다. 해시만 보고 원문을 추측할 수 없게 한다
    with secret_env(LAB_VERIFY_KEY=key.hex(), LAB_RESTORE_TOKEN=_restored["app"]), ThreadPoolExecutor(2) as pool:
        jobs = pool.submit(verify_documents, "app-b"), pool.submit(verify_documents, "app-a", RESTORE)
        original, found = (j.result() for j in jobs)
    restored = {r[0]: found.get(r[0], (404, "RECORD_NOT_FOUND", None)) for r in rows}
    # 원본에서 긴급 차단된 회사의 문서는 이 확인을 위해서도 풀지 않는다. 대신 암호문까지 한 글자도 다르지 않고 복원본에서 풀리는지 본다
    hashes = [dict(x.split("|") for x in lab.psql("SELECT record_id, md5(r::text) FROM record r;", where).splitlines()) for where in ((), RESTORE)]
    blocked = {k for k, v in original.items() if v[:2] == (403, "TENANT_BLOCKED") and restored[k][0] == 200 and hashes[0][k] == hashes[1][k]}
    differ = {k for k in original if original[k] != restored[k]} - blocked
    # 백업 뒤에 저장한 문서: 복원본에 없고, 복원본의 가장 최근 문서보다 나중에 저장했다. 더 오래된 문서가 없으면 설명되지 않는 차이다
    copied_ids, newest = {r[0] for r in copied}, max((float(r[2]) for r in copied), default=0.0)
    after = {r[0]: r for r in rows if r[0] not in copied_ids and float(r[2]) > newest
             and restored[r[0]][:2] == (404, "RECORD_NOT_FOUND")}
    saved_at = sorted(datetime.fromtimestamp(float(r[2]), timezone.utc).isoformat(timespec="seconds") for r in after.values())
    seeds = json.loads((lab.RESULTS / "seed-manifest.json").read_text(encoding="utf-8"))
    result = {
        "tables_match_manifest": manifest["restored_tables"] == manifest["tables"],
        "tables_changed_since": [t for t in TABLES if tables[t] != original_tables[t]],
        "kek_rotated_since": [k for k, v in original_keks.items() if keks[k] != v],
        "missing_kek": [k for k, v in manifest["needed_kek_versions"].items() if keks.get(k, 0) < v],
        "documents": len(rows),
        "documents_differ": len(differ),
        "documents_blocked_same_ciphertext": len(blocked),
        "documents_without_key": len(no_key),
        "documents_after_backup": dict(Counter(r[1] for r in after.values())),  # {회사: 건수}
        "documents_after_backup_saved_at": [saved_at[0], saved_at[-1]] if saved_at else [],  # 처음과 마지막
        "documents_only_in_restored": len(copied_ids - original.keys()),
        "access_reopened": reopened_access(),
        # 키가 없는 것과 백업 뒤에 저장한 것으로 설명되지 않는 차이. {"원본 상태 -> 복원본 상태": 건수}
        "differ_for_other_reason": dict(Counter(f"{original[k][:2]} -> {restored[k][:2]}" for k in differ - no_key - after.keys())),
        "readable_without_key": sum(restored.get(k, (0,))[0] == 200 for k in no_key),
        "readable": sum(v[0] == 200 for v in restored.values()),
        "unreadable_in_both": dict(Counter(f"{original[k][:2]} -> {restored[k][:2]}" for k in original if original[k][0] != 200 and restored[k][0] != 200)),
        "fixed_documents": len(seeds),
        "fixed_documents_correct": sum(restored.get(s["record_id"]) == (200, None, fingerprint(key, s["record_id"], lab.seed_value(s["tenant_id"], s["seed_index"])))
                                       for s in seeds),
    }
    lab.psql(f"UPDATE service_state SET verified = {lab.quote(verdict(result))};", RESTORE)  # 이 결과가 없으면 열 수 없다
    return result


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


ACCOUNTS_MAX_LAG = timedelta(minutes=10)  # 계정 DB 까지 잃었을 때, 장애보다 이보다 오래된 계정 백업은 믿지 않는다

# 최신 계정 DB 에서 읽는 것. phone_kept: 휴대폰은 그대로인데 세대 번호만 오른 때의 번호들 (정지, 예전 복원)
LATEST = """SELECT jsonb_build_object(
    'accounts', (SELECT jsonb_object_agg(a.actor_id, jsonb_build_object('status', a.status, 'epoch', a.epoch, 'role', a.role,
        'phone_kept', (SELECT coalesce(jsonb_agg((c.after->>'epoch')::int), '[]') FROM change_log c WHERE c.actor_id = a.actor_id AND c.result = 'ALLOW'
                       AND (c.kind = 'SUSPEND' OR c.kind = 'RESTORE' AND (c.after->>'phone_kept')::boolean)),
        'last_report', (SELECT c.request_id FROM change_log c WHERE c.actor_id = a.actor_id AND c.result = 'ALLOW' AND c.kind = 'REPORT_LOST'
                        ORDER BY c.at DESC LIMIT 1))) FROM account a),
    'blocked', (SELECT coalesce(jsonb_object_agg(tenant_id, reason), '{}') FROM tenant_block));"""


def latest_accounts(source: Path | None, failed_at: datetime, backup_at: datetime) -> tuple[dict, str]:
    """최신 계정 DB 를 복원 환경에 넣고 상태를 읽는다. source 가 없으면 살아 있는 계정 DB. 최신이라고 볼 수 없으면 멈춘다."""
    if source:
        manifest = check_files(source, (EAM_FILE,))
        dump, tables, as_of = decrypt((source / EAM_FILE).read_bytes()), manifest["eam_tables"], datetime.fromisoformat(manifest["created_at"])
        if as_of < max(failed_at - ACCOUNTS_MAX_LAG, backup_at) or as_of > datetime.now(timezone.utc) + timedelta(minutes=1):
            raise RuntimeError(f"계정 백업의 시각이 맞지 않습니다: {manifest['created_at']}. 그사이의 신고나 퇴사를 알 수 없어 열지 않습니다")
    else:
        try:
            dump, tables, as_of = dump_accounts()
        except subprocess.CalledProcessError:
            raise RuntimeError("계정 DB 에 접속할 수 없습니다. 누가 퇴사했고 분실했는지 알 수 없어 열지 않습니다. "
                               "계정 DB 도 잃었으면 --accounts 로 최근 계정 백업을 지정하세요") from None
    lab.compose("stop", "eam", project=RESTORE, capture=True)
    put_accounts(dump, tables)
    lab.eam_database(RESTORE)
    return json.loads(lab.psql(LATEST, RESTORE, service="eam-db")), as_of.isoformat()


def open_restored(failed_at: datetime | None = None, accounts: Path | None = None) -> dict:
    """권한을 최신 계정에 맞추고 복원 환경을 연다 (DESIGN.md 22.4절). failed_at: 원본이 멈춘 시각. 없으면 지금.
    accounts: 계정 DB 도 잃었을 때 대신 쓸 백업."""
    if not lab.compose("ps", "-q", "--status", "running", "postgres", project=RESTORE, capture=True).stdout.strip():
        raise RuntimeError("복원 환경이 없습니다. 먼저 restore 를 실행하세요")
    hold, verified, backup_at = lab.psql("SELECT hold, coalesce(verified, ''), backup_at FROM service_state;", RESTORE).split("|")
    if hold != "t":
        raise RuntimeError("이미 열려 있습니다")
    if verified not in ("complete", "past"):
        raise RuntimeError(f"문서 확인이 끝나지 않았거나 통과하지 못했습니다: {verified or '확인 전'}")
    failed_at = (failed_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    state, as_of = latest_accounts(accounts, failed_at, datetime.fromisoformat(backup_at))
    sql, grants = ((lab.PG_SQL / name).read_text(encoding="utf-8") for name in ("restore-open.sql", "app-role.sql"))
    # 설명 줄에 적힌 이름까지 바꾸지 않도록 첫 BEGIN 뒤만 바꾼다
    head, body = sql.split("BEGIN;", 1)
    body = body.replace("{grants}", grants).replace("{state}", lab.quote(json.dumps(state)))
    opened = json.loads(lab.psql(f"SET client_min_messages = warning;\n{head}BEGIN;{body}", RESTORE))
    record_cleanup(opened["phone_kept"])
    lab.compose("up", "-d", "--no-build", "--no-deps", "--wait", "eam", project=RESTORE, capture=True)
    return opened | {"accounts_as_of": as_of}


def record_cleanup(phone_kept: list[str]) -> None:
    """정리하면서 바꾼 상태와 세대 번호를 복원 환경의 계정 DB 에도 넣고 기록을 남긴다. 이때부터 정지, 분실 신고, 재등록이 된다."""
    cleaned = lab.psql("SELECT json_agg(json_build_object('actor_id', actor_id, 'status', status, 'epoch', epoch)) FROM account_auth;", RESTORE)
    lab.psql(f"""BEGIN;
CREATE TEMP TABLE cleaned ON COMMIT DROP AS SELECT * FROM json_to_recordset({lab.quote(cleaned)}) AS x(actor_id TEXT, status TEXT, epoch INT);
INSERT INTO change_log (change_key, caller, requested_by, kind, actor_id, reason, before, after, result, applied_at)
SELECT 'restore:' || gen_random_uuid(), 'restore-open', 'backup.py', 'RESTORE', a.actor_id, '복원한 뒤 정리', to_jsonb(a) - 'changed_at',
       to_jsonb(a) - 'changed_at' || jsonb_build_object('status', c.status, 'epoch', c.epoch, 'phone_kept', a.actor_id = ANY(ARRAY[{", ".join(map(lab.quote, phone_kept))}]::text[])),
       'ALLOW', now()
FROM account a JOIN cleaned c ON c.actor_id = a.actor_id;
UPDATE account a SET status = c.status, epoch = c.epoch, changed_at = now() FROM cleaned c WHERE c.actor_id = a.actor_id;
COMMIT;""", RESTORE, service="eam-db")


def restore_down() -> None:
    lab.compose("down", "-v", "--remove-orphans", project=RESTORE, capture=True)


def find(name: str) -> Path:
    path = BACKUPS / name
    if not (path / "manifest.json").exists():
        raise SystemExit(f"[lab] 백업을 찾을 수 없습니다: {name}")
    return path


VERDICTS = {
    "complete": "원본과 일치. 아직 막혀 있음. 열려면 restore-open, 지우려면 restore-down",
    "past": "과거 시점으로 복원됨: 백업 뒤의 변경은 들어 있지 않음. 빠진 문서를 확인하고 결정하세요. 아직 막혀 있고, 끊은 권한은 restore-open 이 정리함",
    "partial": "부분 복구: 키가 없어 못 읽는 문서가 있음. 서비스에 열지 말고, 짝이 맞는 키 백업을 찾으세요",
    "mismatch": "원본과 다름. 서비스에 쓰지 마세요",
}


def main(step: str, source: str | None, keys: str | None = None, failed_at: datetime | None = None,
         accounts: str | None = None) -> None:
    if step in ("backup", "backup-accounts"):
        path = backup() if step == "backup" else backup_accounts()
        size = sum(f.stat().st_size for f in path.iterdir())
        lab.log(f"백업 완료: {path} ({size / 1024:.0f} KB)")
    elif step == "restore-down":
        restore_down()
        lab.log("복원 환경 삭제. 원본과 백업 파일은 그대로")
    elif step == "restore-open":
        try:
            done = open_restored(failed_at, find(accounts) if accounts else None)
        except RuntimeError as e:
            raise SystemExit(f"[lab] 열지 않음: {e}") from None
        for k, v in done.items():
            lab.log(f"  {k}: {v}")
        lab.log("복원 환경을 열었음. 모두 다시 로그인해야 하고, RECOVERING 계정은 다른 운영자의 승인과 재등록이 필요함")
    else:
        found = sorted(p for p in BACKUPS.glob("*") if (p / DB_FILE).exists() and not p.name.endswith(".partial"))
        if not (source or found):
            raise SystemExit("[lab] 백업이 없습니다")
        path, key_path = find(source or found[-1].name), find(keys) if keys else None
        lab.log(f"복원 시작: {path.name}" + (f", 키만 {keys}" if keys else ""))
        started = datetime.now(timezone.utc)
        done = restore(path, key_path)
        result = compare(done["manifest"])
        result |= recovery(done["manifest"], started, datetime.now(timezone.utc))
        lab.log(f"복원 {done['seconds']}초, 앱 {RESTORE_APP} (복구 중이라 모두 거부), 감사 기록 {done['audit_events']}건, 되살아난 토큰 {done['tokens']['revoked']}개 폐기")
        for k, v in result.items():
            lab.log(f"  {k}: {v}")
        lab.log(f"판정 {verdict(result)}: {VERDICTS[verdict(result)]}")
        if verdict(result) != "complete":
            raise SystemExit(1)
