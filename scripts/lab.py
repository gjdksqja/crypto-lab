"""crypto-lab 운영 스크립트 (표준 라이브러리만 사용).

사용법 (프로젝트 루트에서):
    python scripts/lab.py all          # 처음부터 끝까지: bootstrap → up → init → setup-kms → migrate → app → users → seed
    python scripts/lab.py status       # 컨테이너·OpenBao·키 버전 상태
    python scripts/lab.py unseal       # OpenBao 컨테이너 재시작 후 unseal
    python scripts/lab.py grant --actor alice --tenant tenant-b --doc D7 --by manager --reason "문의 확인" --hours 1
    python scripts/lab.py block --tenant tenant-b --reason "키 유출 의심" | unblock --tenant tenant-b   # 회사 긴급 차단
    python scripts/lab.py backup                        # 키와 DB 를 한 세트로 백업
    python scripts/lab.py restore [--from <시각>] [--keys <시각>] | restore-down   # 별도 환경에 복원해 원본과 비교, 복원 환경 삭제
    python scripts/lab.py backup-accounts               # 계정 DB 만 백업 (자주)
    python scripts/lab.py restore-open [--failed-at <시각>] [--accounts <백업>]   # 끊은 권한이 되살아나지 않게 정리하고 복원 환경 열기
    python scripts/lab.py audit --actor alice --hours 1   # 감사 기록 조회 (--doc, --tenant, --failed, --request)
    python scripts/lab.py audit-match [--hours 1] | audit-alerts [--hours 24]   # 앱과 키 서버의 기록 맞춰 보기, 경보 규칙
    python scripts/lab.py grants | revoke --id <grant_id>   # 예외 허가 목록, 회수
    python scripts/lab.py changes [--actor alice] | set-role --actor bob --role OPERATOR --by <지시한 사람> --reason <이유>   # 계정 변경 요청 기록(EAM), 역할 변경
    python scripts/lab.py tokens | token-rotate app|kms-admin|backup | token-prune   # 토큰의 남은 기간, 교체, 주인 없는 토큰 폐기
    python scripts/lab.py <단계>       # bootstrap | up | init | setup-kms | migrate | app | users | seed

원칙:
- 토큰, unseal 키, API 키는 crypto-lab-secrets/ 에만 저장하고 화면에 출력하지 않는다.
- results/ 에는 비민감 정보(경로, 응답 코드, 식별자)만 남긴다.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRETS = ROOT.parent / "crypto-lab-secrets"  # 저장소 밖 (V2.1 규칙)
RESULTS = ROOT / "results" / "session1"
POLICIES = ROOT / "infra" / "openbao" / "policies"
PG_SQL = ROOT / "infra" / "postgres"

BAO_ADDR = "http://127.0.0.1:8200"
APP_A = "http://127.0.0.1:8081"
APP_B = "http://127.0.0.1:8082"
APPS = {"app-a": APP_A, "app-b": APP_B}
EAM = "http://127.0.0.1:8091"  # 계정 서비스 (DESIGN.md 23절)
RELAY = "http://127.0.0.1:8090"  # 중계 서버. /route-T1/... 은 회사 A, /route-T2/... 는 회사 B

TENANTS = {"tenant-a": "tenant-a-kek", "tenant-b": "tenant-b-kek",
           "tenant-c": "tenant-c-kek"}  # tenant-c: 키 교체 시험용
OTP_KEK = "auth-otp-kek"  # OTP 비밀 값만 잠그는 키. 업무 문서의 키와 나눈다
USERS = {  # actor_id -> tenant_id (가상 사용자)
    "alice": "tenant-a",
    "amy": "tenant-a",
    "bob": "tenant-b",
    "ben": "tenant-b",
    "carol": "tenant-c",
    "olga": "tenant-a",
    "oscar": "tenant-a",
}
OPERATORS = {"olga", "oscar"}  # 회사 설정만 다루는 운영자. 나머지는 문서만 다루는 일반 사용자

INIT_FILE = SECRETS / "openbao-init.json"
ADMIN_FILE = SECRETS / "kms-admin-token.json"
BACKUP_FILE = SECRETS / "backup-token.json"  # 스냅샷만 받을 수 있는 토큰
APP_ENV = SECRETS / "app.env"
PG_ENV = SECRETS / "postgres.env"      # DB 관리자 계정: 테이블 관리, 시험, 백업
APP_DB_ENV = SECRETS / "app-db.env"    # 앱 전용 DB 계정: 서버만 사용
REENC_DB_ENV = SECRETS / "reencrypt-db.env"  # 재암호화 전용 DB 계정: 재암호화 작업만 사용
AUDIT_DB_ENV = SECRETS / "audit-db.env"  # 감사 조회 전용 DB 계정: 감사 기록 읽기만
API_KEYS = SECRETS / "api-keys.json"
RELAY_ENV = SECRETS / "relay.env"      # 중계 서버의 비밀 키: 중계 서버만 사용
IDP_KEY = SECRETS / "idp-private.pem"  # 본인확인 기관(모사)의 서명 키: 시험 스크립트만 사용
LOGIN_ENV = SECRETS / "login.env"      # 앱이 쓰는 검사용 값: 중계 서버 키의 해시, 기관의 공개 키. 비밀 아님
EAM_DB_ENV = SECRETS / "eam-db.env"    # 계정 DB 의 관리자 계정: lab.py 만 사용
EAM_ENV = SECRETS / "eam.env"          # EAM 서비스: 두 DB 의 전용 계정, 부르는 쪽 키의 해시
EAM_APP_ENV = SECRETS / "eam-app.env"  # 앱이 EAM 에 요청할 때 쓰는 키
EAM_ADMIN_FILE = SECRETS / "eam-admin-key.json"  # lab.py 가 EAM 에 요청할 때 쓰는 키
BUILD_CA = SECRETS / "build-extra-ca.pem"  # 비밀 아님. 백신이 HTTPS를 검사하는 PC에서만 내용이 있다


# ---------------------------------------------------------------- helpers

def log(msg: str) -> None:
    print(f"[lab] {msg}", flush=True)


def http(method: str, url: str, body: dict | None = None, token: str | None = None,
         headers: dict | None = None, timeout: float = 10) -> tuple[int, dict]:
    """JSON HTTP 호출. (status, json_body) 반환. 연결 실패는 status 0."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-Vault-Token", token)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, (json.loads(raw) if raw else {})
        except json.JSONDecodeError:
            return e.code, {"raw": raw.decode(errors="replace")[:200]}
    except (urllib.error.URLError, ConnectionError, TimeoutError):
        return 0, {}


def init_bao(addr: str) -> tuple[int, dict]:
    """빈 OpenBao 초기화. 보통 5~9초 걸린다. 기다리다 포기하면 서버는 초기화됐는데 unseal 키는 받지 못하므로 넉넉히 기다린다.
    실습 단순화: unseal 키 1개 (DESIGN.md 6절)"""
    return http("PUT", f"{addr}/v1/sys/init", {"secret_shares": 1, "secret_threshold": 1}, timeout=60)


def compose(*args: str, check: bool = True, capture: bool = False, stdin: str | None = None,
            project: tuple[str, ...] = ()):
    """project: 원본이 아닌 Compose 프로젝트를 가리킬 때 쓰는 옵션 (backup.RESTORE)."""
    cmd = ["docker", "compose", *project, *args]
    return subprocess.run(cmd, cwd=ROOT, check=check, text=True, input=stdin,
                          capture_output=capture, encoding="utf-8")


def psql(sql: str, project: tuple[str, ...] = (), user: str | None = None, service: str = "postgres") -> str:
    """DB 컨테이너 안에서 SQL 실행 (tuples-only, unaligned). user 가 없으면 DB 관리자. service="eam-db" 면 계정 DB."""
    env = read_env(EAM_DB_ENV if service == "eam-db" else PG_ENV)
    out = compose("exec", "-T", service, "psql", "-U", user or env["POSTGRES_USER"], "-d", env["POSTGRES_DB"],
                  "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A", "-F", "|", stdin=sql, capture=True, project=project)
    return out.stdout.strip()


def read_env(path: Path) -> dict:
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            result[k] = v
    return result


def write_secret(path: Path, content: str) -> None:
    SECRETS.mkdir(exist_ok=True)
    path.write_text(content, encoding="utf-8")


def root_token() -> str:
    return json.loads(INIT_FILE.read_text(encoding="utf-8"))["root_token"]


def admin_token() -> str:
    return json.loads(ADMIN_FILE.read_text(encoding="utf-8"))["token"]


def backup_token() -> str:
    return json.loads(BACKUP_FILE.read_text(encoding="utf-8"))["token"]


def app_token() -> str:
    return read_env(APP_ENV)["LAB_OPENBAO_TOKEN"]


def api_keys() -> dict:
    return json.loads(API_KEYS.read_text(encoding="utf-8"))


def wait_for(desc: str, fn, timeout: float = 120, interval: float = 2) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return
        time.sleep(interval)
    raise SystemExit(f"[lab] 시간 초과: {desc}")


def seed_value(tenant: str, i: int) -> str:
    """가상 레코드 값 — 결정적으로 다시 만들 수 있으므로 원문을 따로 저장할 필요가 없다."""
    n = int(hashlib.sha256(f"{tenant}:{i}".encode()).hexdigest()[:8], 16) % 10000
    return f"{tenant} 가상고객 {i:04d} / 010-0000-{n:04d}"


# ---------------------------------------------------------------- steps

def bootstrap() -> None:
    SECRETS.mkdir(exist_ok=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    if not PG_ENV.exists():
        write_secret(PG_ENV, "\n".join([
            "POSTGRES_USER=lab",
            f"POSTGRES_PASSWORD={secrets.token_urlsafe(24)}",
            "POSTGRES_DB=cryptolab",
            "",
        ]))
        log("postgres.env 생성 (crypto-lab-secrets/)")
    else:
        log("postgres.env 이미 있음")
    if not APP_DB_ENV.exists():
        write_secret(APP_DB_ENV, f"LAB_DB_USER=lab_app\nLAB_DB_PASSWORD={secrets.token_urlsafe(24)}\n")
        log("app-db.env 생성 (crypto-lab-secrets/)")
    if not REENC_DB_ENV.exists():
        write_secret(REENC_DB_ENV, f"LAB_DB_USER=lab_reencrypt\nLAB_DB_PASSWORD={secrets.token_urlsafe(24)}\n")
        log("reencrypt-db.env 생성 (crypto-lab-secrets/)")
    if not AUDIT_DB_ENV.exists():
        write_secret(AUDIT_DB_ENV, f"LAB_DB_USER=lab_audit\nLAB_DB_PASSWORD={secrets.token_urlsafe(24)}\n")
        log("audit-db.env 생성 (crypto-lab-secrets/)")
    if not (EAM_DB_ENV.exists() and EAM_ENV.exists() and EAM_APP_ENV.exists() and EAM_ADMIN_FILE.exists()):
        eam_keys()
    if not BUILD_CA.exists():
        write_secret(BUILD_CA, "")
    if not (RELAY_ENV.exists() and IDP_KEY.exists() and LOGIN_ENV.exists()):
        login_keys()


def eam_keys() -> None:
    """EAM 의 DB 계정과, 앱과 lab.py 가 각각 쓰는 키. EAM 에는 키의 해시만 넘긴다."""
    app_key, admin_key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    write_secret(EAM_DB_ENV, f"POSTGRES_USER=eam_admin\nPOSTGRES_PASSWORD={secrets.token_urlsafe(24)}\nPOSTGRES_DB=eam\n")
    write_secret(EAM_ENV, "\n".join([
        "EAM_DB_USER=eam_service", f"EAM_DB_PASSWORD={secrets.token_urlsafe(24)}",
        "EAM_COPY_USER=lab_eam", f"EAM_COPY_PASSWORD={secrets.token_urlsafe(24)}",
        f"EAM_APP_KEY_SHA256={hashlib.sha256(app_key.encode()).hexdigest()}",
        f"EAM_ADMIN_KEY_SHA256={hashlib.sha256(admin_key.encode()).hexdigest()}", ""]))
    write_secret(EAM_APP_ENV, f"LAB_EAM_KEY={app_key}\n")
    write_secret(EAM_ADMIN_FILE, json.dumps({"key": admin_key}))
    log("EAM 의 DB 계정과 키 생성 (crypto-lab-secrets/)")


def private_folder(path: Path) -> None:
    """현재 사용자, SYSTEM, 관리자 그룹만 들어갈 수 있는 폴더."""
    path.mkdir(parents=True)
    me = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
    subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F",
                    "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"], check=True, capture_output=True)


def login_keys() -> None:
    """중계 서버의 비밀 키와 본인확인 기관(모사)의 서명 키. 앱에는 검사용 값만 넘긴다."""
    def openssl(*args: str, stdin: str = "") -> str:
        return subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "openssl",
                               "eclipse-temurin:21-jre", *args], input=stdin, capture_output=True, text=True, check=True).stdout

    relay_key = secrets.token_urlsafe(32)
    private = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072")
    public = "".join(openssl("pkey", "-pubout", stdin=private).splitlines()[1:-1])
    write_secret(RELAY_ENV, f"LAB_RELAY_KEY={relay_key}\n")
    write_secret(IDP_KEY, private)
    write_secret(LOGIN_ENV, f"LAB_RELAY_KEY_SHA256={hashlib.sha256(relay_key.encode()).hexdigest()}\nLAB_IDP_PUBLIC_KEY={public}\n")
    log("중계 서버 키와 본인확인 기관(모사) 키 생성 (crypto-lab-secrets/)")


def up() -> None:
    compose("up", "-d", "--wait", "openbao", "postgres")
    log("openbao, postgres 실행 중")


def seal_status(addr: str = BAO_ADDR) -> dict:
    _, body = http("GET", f"{addr}/v1/sys/seal-status")
    return body


def unseal(addr: str = BAO_ADDR) -> None:
    wait_for("OpenBao 응답", lambda: http("GET", f"{addr}/v1/sys/seal-status")[0] == 200, interval=0.5)
    st = seal_status(addr)
    if not st.get("initialized"):
        raise SystemExit("[lab] OpenBao가 초기화되지 않았습니다. 먼저 init 을 실행하세요.")
    if not st.get("sealed"):
        log("이미 unsealed")
        return
    keys = json.loads(INIT_FILE.read_text(encoding="utf-8"))["keys_base64"]
    for k in keys:
        status, body = http("PUT", f"{addr}/v1/sys/unseal", {"key": k})
        if status != 200:
            raise SystemExit(f"[lab] unseal 실패: HTTP {status}")
        if not body.get("sealed"):
            break
    wait_for("active 상태", lambda: http("GET", f"{addr}/v1/sys/health")[0] == 200, timeout=60, interval=0.5)
    log("unsealed (active)")


def init() -> None:
    wait_for("OpenBao 응답", lambda: http("GET", f"{BAO_ADDR}/v1/sys/init")[0] == 200)
    _, body = http("GET", f"{BAO_ADDR}/v1/sys/init")
    if body.get("initialized"):
        log("이미 초기화됨")
    else:
        if INIT_FILE.exists():
            raise SystemExit("[lab] init 파일이 남아 있는데 OpenBao는 미초기화 상태입니다. 볼륨이 지워졌는지 확인하세요.")
        status, body = init_bao(BAO_ADDR)
        if status != 200:
            raise SystemExit(f"[lab] init 실패: HTTP {status}")
        write_secret(INIT_FILE, json.dumps(body, indent=2))
        log("초기화 완료 → crypto-lab-secrets/openbao-init.json (unseal 키, root 토큰)")
    unseal()


def setup_kms() -> None:
    root = root_token()

    # 1) Transit 엔진 활성화
    _, mounts = http("GET", f"{BAO_ADDR}/v1/sys/mounts", token=root)
    if "transit/" not in mounts.get("data", mounts):
        status, _ = http("POST", f"{BAO_ADDR}/v1/sys/mounts/transit", {"type": "transit"}, token=root)
        log(f"transit 활성화: HTTP {status}")
    else:
        log("transit 이미 활성화")

    # 2) 정책 등록
    for name in ("app-crypto", "kms-admin", "backup"):
        policy = (POLICIES / f"{name}.hcl").read_text(encoding="utf-8")
        status, _ = http("PUT", f"{BAO_ADDR}/v1/sys/policies/acl/{name}", {"policy": policy}, token=root)
        log(f"정책 {name}: HTTP {status}")

    # 앱이 보낸 요청 번호를 감사 기록에 그대로 남긴다 (비밀이 아니므로 HMAC 을 쓰지 않는다)
    status, _ = http("POST", f"{BAO_ADDR}/v1/sys/config/auditing/request-headers/X-Request-Id", {"hmac": False}, token=root)
    log(f"감사 기록에 요청 번호 남기기: HTTP {status}")

    # 3) 앱, 키 관리자, 백업 토큰 (root 토큰은 앱에 주지 않는다)
    for name, path in TOKEN_FILES.items():
        if path.exists() and token_state(TOKEN_READERS[name]()):
            log(f"{name} 토큰 유효")
        else:
            save_token(name, issue_token(name))
            log(f"{name} 토큰 발급 → crypto-lab-secrets/{path.name}")

    # 4) 회사별 KEK 와 OTP 전용 키 생성 — 관리자 토큰으로 (export/평문 백업 불가, 삭제 불가)
    admin = admin_token()
    for kek in (*TENANTS.values(), OTP_KEK):
        status, _ = http("GET", f"{BAO_ADDR}/v1/transit/keys/{kek}", token=admin)
        if status == 200:
            log(f"KEK {kek} 이미 있음")
            continue
        status, _ = http("POST", f"{BAO_ADDR}/v1/transit/keys/{kek}",
                         {"type": "aes256-gcm96", "exportable": False, "allow_plaintext_backup": False},
                         token=admin)
        log(f"KEK {kek} 생성: HTTP {status}")


# ---------------------------------------------------------------- OpenBao 토큰 (DESIGN.md 20절)

# 앱 토큰은 주기 토큰이다. 앱이 연장하는 동안은 만료되지 않고, 30일 넘게 연장하지 못하면 만료된다.
# 나머지는 사람이 가끔 쓰므로 30일 뒤 그냥 만료되게 두고, 그 전에 새로 발급한다
TOKENS = {
    "app": {"policies": ["app-crypto"], "period": "720h"},
    "kms-admin": {"policies": ["kms-admin"], "ttl": "720h"},
    "backup": {"policies": ["backup"], "ttl": "720h", "no_default_policy": True},
}
TOKEN_FILES = {"app": APP_ENV, "kms-admin": ADMIN_FILE, "backup": BACKUP_FILE}
TOKEN_READERS = {"app": app_token, "kms-admin": admin_token, "backup": backup_token}
# 새 토큰이 할 수 있어야 하는 일. 앱 토큰은 실제로 문서를 읽어 확인한다
TOKEN_NEEDS = {"kms-admin": ("transit/keys/tenant-a-kek", "update"), "backup": ("sys/storage/raft/snapshot", "read")}
EXPIRY_WARNING_DAYS = 7


def issue_token(name: str, addr: str = BAO_ADDR, **changes) -> dict:
    """새 토큰을 발급한다. 토큰 값이 들어 있으므로 화면이나 결과 파일에 남기지 않는다."""
    status, body = http("POST", f"{addr}/v1/auth/token/create",
                        TOKENS[name] | {"no_parent": True, "display_name": name, "meta": {"purpose": f"crypto-lab {name}"}} | changes,
                        token=root_token())
    if status != 200:
        raise RuntimeError(f"{name} 토큰 발급 실패: HTTP {status}")
    return {"token": body["auth"]["client_token"], "accessor": body["auth"]["accessor"]}


def save_token(name: str, issued: dict) -> None:
    write_secret(TOKEN_FILES[name], f"LAB_OPENBAO_TOKEN={issued['token']}\n" if name == "app" else json.dumps(issued, indent=2))


def token_state(token: str, addr: str = BAO_ADDR) -> dict | None:
    """토큰의 상태(남은 초 ttl, 만료 시각, 정책). 만료됐거나 폐기됐으면 None. 토큰 값은 돌려주지 않는다."""
    status, body = http("POST", f"{addr}/v1/auth/token/lookup", {"token": token}, token=root_token())
    if status not in (200, 403, 404):  # 없는 토큰이면 403 이나 404
        raise RuntimeError(f"토큰 조회 실패: HTTP {status}")
    return {k: v for k, v in body["data"].items() if k != "id"} if status == 200 else None


def revoke_token(token: str) -> None:
    http("POST", f"{BAO_ADDR}/v1/auth/token/revoke", {"token": token}, token=root_token())
    if token_state(token):
        raise RuntimeError("토큰이 폐기되지 않았습니다")


def stray_tokens() -> list[dict]:
    """OpenBao 에는 살아 있는데 비밀 폴더의 어느 파일에도 없는 토큰. 누가 쓰는지 알 수 없는 토큰이다."""
    root = root_token()
    known = {s["accessor"] for tok in (root, *(read() for read in TOKEN_READERS.values())) if (s := token_state(tok))}
    status, body = http("LIST", f"{BAO_ADDR}/v1/auth/token/accessors", token=root)
    if status != 200:
        raise RuntimeError(f"토큰 목록 조회 실패: HTTP {status}")
    found = [http("POST", f"{BAO_ADDR}/v1/auth/token/lookup-accessor", {"accessor": a}, token=root)
             for a in body["data"]["keys"] if a not in known]
    return [b["data"] for s, b in found if s == 200]  # 조회하는 사이 만료된 것은 뺀다


def prune_tokens() -> int:
    strays = stray_tokens()
    for s in strays:
        http("POST", f"{BAO_ADDR}/v1/auth/token/revoke-accessor", {"accessor": s["accessor"]}, token=root_token())
        log(f"폐기: {s['display_name']} (발급 {s['issue_time'][:19]}Z)")
    if stray_tokens():
        raise RuntimeError("폐기되지 않은 토큰이 남았습니다")
    return len(strays)


def list_tokens() -> None:
    print("토큰 | 남은 기간 | 만료 | 연장 방법")
    for name, read in TOKEN_READERS.items():
        s = token_state(read())
        print(f"{name} | " + (f"{s['ttl'] / 86400:.1f}일 | {s['expire_time'][:19]}Z | {'앱이 스스로' if s.get('period') else '새로 발급'}"
                              if s else "만료됐거나 폐기됨 | - | 새로 발급"))
    for s in stray_tokens():
        print(f"주인 없음: {s['display_name']} (발급 {s['issue_time'][:19]}Z) → token-prune 으로 폐기")


def warn_expiring() -> None:
    """만료가 가까운 토큰을 알린다. OpenBao 가 꺼져 있거나 아직 준비 전이면 넘어간다."""
    if not all(f.exists() for f in (INIT_FILE, *TOKEN_FILES.values())) or seal_status().get("sealed") is not False:
        return
    for name, read in TOKEN_READERS.items():
        s = token_state(read())
        if s is None or s["ttl"] < EXPIRY_WARNING_DAYS * 86400:
            left = f"{s['ttl'] / 86400:.1f}일 뒤 만료" if s else "만료됐거나 폐기됨"
            log(f"주의: {name} 토큰 {left}. python scripts/lab.py token-rotate {name}")


def reads_documents(base: str) -> bool:
    """회사마다 고정 문서 하나를 실제로 읽어 본다. 앱이 떠 있어도 토큰이 틀리면 문서는 풀리지 않는다."""
    first = {}
    for s in json.loads((RESULTS / "seed-manifest.json").read_text(encoding="utf-8")):
        first.setdefault(s["tenant_id"], s["record_id"])
    readers = {tenant: actor for actor, tenant in USERS.items() if actor not in OPERATORS}
    return all(read_record(readers[tenant], record_id, base)[0] == 200 for tenant, record_id in first.items())


def rotate_token(name: str) -> None:
    """새 토큰으로 바꾸고, 동작을 확인한 다음 옛 토큰을 폐기한다. 확인하지 못하면 원래대로 되돌린다.
    앱은 한 대씩 다시 띄우므로 그동안 다른 한 대가 요청을 받는다."""
    old, fresh = TOKEN_READERS[name](), issue_token(name)
    if name in TOKEN_NEEDS:
        path, need = TOKEN_NEEDS[name]
        _, body = http("POST", f"{BAO_ADDR}/v1/sys/capabilities", {"token": fresh["token"], "paths": [path]}, token=root_token())
        if need not in body.get("data", {}).get(path, []):
            revoke_token(fresh["token"])
            raise RuntimeError(f"새 {name} 토큰에 필요한 권한이 없어 바꾸지 않았습니다")
        save_token(name, fresh)
    else:
        before, changed = APP_ENV.read_text(encoding="utf-8"), []
        save_token(name, fresh)
        try:
            for server, base in APPS.items():
                changed.append(server)
                recreate_app(server)
                if not reads_documents(base):
                    raise RuntimeError(f"{server} 가 새 토큰으로 문서를 읽지 못했습니다")
                log(f"{server} 새 토큰으로 문서 조회 확인")
        except (RuntimeError, SystemExit, KeyboardInterrupt, subprocess.CalledProcessError) as e:
            write_secret(APP_ENV, before)
            for server in changed:
                recreate_app(server)
            revoke_token(fresh["token"])
            raise RuntimeError(f"교체 중단, 옛 토큰으로 되돌림: {e}") from None
    if token_state(old):
        revoke_token(old)


def recreate_app(name: str) -> None:
    """컨테이너를 새로 만든다. 다시 시작하기만 하면 바뀐 환경 변수 파일을 읽지 않는다."""
    compose("up", "-d", "--no-deps", name, capture=True)
    wait_app(name, APPS[name])


def create_role(role: str, password: str, project: tuple[str, ...] = (), service: str = "postgres") -> None:
    psql("\n".join([
        "SET client_min_messages = warning;",
        "SET log_min_error_statement = panic;",  # 비밀번호가 든 문장이 DB 로그에 남지 않게 한다
        f"SELECT 'CREATE ROLE {role}' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \\gexec",
        f"ALTER ROLE {role} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{password}';",
    ]), project, service=service)


def create_db_accounts(project: tuple[str, ...] = ()) -> None:
    """앱, 재암호화 작업, 감사 조회, EAM 의 DB 계정. 계정은 덤프에 들어가지 않으므로 복원할 때도 부른다."""
    for account in map(read_env, (APP_DB_ENV, REENC_DB_ENV, AUDIT_DB_ENV)):
        create_role(account["LAB_DB_USER"], account["LAB_DB_PASSWORD"], project)
    eam = read_env(EAM_ENV)
    create_role(eam["EAM_COPY_USER"], eam["EAM_COPY_PASSWORD"], project)


def migrate() -> None:
    """관리자 계정으로 테이블과 앱 계정 권한을 맞춘다. 앱은 이 작업을 할 권한이 없다."""
    create_db_accounts()
    sql = "\n".join((PG_SQL / name).read_text(encoding="utf-8") for name in ("schema.sql", "app-role.sql"))
    psql(f"SET client_min_messages = warning;\nBEGIN;\n{sql}\nCOMMIT;")
    log("테이블과 DB 계정(lab_app, lab_reencrypt, lab_audit, lab_eam) 권한 적용")
    eam_database()
    if psql("SELECT count(*) FROM account;", service="eam-db") == "0":
        copied = seed_eam()
        if copied:
            log(f"업무 DB 에 있던 계정 {copied}개를 계정 DB 로 옮김. 이제 원본은 계정 DB 다")


def eam_database(project: tuple[str, ...] = (), restore=None) -> None:
    """계정 DB 의 테이블과 권한 (DESIGN.md 23절). restore: 테이블을 만들기 전에 백업을 넣는 함수."""
    compose("up", "-d", "--wait", "eam-db", project=project, capture=True)
    service = read_env(EAM_ENV)
    create_role(service["EAM_DB_USER"], service["EAM_DB_PASSWORD"], project, "eam-db")
    if restore:
        restore()
    sql = (ROOT / "infra" / "eam" / "schema.sql").read_text(encoding="utf-8")
    psql(f"SET client_min_messages = warning;\nBEGIN;\n{sql}\nCOMMIT;", project, service="eam-db")


def seed_eam() -> int:
    """업무 DB 에 있던 계정을 계정 DB 로 옮긴다. 계정 서비스를 처음 나눌 때 한 번만 쓴다."""
    accounts = psql("SELECT coalesce(json_agg(json_build_object('actor_id', a.actor_id, 'tenant_id', u.tenant_id, 'role', u.role, "
                    "'status', a.status, 'epoch', a.epoch)), '[]') FROM account_auth a JOIN app_user u ON u.actor_id = a.actor_id;")
    grants = psql("SELECT coalesce(json_agg(g), '[]') FROM access_grant g;")
    blocks = psql("SELECT coalesce(json_agg(json_build_object('tenant_id', tenant_id, 'reason', blocked_reason, 'blocked_at', blocked_at)), '[]') "
                  "FROM tenant WHERE blocked_at IS NOT NULL;")
    psql(f"BEGIN; INSERT INTO account (actor_id, tenant_id, role, status, epoch) SELECT actor_id, tenant_id, role, status, epoch "
         f"FROM json_populate_recordset(NULL::account, {quote(accounts)});\n"
         f"INSERT INTO access_grant SELECT * FROM json_populate_recordset(NULL::access_grant, {quote(grants)});\n"
         f"INSERT INTO tenant_block SELECT * FROM json_populate_recordset(NULL::tenant_block, {quote(blocks)}); COMMIT;", service="eam-db")
    return len(json.loads(accounts))


def eam_change(kind: str, actor: str | None, requested_by: str = "lab.py", key: str | None = None, base: str = EAM, **fields) -> dict:
    """EAM 에 변경을 요청한다. 거부면 result 가 DENY. 사본에 반영되지 않았으면 예외."""
    status, body = http("POST", f"{base}/changes", {"kind": kind, "actor_id": actor, "requested_by": requested_by,
                                                    "change_key": key or f"{kind.lower()}:{secrets.token_hex(16)}", **fields},
                        headers={"X-Eam-Key": json.loads(EAM_ADMIN_FILE.read_text(encoding="utf-8"))["key"]}, timeout=15)
    if status != 200:
        raise RuntimeError(f"EAM 요청 실패: HTTP {status} {body.get('reason_code', '')}")
    if body["result"] == "ALLOW" and not body["applied"]:
        raise RuntimeError("원본은 바뀌었지만 업무 DB 에 아직 반영되지 않았습니다. EAM 이 계속 다시 시도합니다")
    return body


def list_changes(actor: str | None, limit: int) -> None:
    print("시각 | 보낸 곳 | 요청한 사람 | 요청 | 계정 | 결과 | 사유 코드 | 전 -> 후 | 반영 | 이유 | 요청 번호")
    where = f"WHERE actor_id = {quote(actor)}" if actor else ""
    print(psql("SELECT to_char(at AT TIME ZONE 'Asia/Seoul', 'MM-DD HH24:MI:SS'), caller, requested_by, kind, coalesce(actor_id, tenant_id), result, coalesce(reason_code, '-'), "
               "coalesce(before->>'status', '-') || ' -> ' || coalesce(after->>'status', '-') || CASE WHEN before->>'role' <> after->>'role' "
               "THEN ', ' || (before->>'role') || ' -> ' || (after->>'role') ELSE '' END, "
               "CASE WHEN result = 'DENY' THEN '-' WHEN applied_at IS NULL THEN '안 됨' ELSE '됨' END, coalesce(reason, '-'), coalesce(request_id::text, '-') "
               f"FROM change_log {where} ORDER BY at DESC LIMIT {int(limit)};", service="eam-db") or "기록 없음")


def app() -> None:
    compose("up", "-d", "--build", "--wait", "eam")
    log(f"eam 실행 중 ({EAM})")
    compose("up", "-d", "--build", *APPS, "relay", "relay-door")
    for name, base in APPS.items():
        wait_app(name, base)
        log(f"{name} 실행 중 ({base})")
    wait_for("relay 기동", lambda: http("GET", f"{RELAY}/health")[0] == 200, interval=0.5)
    log(f"relay 실행 중 ({RELAY})")


def wait_app(name: str, base: str) -> None:
    wait_for(f"{name} 기동", lambda: http("GET", f"{base}/api/health")[0] == 200, timeout=180, interval=0.5)


def restart_app(name: str) -> None:
    """앱 재시작. 메모리에만 있는 키 캐시도 비워진다."""
    compose("restart", name, capture=True)
    wait_app(name, APPS[name])


def users() -> None:
    keys = api_keys() if API_KEYS.exists() else {}
    stmts = []
    for actor, tenant in USERS.items():
        if actor not in keys:
            keys[actor] = {"tenant_id": tenant, "api_key": secrets.token_urlsafe(32)}
        digest = hashlib.sha256(keys[actor]["api_key"].encode()).hexdigest()
        stmts.append(
            "INSERT INTO app_user (actor_id, tenant_id, api_key_sha256, role) "
            f"VALUES ('{actor}', '{tenant}', '{digest}', '{'OPERATOR' if actor in OPERATORS else 'MEMBER'}') "
            "ON CONFLICT (actor_id) DO UPDATE SET api_key_sha256 = EXCLUDED.api_key_sha256;"
        )
    psql("\n".join(stmts))
    for actor, tenant in USERS.items():  # 계정의 원본은 EAM 에 만든다. 이미 있으면 거부되고 그대로 둔다
        eam_change("CREATE", actor, tenant_id=tenant, role="OPERATOR" if actor in OPERATORS else "MEMBER")
    write_secret(API_KEYS, json.dumps(keys, indent=2))
    log(f"사용자 {len(USERS)}명 등록 (DB에는 API 키 해시만, 키 원문은 crypto-lab-secrets/api-keys.json)")


def create_record(actor: str, value: str, field: str = "contact", doc_no: str | None = None,
                  base: str = APP_A) -> tuple[int, dict]:
    key = api_keys()[actor]["api_key"]
    return http("POST", f"{base}/api/records", {"doc_no": doc_no, "field_name": field, "value": value},
                headers={"Authorization": f"Bearer {key}"})


def read_record(actor: str, record_id: str, base: str = APP_A) -> tuple[int, dict]:
    key = api_keys()[actor]["api_key"]
    return http("GET", f"{base}/api/records/{record_id}", headers={"Authorization": f"Bearer {key}"})


def read_doc(actor: str, doc_no: str, base: str = APP_A) -> tuple[int, dict]:
    key = api_keys()[actor]["api_key"]
    return http("GET", f"{base}/api/records/by-doc-no/{doc_no}", headers={"Authorization": f"Bearer {key}"})


def read_from_tenant(actor: str, tenant: str, doc_no: str, base: str = APP_A) -> tuple[int, dict]:
    key = api_keys()[actor]["api_key"]
    return http("GET", f"{base}/api/tenants/{tenant}/records/by-doc-no/{doc_no}",
                headers={"Authorization": f"Bearer {key}"})


def quote(value: str | None) -> str:
    return "NULL" if value is None else "'" + value.replace("'", "''") + "'"


def grant_access(actor: str, tenant: str, reason: str, granted_by: str, hours: float = 1,
                 doc_no: str | None = None, resource_type: str = "contact", everything: bool = False) -> str:
    """예외 허가 발급. 문서 번호가 없으면 everything=True 를 직접 줘야 한다 (빠뜨린 실수가 전체 허가가 되지 않게)."""
    if USERS.get(actor) == tenant:
        raise ValueError("자기 회사에는 예외 허가가 필요 없습니다")
    if (doc_no is None) != everything:
        raise ValueError("문서 번호(--doc)와 전체(--all) 중 하나만 지정하세요")
    done = eam_change("GRANT", actor, granted_by, reason=reason, grant={
        "target_tenant_id": tenant, "resource_type": resource_type, "doc_no": doc_no, "hours": hours})
    if done["result"] != "ALLOW":
        raise ValueError(f"EAM 이 허가를 거부했습니다: {done['reason_code']}")
    return done["grant_id"]


def revoke_access(grant_id: str) -> bool:
    actor = psql(f"SELECT actor_id FROM access_grant WHERE grant_id = {quote(grant_id)};", service="eam-db")
    return bool(actor) and eam_change("REVOKE", actor, grant_id=grant_id)["result"] == "ALLOW"


RESTORED_ADMIN: dict[str, str] = {}  # 복원한 OpenBao 의 키 관리자 토큰 {주소: 토큰}. 메모리에만 둔다


def kek_version(tenant: str, addr: str = BAO_ADDR) -> int:
    """회사 이름이나 키 이름으로 최신 버전을 조회한다."""
    # 복원한 OpenBao 는 백업 뒤에 바꾼 관리자 토큰을 모른다. 되살아난 토큰을 정리하면서 새로 발급한 것을 쓴다
    token = admin_token() if addr == BAO_ADDR else RESTORED_ADMIN.get(addr) or root_token()
    status, body = http("GET", f"{addr}/v1/transit/keys/{TENANTS.get(tenant, tenant)}", token=token)
    if status != 200:
        raise RuntimeError(f"KEK 조회 실패: HTTP {status}")
    return body["data"]["latest_version"]


def rotate_kek(tenant: str) -> int:
    """KEK 회전. 이후에 잠그는 데이터 키부터 새 버전을 쓴다. 기존 데이터 키와 문서는 그대로다."""
    status, _ = http("POST", f"{BAO_ADDR}/v1/transit/keys/{TENANTS[tenant]}/rotate", token=admin_token())
    if status not in (200, 204):
        raise RuntimeError(f"KEK 회전 실패: HTTP {status}")
    return kek_version(tenant)


def rewrap(tenant: str) -> int:
    """이미 잠긴 데이터 키를 KEK 최신 버전으로 다시 잠근다. 평문 데이터 키는 OpenBao 밖으로 나오지 않는다."""
    rows = [r.split("|") for r in psql(f"SELECT dek_id, kek_name, wrapped_dek FROM dek WHERE tenant_id = {quote(tenant)};").splitlines()]
    for dek_id, kek, wrapped in rows:
        status, body = http("POST", f"{BAO_ADDR}/v1/transit/rewrap/{kek}", {"ciphertext": wrapped}, token=admin_token())
        if status != 200:
            raise RuntimeError(f"재포장 실패: HTTP {status} (dek_id={dek_id})")
        fresh = body["data"]["ciphertext"]
        psql(f"UPDATE dek SET wrapped_dek = {quote(fresh)}, kek_version = {int(fresh.split(':')[1][1:])} "
             f"WHERE dek_id = {quote(dek_id)} AND wrapped_dek = {quote(wrapped)};")
    return len(rows)


def reencrypt(tenant: str, limit: int | None = None) -> dict[str, int]:
    """은퇴한 데이터 키를 쓰는 문서를 현재 키로 다시 암호화한다. limit 건까지만 하고 멈출 수 있다."""
    args = ["--spring.main.web-application-type=none", "--lab.job=reencrypt", f"--lab.job-tenant={tenant}"]
    if limit is not None:
        args.append(f"--lab.job-limit={limit}")
    out = compose("--profile", "job", "run", "--rm", "--no-deps", "-T", "reencrypt", *args, capture=True, check=False)
    found = re.search(r"reencrypt finished: \S+ converted=(\d+) failed=(\d+) remaining=(\d+)", out.stdout)
    if out.returncode or not found:
        raise RuntimeError(f"재암호화 작업 실패: exit {out.returncode}")
    return dict(zip(("converted", "failed", "remaining"), map(int, found.groups())))


def list_keys() -> None:
    print("회사 | 세대 | 상태 | KMS | KEK 버전 | 문서 수")
    print(psql("SELECT d.tenant_id, d.generation, d.status, d.kms_id, d.kek_version, count(r.record_id) "
               "FROM dek d LEFT JOIN record r USING (dek_id) GROUP BY d.dek_id ORDER BY 1, 2;"))


def switch_dek(tenant: str) -> tuple[str, int]:
    """데이터 키 세대 전환. 지금 키를 은퇴시키면 앱이 다음 저장 때 새 세대를 만든다.
    (은퇴한 dek_id, 전환이 확정된 직후 그 키를 쓰는 문서 수)"""
    old = psql(f"UPDATE dek SET status = 'RETIRED' WHERE tenant_id = {quote(tenant)} AND status = 'ACTIVE' RETURNING dek_id;")
    if not old:
        raise ValueError("사용 중인 데이터 키가 없습니다")
    return old, docs_using(old)


def docs_using(dek_id: str) -> int:
    return int(psql(f"SELECT count(*) FROM record WHERE dek_id = {quote(dek_id)};"))


def block_tenant(tenant: str, reason: str) -> bool:
    """회사 긴급 차단. 모든 서버에서 다음 요청부터 이 회사 자료의 조회와 저장을 거부한다. 원본과 기록은 EAM 에 있다."""
    return eam_change("BLOCK", None, tenant_id=tenant, reason=reason)["result"] == "ALLOW"


def unblock_tenant(tenant: str) -> bool:
    return eam_change("UNBLOCK", None, tenant_id=tenant)["result"] == "ALLOW"


def issue_enroll_code(actor: str, minutes: float = 10, project: tuple[str, ...] = ()) -> str:
    """OTP 등록 번호. 한 번만 쓸 수 있고, 새로 만들면 전에 만든 번호는 쓸 수 없다. DB 에는 해시만 둔다.
    기기 분실을 신고한 계정은 다른 운영자가 승인한 뒤에만 발급한다 (DESIGN.md 21절)."""
    status, recovery = psql("SELECT a.status, r.recovery_id FROM account_auth a LEFT JOIN account_recovery r "
                            f"ON r.actor_id = a.actor_id AND r.status = 'APPROVED' WHERE a.actor_id = {quote(actor)};", project).split("|")
    if status in ("DISABLED", "SUSPENDED") or status == "RECOVERING" and not recovery:
        raise ValueError({"DISABLED": "비활성 계정입니다", "SUSPENDED": "정지된 계정입니다"}.get(status, "아직 승인되지 않은 분실 신고가 있습니다"))
    code = secrets.token_urlsafe(24)
    psql(f"BEGIN; DELETE FROM otp_enroll_code WHERE actor_id = {quote(actor)};\n"
         "INSERT INTO otp_enroll_code (code_sha256, actor_id, recovery_id, expires_at) VALUES "
         f"('{hashlib.sha256(code.encode()).hexdigest()}', {quote(actor)}, {quote(recovery or None)}, now() + interval '{float(minutes)} minutes'); COMMIT;", project)
    return code


def disable_account(actor: str) -> bool:
    """퇴사 등으로 계정을 비활성화한다. 세션, OTP, 예외 허가, API 키를 모두 쓸 수 없고 복구 대상에서도 빠진다."""
    if eam_change("DISABLE", actor)["result"] != "ALLOW":
        return False
    a = quote(actor)
    psql(f"BEGIN; UPDATE otp_credential SET status = 'REVOKED' WHERE status <> 'REVOKED' AND actor_id = {a}; "
         f"UPDATE account_recovery SET status = 'CANCELLED' WHERE status IN ('REPORTED', 'APPROVED') AND actor_id = {a}; COMMIT;")
    return True


def send_notices(url: str) -> tuple[int, int]:
    """저장해 둔 알림을 보낸다. (보낸 수, 남은 수). 응답을 못 받으면 남겨 두고 다음에 같은 번호로 다시 보낸다.
    그래서 받는 쪽은 같은 알림을 두 번 받을 수 있고, event_id 로 걸러야 한다."""
    rows = [json.loads(r) for r in psql("SELECT row_to_json(n) FROM (SELECT event_id, actor_id, kind, recovery_id, created_at "
                                        "FROM notice WHERE sent_at IS NULL ORDER BY created_at) n;").splitlines()]
    sent = 0
    for row in rows:
        ok = 200 <= http("POST", url, row)[0] < 300
        psql(f"UPDATE notice SET attempts = attempts + 1{', sent_at = now()' if ok else ''} WHERE event_id = {quote(row['event_id'])};")
        sent += ok
    return sent, len(rows) - sent


def list_recoveries() -> None:
    print(psql("SELECT to_char(reported_at AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD HH24:MI'), actor_id, status, coalesce(approved_by, '-'), "
               "coalesce(approve_reason, '-'), recovery_id FROM account_recovery ORDER BY reported_at DESC LIMIT 20;") or "신고 없음")


def list_grants() -> None:
    print(psql("SELECT grant_id, actor_id, target_tenant_id, resource_type, scope, coalesce(doc_no, '-'), "
               "CASE WHEN revoked_at IS NOT NULL THEN '회수됨' WHEN expires_at <= now() THEN '만료' ELSE '유효' END, "
               "to_char(expires_at AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD HH24:MI') "
               "FROM access_grant ORDER BY created_at DESC LIMIT 20;") or "허가 없음")


def audit(actor: str | None = None, doc: str | None = None, tenant: str | None = None, request: str | None = None,
          failed: bool = False, hours: float = 24, limit: int = 50) -> list[list[str]]:
    """감사 기록 조회. 감사 기록만 읽을 수 있는 계정(lab_audit)으로 접속한다. tenant 는 자료를 가진 회사다."""
    where = [f"at > now() - interval '{float(hours)} hours'"]
    where += [f"{column} = {quote(value)}" for column, value in (
        ("actor_id", actor), ("doc_no", doc), ("coalesce(target_tenant_id, tenant_id)", tenant), ("request_id::text", request)) if value]
    if failed:
        where.append("result <> 'ALLOW'")
    out = psql("SELECT to_char(at AT TIME ZONE 'Asia/Seoul', 'YYYY-MM-DD HH24:MI:SS'), instance_id, coalesce(actor_id, '-'), action, "
               "coalesce(target_tenant_id, tenant_id, '-'), coalesce(doc_no, target_id, '-'), result, coalesce(reason_code, '-'), "
               "coalesce(detail->>'dek_cache', '-'), coalesce(detail->>'grant_id', '-'), coalesce(request_id::text, '-') "
               f"FROM audit_event WHERE {' AND '.join(where)} ORDER BY at DESC, event_id LIMIT {int(limit)};", user="lab_audit")
    return [line.split("|") for line in out.splitlines()]


def seed(per_tenant: int = 100) -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    writers = {"tenant-a": "alice", "tenant-b": "bob"}
    manifest = []
    for tenant, actor in writers.items():
        for i in range(per_tenant):
            status, body = create_record(actor, seed_value(tenant, i))
            if status != 201:
                raise SystemExit(f"[lab] 시드 실패 {tenant}#{i}: HTTP {status} {body.get('reason_code')}")
            manifest.append({"record_id": body["record_id"], "tenant_id": tenant, "seed_index": i,
                             "dek_id": body["dek_id"], "kek_version": body["kek_version"]})
    (RESULTS / "seed-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    log(f"레코드 {len(manifest)}건 생성 → results/session1/seed-manifest.json (원문 없음)")


def status() -> None:
    compose("ps")
    st = seal_status()
    log(f"OpenBao initialized={st.get('initialized')} sealed={st.get('sealed')} version={st.get('version')}")
    import backup
    last = backup.last_accounts()
    log(f"마지막 계정 백업: {last[0]} ({last[1] / 60:.0f}분 전)" if last else "계정 백업: 없음. python scripts/lab.py backup-accounts")
    waiting = psql("SELECT count(*) FROM change_log WHERE result = 'ALLOW' AND applied_at IS NULL;", service="eam-db")
    if waiting != "0":
        log(f"업무 DB 에 아직 반영되지 않은 계정 변경: {waiting}건")
    if ADMIN_FILE.exists() and st.get("sealed") is False:
        for kek in (*TENANTS.values(), OTP_KEK):
            code, body = http("GET", f"{BAO_ADDR}/v1/transit/keys/{kek}", token=admin_token())
            d = body.get("data", {})
            log(f"  {kek}: HTTP {code} latest_version={d.get('latest_version')} "
                f"min_decryption_version={d.get('min_decryption_version')} exportable={d.get('exportable')}")


def all_steps() -> None:
    bootstrap()
    up()
    init()
    setup_kms()
    migrate()
    app()
    users()
    existing = psql("SELECT count(*) FROM record;")
    if existing == "0":
        seed()
    else:
        log(f"레코드 {existing}건이 이미 있어 시드를 건너뜀")
    status()


STEPS = {
    "bootstrap": bootstrap, "up": up, "init": init, "unseal": unseal, "setup-kms": setup_kms,
    "migrate": migrate, "app": app, "users": users, "seed": seed, "status": status, "all": all_steps,
}


def main() -> None:
    parser = argparse.ArgumentParser(description="crypto-lab 운영 스크립트")
    sub = parser.add_subparsers(dest="step", required=True)
    for name in STEPS:
        sub.add_parser(name)
    sub.add_parser("grants", help="예외 허가 목록")
    g = sub.add_parser("grant", help="예외 허가 발급")
    g.add_argument("--actor", required=True)
    g.add_argument("--tenant", required=True)
    g.add_argument("--doc", help="문서 번호 하나")
    g.add_argument("--all", action="store_true", help="그 종류 전체 (최대 24시간)")
    g.add_argument("--type", default="contact", help="자료 종류")
    g.add_argument("--by", required=True, help="허가한 사람")
    g.add_argument("--reason", required=True)
    g.add_argument("--hours", type=float, default=1)
    r = sub.add_parser("revoke", help="예외 허가 회수")
    r.add_argument("--id", required=True)
    b = sub.add_parser("block", help="회사 긴급 차단")
    b.add_argument("--tenant", required=True, choices=TENANTS)
    b.add_argument("--reason", required=True)
    u = sub.add_parser("unblock", help="회사 긴급 차단 해제")
    u.add_argument("--tenant", required=True, choices=TENANTS)
    sub.add_parser("recoveries", help="기기 분실 신고와 승인 목록")
    sub.add_parser("disable", help="계정 비활성화 (퇴사 등)").add_argument("--actor", required=True, choices=USERS)
    sub.add_parser("notify", help="저장해 둔 알림 보내기").add_argument("--to", required=True, help="받는 주소")
    sub.add_parser("keys", help="데이터 키 세대와 문서 수")
    for name, text in (("rotate-kek", "KEK 회전"), ("rewrap", "잠긴 데이터 키를 최신 KEK 로 다시 잠그기"),
                       ("switch-dek", "데이터 키 세대 전환"), ("reencrypt", "옛 키 문서를 현재 키로 다시 암호화")):
        k = sub.add_parser(name, help=text)
        k.add_argument("--tenant", required=True, choices=TENANTS)
        if name == "reencrypt":
            k.add_argument("--limit", type=int, help="이만큼만 처리하고 멈춤")
    a = sub.add_parser("audit", help="감사 기록 조회 (최근 것부터)")
    a.add_argument("--actor", help="누가")
    a.add_argument("--doc", help="어느 문서 번호")
    a.add_argument("--tenant", help="어느 회사 자료")
    a.add_argument("--request", help="요청 번호 (응답 헤더 X-Request-Id)")
    a.add_argument("--failed", action="store_true", help="거부와 오류만")
    a.add_argument("--hours", type=float, default=24)
    a.add_argument("--limit", type=int, default=50)
    for name, text, hours in (("audit-match", "앱 감사 기록과 OpenBao 감사 기록을 맞춰 보기", 1),
                              ("audit-alerts", "경보 규칙 D01, D02 로 검토할 사건 찾기", 24)):
        sub.add_parser(name, help=text).add_argument("--hours", type=float, default=hours)
    sub.add_parser("backup", help="키, 업무 DB, 계정 DB 를 한 세트로 백업")
    sub.add_parser("backup-accounts", help="계정 DB 만 백업. 몇 초면 끝나므로 자주 한다")
    rs = sub.add_parser("restore", help="별도 환경에 복원하고 원본과 비교")
    rs.add_argument("--from", dest="source", help="백업 폴더 이름 (없으면 가장 최근)")
    rs.add_argument("--keys", help="키만 다른 백업에서 가져올 때 그 폴더 이름 (부분 복구가 될 수 있음)")
    op = sub.add_parser("restore-open", help="복원한 환경의 권한을 최신 상태에 맞추고 열기")
    op.add_argument("--failed-at", type=datetime.fromisoformat, help="원본이 멈춘 시각 (예: 2026-12-31T14:00+09:00). 없으면 지금")
    op.add_argument("--accounts", help="계정 DB 도 잃었을 때 최신 상태로 쓸 백업 폴더 이름. 없으면 살아 있는 계정 DB 를 쓴다")
    ch = sub.add_parser("changes", help="EAM 에 남은 계정 변경 요청 기록")
    ch.add_argument("--actor")
    ch.add_argument("--limit", type=int, default=20)
    sr = sub.add_parser("set-role", help="역할 바꾸기")
    sr.add_argument("--actor", required=True)
    sr.add_argument("--role", required=True, choices=("MEMBER", "OPERATOR"))
    sr.add_argument("--by", required=True, help="지시한 사람")
    sr.add_argument("--reason", required=True, help="이유. 분실 신고 때문이면 신고 번호도 적는다")
    sub.add_parser("restore-down", help="복원 환경 삭제 (원본은 그대로)")
    sub.add_parser("tokens", help="OpenBao 토큰의 남은 기간과 주인 없는 토큰")
    sub.add_parser("token-rotate", help="새 토큰으로 바꾸고 옛 토큰을 폐기").add_argument("name", choices=TOKENS)
    sub.add_parser("token-prune", help="주인 없는 토큰 폐기")
    args = parser.parse_args()
    os.chdir(ROOT)
    if args.step in ("backup", "backup-accounts", "restore", "restore-open", "restore-down"):
        import backup
        backup.main(args.step, getattr(args, "source", None), getattr(args, "keys", None), getattr(args, "failed_at", None),
                    getattr(args, "accounts", None))
    elif args.step in ("audit-match", "audit-alerts"):
        import audit_check
        audit_check.main(args.step, args.hours)
    elif args.step == "audit":
        print("시각 | 서버 | 사용자 | 작업 | 자료 회사 | 문서 | 결과 | 사유 | 키 캐시 | 예외 허가 | 요청 번호")
        rows = audit(args.actor, args.doc, args.tenant, args.request, args.failed, args.hours, args.limit)
        print("\n".join(" | ".join(r) for r in rows) or "기록 없음")
    elif args.step == "grants":
        list_grants()
    elif args.step == "grant":
        try:
            log(f"허가 발급: {grant_access(args.actor, args.tenant, args.reason, args.by, args.hours, args.doc, args.type, args.all)}")
        except ValueError as e:
            raise SystemExit(f"[lab] {e}")
    elif args.step == "changes":
        list_changes(args.actor, args.limit)
    elif args.step == "set-role":
        done = eam_change("SET_ROLE", args.actor, args.by, role=args.role, reason=args.reason)
        if done["result"] != "ALLOW":
            raise SystemExit(f"[lab] 역할을 바꾸지 않음: {done['reason_code']}")
        log("역할 변경 완료")
    elif args.step == "recoveries":
        list_recoveries()
    elif args.step == "disable":
        log("비활성화 완료. 다음 요청부터 거부" if disable_account(args.actor) else "이미 비활성 계정")
    elif args.step == "notify":
        log("알림 보냄 {}건, 남음 {}건".format(*send_notices(args.to)))
    elif args.step == "revoke":
        log("회수 완료" if revoke_access(args.id) else "회수할 허가가 없습니다 (없거나 이미 회수됨)")
    elif args.step == "tokens":
        list_tokens()
    elif args.step == "token-rotate":
        try:
            rotate_token(args.name)
        except RuntimeError as e:
            raise SystemExit(f"[lab] {e}")
        log(f"{args.name} 토큰 교체 완료. 옛 토큰은 폐기")
    elif args.step == "token-prune":
        log(f"주인 없는 토큰 {prune_tokens()}개 폐기")
    elif args.step == "keys":
        list_keys()
    elif args.step == "rotate-kek":
        log(f"KEK 최신 버전: v{rotate_kek(args.tenant)}")
    elif args.step == "rewrap":
        log(f"데이터 키 {rewrap(args.tenant)}개를 다시 잠금")
    elif args.step == "switch-dek":
        old, docs = switch_dek(args.tenant)
        log(f"옛 키 은퇴: {old} (이 키를 쓰는 문서 {docs}건). 새 키는 다음 저장 때 만들어짐")
    elif args.step == "reencrypt":
        r = reencrypt(args.tenant, args.limit)
        log(f"다시 암호화 {r['converted']}건, 실패 {r['failed']}건, 남은 옛 키 문서 {r['remaining']}건")
    elif args.step == "block":
        log("차단 완료. 다음 요청부터 거부" if block_tenant(args.tenant, args.reason) else "이미 차단 중")
    elif args.step == "unblock":
        log("차단 해제" if unblock_tenant(args.tenant) else "차단 중이 아님")
    else:
        STEPS[args.step]()
    warn_expiring()


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
