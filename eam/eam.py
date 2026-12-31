"""계정 서비스 (EAM). 계정의 원본을 고치고, 요청을 기록하고, 업무 DB 의 사본에 쓴다 (DESIGN.md 23절).

순서: ① 요청을 확인해 원본과 기록을 한 트랜잭션으로 저장 → ② 사본에 쓰고 반영한 시각을 남김.
②에 실패하면 "반영 안 됨"으로 답하고, 기록에 남은 것을 보고 될 때까지 다시 쓴다.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool, PoolTimeout
from pydantic import BaseModel, ConfigDict, Field

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("eam")

RETRY_SECONDS = 2
DB_ERRORS = (psycopg.Error, PoolTimeout)
APP_KINDS = {"REPORT_LOST", "REOPEN", "SUSPEND", "RELEASE"}             # 사용자의 요청을 앱이 전달한다
TENANT_KINDS = {"BLOCK", "UNBLOCK"}                                       # 회사 긴급 차단. 계정이 아니라 회사를 바꾼다
ADMIN_KINDS = {"CREATE", "SET_ROLE", "DISABLE", "ACTIVATE", "GRANT", "REVOKE"} | TENANT_KINDS  # lab.py (인사 시스템, 보안 담당자의 대역)


def pool(prefix: str, lock_ms: int) -> ConnectionPool:
    env = {k: os.environ[f"{prefix}_{k.upper()}"] for k in ("host", "dbname", "user", "password")}
    return ConnectionPool(kwargs=env | {"connect_timeout": 2, "row_factory": dict_row,
                                        "options": f"-c lock_timeout={lock_ms} -c statement_timeout=5000"},
                          min_size=1, max_size=8, timeout=3, open=False, check=ConnectionPool.check_connection)


master = pool("EAM_DB", 3000)    # 원본
copy = pool("EAM_COPY", 3000)    # 업무 DB. 사본 표만 고칠 수 있는 계정이다
CALLERS = {name: os.environ[f"EAM_{name.upper()}_KEY_SHA256"] for name in ("app", "admin")}


# ---------------------------------------------------------------- 요청

class Grant(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_tenant_id: str = Field(max_length=64)
    resource_type: str = Field(max_length=32)
    doc_no: str | None = Field(None, max_length=64)  # 없으면 전체 허가
    hours: float = Field(gt=0, le=24 * 30)


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    change_key: str = Field(min_length=1, max_length=100)
    kind: Literal["REPORT_LOST", "REOPEN", "SUSPEND", "RELEASE", "CREATE", "SET_ROLE", "DISABLE", "ACTIVATE", "GRANT", "REVOKE",
                  "BLOCK", "UNBLOCK"]
    actor_id: str | None = Field(None, min_length=1, max_length=64)  # 바꿀 계정. 회사 차단이면 없다
    requested_by: str = Field(min_length=1, max_length=64)  # 요청한 사람
    request_id: UUID | None = None
    reason: str | None = Field(None, max_length=200)
    epoch: int | None = None         # 앱이 보고 있던 세대 번호. 원본과 다르면 옛 정보로 보낸 요청이다
    tenant_id: str | None = Field(None, max_length=64)     # 새 계정의 회사, 또는 차단할 회사
    role: Literal["MEMBER", "OPERATOR"] | None = None
    grant: Grant | None = None
    grant_id: UUID | None = None


class Denied(Exception):
    """규칙에 맞지 않는 요청. 거부도 기록에 남긴다."""


def decide(c: Change, caller: str, target: dict | None, requester: dict | None) -> dict:
    """요청대로 바꾼 뒤의 계정. 안 되는 요청이면 Denied. DB 를 고치지 않는다."""
    if c.kind not in (APP_KINDS if caller == "app" else ADMIN_KINDS):
        raise Denied("KIND_NOT_ALLOWED")
    if c.kind in TENANT_KINDS:
        return {"blocked": c.kind == "BLOCK"}  # 지금 할 수 있는지는 원본을 고치면서 확인한다 (store)
    if not c.actor_id:
        raise Denied("INVALID_REQUEST")
    if c.kind == "CREATE":
        if target:
            raise Denied("ALREADY_EXISTS")
        if not (c.tenant_id and c.role):
            raise Denied("INVALID_REQUEST")
        return {"actor_id": c.actor_id, "tenant_id": c.tenant_id, "role": c.role, "status": "ACTIVE", "epoch": 1}
    if c.kind in ("SUSPEND", "RELEASE"):
        if not requester or requester["role"] != "OPERATOR" or requester["status"] != "ACTIVE":
            raise Denied("NOT_OPERATOR")
        if not target or target["tenant_id"] != requester["tenant_id"]:  # 다른 회사의 계정이 있는지 알려 주지 않는다
            raise Denied("ACCOUNT_NOT_FOUND")
        if c.requested_by == c.actor_id:
            raise Denied("SELF_NOT_ALLOWED")
    if not target:
        raise Denied("ACCOUNT_NOT_FOUND")
    if c.kind == "SET_ROLE" and not (c.reason and c.reason.strip()):  # 운영자는 남의 계정을 열 수 있으므로 왜 지정했는지 남긴다
        raise Denied("REASON_REQUIRED")
    if c.kind in ("REPORT_LOST", "REOPEN"):
        if c.requested_by != c.actor_id:
            raise Denied("NOT_OWNER")
        if c.epoch != target["epoch"]:
            raise Denied("STALE_STATE")

    status, epoch = target["status"], target["epoch"]
    match c.kind:
        case "REPORT_LOST" if status in ("ACTIVE", "SUSPENDED"):
            return target | {"status": "RECOVERING", "epoch": epoch + 1}
        case "REOPEN" if status == "RECOVERING":
            return target | {"status": "ACTIVE"}
        case "SUSPEND" if status == "ACTIVE":
            return target | {"status": "SUSPENDED", "epoch": epoch + 1}
        case "RELEASE" if status == "SUSPENDED":  # 세대 번호는 내리지 않으므로 정지 전의 세션은 살아나지 않는다
            return target | {"status": "ACTIVE"}
        case "DISABLE" if status != "DISABLED":
            return target | {"status": "DISABLED", "epoch": epoch + 1}
        case "ACTIVATE" if status != "ACTIVE":
            return target | {"status": "ACTIVE"}
        case "SET_ROLE" if c.role and c.role != target["role"]:
            return target | {"role": c.role}
        case "GRANT" if c.grant:
            return target
        case "REVOKE" if c.grant_id:
            return target
    raise Denied("WRONG_STATE")


def handle(c: Change, caller: str) -> dict:
    """원본과 기록을 한 트랜잭션으로 저장한 다음 사본에 쓴다."""
    with master.connection() as db:
        # 순서를 정해 잠가야 서로를 정지하는 두 요청이 맞물려 멈추지 않는다
        rows = {r["actor_id"]: r for r in db.execute(
            "SELECT actor_id, tenant_id, role, status, epoch FROM account WHERE actor_id = ANY(%s) ORDER BY actor_id FOR UPDATE",
            ([c.actor_id, c.requested_by],))}
        target = rows.get(c.actor_id)
        done = db.execute("SELECT change_id, kind, actor_id, tenant_id, grant_id, applied_at FROM change_log WHERE change_key = %s AND result = 'ALLOW'",
                          (c.change_key,)).fetchone()
        after = grant_id = reason_code = None
        tenant = c.tenant_id if c.kind in TENANT_KINDS else None
        if done and (done["kind"], done["actor_id"], done["tenant_id"]) == (c.kind, c.actor_id, tenant):
            change_id, grant_id, applied = done["change_id"], done["grant_id"], done["applied_at"] is not None
        else:
            try:
                if done:
                    raise Denied("KEY_REUSED")
                after = decide(c, caller, target, rows.get(c.requested_by))
                with db.transaction():
                    grant_id = store(db, c, target, after)
            except Denied as e:
                after, reason_code = None, str(e)
            except psycopg.IntegrityError as e:  # 스스로 허가, 너무 긴 허가, 회사나 계정이 이미 있음 등은 DB 의 규칙이 막는다
                after, reason_code = None, f"INVALID:{e.diag.constraint_name}"
            change_id = db.execute(
                "INSERT INTO change_log (change_key, request_id, caller, requested_by, kind, actor_id, tenant_id, grant_id, reason, before, after, result, reason_code) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING change_id",
                (c.change_key, c.request_id, caller, c.requested_by, c.kind, c.actor_id, tenant, grant_id, c.reason, target and Jsonb(target),
                 after and Jsonb(after), "DENY" if reason_code else "ALLOW", reason_code)).fetchone()["change_id"]
            applied = False
    if not reason_code and not applied:
        applied = apply(change_id, c.actor_id, tenant, grant_id)
    log.info(json.dumps({"change_id": str(change_id), "request_id": str(c.request_id), "caller": caller, "kind": c.kind, "actor_id": c.actor_id, "tenant_id": tenant,
                         "requested_by": c.requested_by, "reason_code": reason_code, "applied": applied}))
    return {"result": "DENY" if reason_code else "ALLOW", "reason_code": reason_code, "applied": applied,
            "change_id": str(change_id), "grant_id": grant_id and str(grant_id)}


def store(db: psycopg.Connection, c: Change, before: dict | None, after: dict) -> UUID | None:
    if c.kind in TENANT_KINDS:
        known = db.execute("SELECT 1 FROM account WHERE tenant_id = %s LIMIT 1", (c.tenant_id,)).fetchone()
        if not known:
            raise Denied("TENANT_NOT_FOUND")
        changed = (db.execute("INSERT INTO tenant_block (tenant_id, reason) VALUES (%s, %s) ON CONFLICT DO NOTHING", (c.tenant_id, c.reason or ""))
                   if c.kind == "BLOCK" else db.execute("DELETE FROM tenant_block WHERE tenant_id = %s", (c.tenant_id,))).rowcount
        if not changed:
            raise Denied("WRONG_STATE")
        return None
    if c.kind == "GRANT":
        grant_id = uuid4()
        db.execute("INSERT INTO access_grant (grant_id, actor_id, target_tenant_id, action, resource_type, scope, doc_no, reason, granted_by, "
                   "auth_epoch, expires_at) VALUES (%s, %s, %s, 'READ', %s, %s, %s, %s, %s, %s, now() + make_interval(secs => %s))",
                   (grant_id, c.actor_id, c.grant.target_tenant_id, c.grant.resource_type, "ONE" if c.grant.doc_no else "ALL",
                    c.grant.doc_no, c.reason or "", c.requested_by, after["epoch"], c.grant.hours * 3600))
        return grant_id
    if c.kind == "REVOKE":
        if not db.execute("UPDATE access_grant SET revoked_at = now() WHERE grant_id = %s AND actor_id = %s AND revoked_at IS NULL",
                          (c.grant_id, c.actor_id)).rowcount:
            raise Denied("GRANT_NOT_FOUND")
        return c.grant_id
    db.execute("INSERT INTO account (actor_id, tenant_id, role, status, epoch) VALUES (%(actor_id)s, %(tenant_id)s, %(role)s, %(status)s, %(epoch)s) "
               "ON CONFLICT (actor_id) DO UPDATE SET role = EXCLUDED.role, status = EXCLUDED.status, epoch = EXCLUDED.epoch, changed_at = now()"
               if before else
               "INSERT INTO account (actor_id, tenant_id, role, status, epoch) VALUES (%(actor_id)s, %(tenant_id)s, %(role)s, %(status)s, %(epoch)s)", after)
    return None


# ---------------------------------------------------------------- 사본에 쓰기

def apply(change_id: UUID, actor_id: str | None, tenant_id: str | None, grant_id: UUID | None) -> bool:
    """원본의 지금 값을 사본에 쓴다. 요청 내용이 아니라 지금 값을 쓰므로, 늦게 다시 써도 옛 상태로 돌아가지 않는다."""
    try:
        with copy.connection() as db:
            # 앱은 로그인을 확정하는 동안 같은 이름의 공유 잠금을 잡는다. 그 로그인이 끝난 뒤에 쓰고, 그다음 로그인은 새 상태를 본다
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"tenant:{tenant_id}" if tenant_id else f"account:{actor_id}",))
            with master.connection() as origin:
                account = origin.execute("SELECT actor_id, tenant_id, role, status, epoch, changed_at FROM account WHERE actor_id = %s", (actor_id,)).fetchone()
                block = tenant_id and origin.execute("SELECT blocked_at, reason FROM tenant_block WHERE tenant_id = %s", (tenant_id,)).fetchone()
                grant = grant_id and origin.execute("SELECT * FROM access_grant WHERE grant_id = %s", (grant_id,)).fetchone()
            if tenant_id:
                block = block or {"blocked_at": None, "reason": None}
                db.execute("UPDATE tenant SET blocked_at = %s, blocked_reason = %s WHERE tenant_id = %s", (block["blocked_at"], block["reason"], tenant_id))
            elif grant:
                columns = list(grant)
                db.execute(f"INSERT INTO access_grant ({', '.join(columns)}) VALUES ({', '.join(f'%({c})s' for c in columns)}) "
                           "ON CONFLICT (grant_id) DO UPDATE SET revoked_at = EXCLUDED.revoked_at", grant)
            else:
                db.execute("INSERT INTO account_auth (actor_id, status, epoch, changed_at) VALUES (%(actor_id)s, %(status)s, %(epoch)s, %(changed_at)s) "
                           "ON CONFLICT (actor_id) DO UPDATE SET status = EXCLUDED.status, epoch = EXCLUDED.epoch, changed_at = EXCLUDED.changed_at", account)
                db.execute("UPDATE app_user SET role = %(role)s WHERE actor_id = %(actor_id)s AND role <> %(role)s", account)
        with master.connection() as origin:
            origin.execute("UPDATE change_log SET applied_at = now() WHERE change_id = %s AND applied_at IS NULL", (change_id,))
        return True
    except DB_ERRORS as e:
        log.error("NOT applied to the copy: change_id=%s cause=%s", change_id, type(e).__name__)
        return False


def retry_forever(stop: threading.Event) -> None:
    while not stop.wait(RETRY_SECONDS):
        try:
            with master.connection() as db:
                waiting = db.execute("SELECT change_id, actor_id, tenant_id, grant_id FROM change_log WHERE result = 'ALLOW' AND applied_at IS NULL "
                                     "AND at < now() - interval '1 second' ORDER BY at LIMIT 100").fetchall()
            for w in waiting:
                if apply(w["change_id"], w["actor_id"], w["tenant_id"], w["grant_id"]):
                    log.info("applied later: change_id=%s", w["change_id"])
        except DB_ERRORS as e:
            log.error("cannot read pending changes: %s", type(e).__name__)


# ---------------------------------------------------------------- HTTP

@asynccontextmanager
async def lifespan(_: FastAPI):
    stop = threading.Event()
    master.open(wait=False)  # DB 가 아직 없어도 뜬다. 요청은 503 이 된다
    copy.open(wait=False)
    worker = threading.Thread(target=retry_forever, args=(stop,), daemon=True)
    worker.start()
    yield
    stop.set()
    worker.join(10)
    copy.close()
    master.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


def caller_of(x_eam_key: Annotated[str, Header()] = "") -> str:
    digest = hashlib.sha256(x_eam_key.encode()).hexdigest()
    found = [name for name, expected in CALLERS.items() if hmac.compare_digest(digest, expected)]
    if not found:
        raise HTTPException(401, "UNTRUSTED_CALLER")
    return found[0]


@app.get("/health")
def health() -> dict:
    return {"status": "UP"}


@app.post("/changes")
def change(body: Change, caller: Annotated[str, Depends(caller_of)]) -> dict:
    """처리했으면 거부여도 200 이고 result 가 DENY 다. applied 가 false 면 아직 사본에 쓰지 못했다."""
    try:
        return handle(body, caller)
    except DB_ERRORS as e:
        log.error("change not saved: kind=%s cause=%s", body.kind, type(e).__name__)
        raise HTTPException(503, "EAM_DB_UNAVAILABLE") from None


@app.exception_handler(HTTPException)
def refused(_, e: HTTPException) -> JSONResponse:
    return JSONResponse({"reason_code": e.detail}, e.status_code)


@app.exception_handler(RequestValidationError)
def invalid(_, e: RequestValidationError) -> JSONResponse:
    """기본 응답은 받은 값을 그대로 되돌려 준다. 어느 칸이 틀렸는지만 알려 준다."""
    return JSONResponse({"reason_code": "INVALID_REQUEST", "fields": [".".join(map(str, x["loc"][1:])) for x in e.errors()]}, 400)
