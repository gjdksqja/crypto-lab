"""TOK-03, G01~G05 — 예전 백업을 복원해도 그사이 끊은 권한이 되살아나지 않은 상태로만 다시 열리는가 (기대 결과는 TESTS.md).

실행: .venv\\Scripts\\python -m pytest tests/test_g01.py -v   (순서가 있는 시험이라 파일 전체를 함께 실행한다)
S0 에 백업하고, S1 에 원본에서 권한을 끊고, S0 를 격리된 환경에 복원한다. 원본에서 바꾼 것은 끝나면 되돌린다.
"""

from __future__ import annotations

import base64
import json
import shutil
import time
import urllib.error
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import backup
import idp
import lab
from conftest import RUN_ID, open_without_cleanup
from idp import audit_rows, call, confirm, enroll, enter, fresh_code, id_token, identify, login, now_step, reset_account, secret_of, totp
from test_c01 import answer, approve, report, ticket
from test_e01 import as_app

OLD_POLICY = "lab-g-old"  # 백업 뒤에 지우는 정책
OK = (200, None)
DOC_A, DOC_B, DOC_C = (f"G-{RUN_ID}-{x}" for x in "abc")
TEXT = {d: f"G 가상 본문 {d[-1]}" for d in (DOC_A, DOC_B, DOC_C)}
SETTINGS = "/api/settings"


def by_doc(doc: str, tenant: str | None = None) -> str:
    return f"/api/tenants/{tenant}/records/by-doc-no/{doc}" if tenant else f"/api/records/by-doc-no/{doc}"


def restored(method: str, path: str, body: dict | None = None, cookie: str | None = None, tenant: str = "tenant-a"):
    """복원한 앱에 중계 서버의 키로 보낸다. 복원 환경에는 중계 서버를 띄우지 않는다."""
    headers = {"X-Lab-Tenant": tenant, "X-Lab-Relay-Key": lab.read_env(lab.RELAY_ENV)["LAB_RELAY_KEY"]}
    return call(method, path, body, cookie=cookie, headers=headers, base=backup.RESTORE_APP)


def with_key(actor: str, path: str, base: str = backup.RESTORE_APP):
    return call("GET", path, headers={"Authorization": f"Bearer {lab.api_keys()[actor]['api_key']}"}, base=base)


def identified(actor: str) -> str:
    """복원한 앱의 1단계. 대기표를 돌려준다."""
    return restored("POST", "/auth/login", {"id_token": id_token(actor)}).body["ticket"]


def otp(by_ticket: str, code: str):
    return restored("POST", "/auth/otp", {"ticket": by_ticket, "code": code})


def restored_audit(*request_ids: str) -> list[dict]:
    out = lab.psql("SELECT row_to_json(e) FROM audit_event e "
                   f"WHERE request_id IN ({', '.join(map(lab.quote, request_ids))});", backup.RESTORE, user="lab_audit")
    return [json.loads(line) for line in out.splitlines()]


def wait_step(after: int) -> int:
    """after 보다 뒤의 30초 구간이 될 때까지 기다린다. 숫자는 한 구간에 한 번만 쓸 수 있다."""
    while now_step() <= after:
        time.sleep(0.5)
    return now_step()


def token_use(name: str, token: str, addr: str) -> int:
    """토큰으로 그 토큰이 하던 일을 해 본다. app 은 틀린 암호문을 보내므로 권한이 있으면 400, 없으면 403."""
    if name == "backup":
        try:
            backup.bao_bytes("GET", f"{addr}/v1/sys/storage/raft/snapshot", token)
            return 200
        except urllib.error.HTTPError as e:
            return e.code
    method, path, body = {"app": ("POST", "transit/decrypt/tenant-a-kek", {"ciphertext": "vault:v1:AAAA"}),
                          "kms-admin": ("GET", "transit/keys/tenant-a-kek", None), "root": ("GET", "sys/mounts", None)}[name]
    return lab.http(method, f"{addr}/v1/{path}", body, token=token)[0]


def suspend(actor: str, kind: str = "SUSPEND") -> str:
    """원본에서 oscar 가 정지하거나 푼다. 앱의 키로 EAM 에 바로 보낸다."""
    return as_app(kind=kind, actor_id=actor, requested_by="oscar", reason="G 시험", change_key=f"g-{kind}-{uuid.uuid4()}")[1]["result"]


def sweep_original() -> None:
    """원본을 시험 전으로 되돌린다. 앞선 실행이 중간에 멈췄어도 부를 수 있다."""
    for actor in ("olga", "oscar", "alice", "amy"):
        reset_account(actor)
    lab.eam_change("SET_ROLE", "bob", "tests", role="MEMBER", reason="G 시험")
    lab.unblock_tenant("tenant-c")
    lab.http("DELETE", f"{lab.BAO_ADDR}/v1/sys/policies/acl/{OLD_POLICY}", token=lab.root_token())


@pytest.fixture(scope="module")
def g(tmp_path_factory):
    """S0 → 백업 → S1 → 복원. 되살아난 토큰은 정리하기 직전과 직후에 써 본다."""
    s = SimpleNamespace(hidden=[], tokens={})
    extra: dict[str, str] = {}
    backup.restore_down()
    sweep_original()
    try:
        # ---- S0: 모두 통하는 상태
        for actor, doc in (("alice", DOC_A), ("bob", DOC_B), ("carol", DOC_C)):
            assert lab.create_record(actor, TEXT[doc], doc_no=doc)[0] == 201
        s.cookies = {a: login(id_token(a)).cookie for a in ("olga", "oscar", "alice", "amy")}
        s.phones = {a: idp._phones[a] for a in s.cookies}
        s.grant = lab.grant_access("alice", "tenant-b", "G01 시험", "manager", doc_no=DOC_B)
        lab.eam_change("SET_ROLE", "bob", "tests", role="OPERATOR", reason="G 시험")
        root = lab.root_token()
        lab.http("PUT", f"{lab.BAO_ADDR}/v1/sys/policies/acl/{OLD_POLICY}",
                 {"policy": 'path "transit/keys/*" { capabilities = ["read"] }'}, token=root)
        for name in lab.TOKENS:
            extra[name] = lab.issue_token(name)["token"]
        s.s0 = original_access(s)
        s.source = backup.backup(tmp_path_factory.mktemp("s0"))

        # ---- S1: 원본에서 끊는다
        boss, t = s.cookies["oscar"], ticket("olga")
        reported = report("olga", t)
        s.recovery = reported.body["recovery_id"]
        approved = approve(s.recovery, boss)
        t = ticket("olga")  # 신고하면 그 전의 대기표는 쓸 수 없다
        code = lab.issue_enroll_code("olga")
        s.new_phone = secret_of(enroll(t, code))
        confirmed = confirm(t, totp(s.new_phone))
        s.original_chain = [e for r in (reported, approved, confirmed) for e in audit_rows(r.request_id) if e["target_id"] == s.recovery]
        assert (reported.status, approved.status, confirmed.status) == (201, 204, 204)
        assert call("POST", "/route-T1/auth/logout", cookie=s.cookies["alice"]).status == 204
        assert lab.disable_account("amy") and lab.revoke_access(s.grant) and lab.block_tenant("tenant-c", "G01 시험")
        lab.eam_change("SET_ROLE", "bob", "tests", role="MEMBER", reason="G 시험")
        # 정지됐다가 풀린 사람: 세대 번호는 올랐지만 휴대폰은 그대로다. 복원한 뒤에도 쓰던 휴대폰으로 들어와야 한다
        assert [suspend("alice", kind) for kind in ("SUSPEND", "RELEASE")] == ["ALLOW"] * 2
        lab.http("DELETE", f"{lab.BAO_ADDR}/v1/sys/policies/acl/{OLD_POLICY}", token=root)
        for token in extra.values():
            lab.revoke_token(token)
        s.s1 = original_access(s)
        s.reported_request = reported.request_id
        s.hidden += [t, code, *(base64.b32encode(p).decode() for p in (*s.phones.values(), s.new_phone)),
                     *(c.split("=", 1)[1] for c in s.cookies.values()), *extra.values(), root]
        s.original = (backup.db_state(), backup.kek_versions())

        # ---- 복원. 정리하는 함수를 감싸서 앞뒤로 토큰을 써 본다
        clean, probed = backup.clean_tokens, {**extra, "root": root}

        def probe() -> dict[str, int]:
            return {name: token_use(name, token, backup.RESTORE_BAO) for name, token in probed.items()}

        def cleaned() -> dict[str, int]:
            s.tokens["before"] = probe()
            done = clean()
            s.tokens["after"] = probe()
            return done

        backup.clean_tokens = cleaned
        try:
            s.done = backup.restore(s.source)
        finally:
            backup.clean_tokens = clean
        s.tokens["original"] = {name: token_use(name, token, lab.BAO_ADDR) for name, token in {
            "app": lab.app_token(), "kms-admin": lab.admin_token(), "backup": lab.backup_token(), "root": root}.items()}
        yield s
    finally:
        backup.restore_down()
        sweep_original()
        for token in extra.values():  # 중간에 실패해도 주인 없는 토큰을 남기지 않는다. 이미 폐기한 것은 그대로다
            lab.revoke_token(token)


def original_access(s) -> dict[str, tuple]:
    """권한을 끊기 전후로 원본에서 같은 요청."""
    return {
        "olga 의 세션": answer(call("GET", f"/route-T1{SETTINGS}", cookie=s.cookies["olga"])),
        "alice 의 세션": answer(call("GET", f"/route-T1{by_doc(DOC_A)}", cookie=s.cookies["alice"])),
        "amy 의 세션": answer(call("GET", f"/route-T1{by_doc(DOC_A)}", cookie=s.cookies["amy"])),
        "alice 의 예외 허가": answer(with_key("alice", by_doc(DOC_B, "tenant-b"), lab.APP_A)),
        "bob 의 운영자 역할": answer(with_key("bob", SETTINGS, lab.APP_A)),
        "회사 C 의 문서": answer(with_key("carol", by_doc(DOC_C), lab.APP_A)),
    }


def restored_access(s) -> dict[str, tuple]:
    """같은 요청을 복원한 앱에 보낸다."""
    return {
        "olga 의 세션": answer(restored("GET", SETTINGS, cookie=s.cookies["olga"])),
        "alice 의 세션": answer(restored("GET", by_doc(DOC_A), cookie=s.cookies["alice"])),
        "amy 의 세션": answer(restored("GET", by_doc(DOC_A), cookie=s.cookies["amy"])),
        "alice 의 예외 허가": answer(with_key("alice", by_doc(DOC_B, "tenant-b"))),
        "bob 의 운영자 역할": answer(with_key("bob", SETTINGS)),
        "회사 C 의 문서": answer(with_key("carol", by_doc(DOC_C))),
        "amy 의 API 키": answer(with_key("amy", by_doc(DOC_A))),
    }


@pytest.mark.scenario("TOK-03", "백업 뒤에 폐기한 토큰은 복원하면 되살아나고, 정리하면 모두 끊긴다")
def test_tok03_revived_tokens(evidence, g):
    evidence.step("원본에서 폐기한 뒤 복원한 OpenBao 에서 사용", status_before_cleanup=g.tokens["before"],
                  status_after_cleanup=g.tokens["after"], **g.done["tokens"])
    evidence.step("원본의 토큰", status=g.tokens["original"])
    works = {"app": 400, "kms-admin": 200, "backup": 200, "root": 200}
    assert g.tokens["before"] == works and g.tokens["after"] == dict.fromkeys(works, 403)
    assert g.done["tokens"]["policies_removed"] == 1 and g.tokens["original"] == works


@pytest.mark.scenario("G02", "복원한 직후에는 아무도 들어올 수 없고, 확인과 최신 상태 없이는 열 수 없다")
def test_g02_hold(evidence, g, tmp_path):
    requests = {
        "본인확인": restored("POST", "/auth/login", {"id_token": id_token("alice")}),
        "분실 신고": restored("POST", "/auth/recovery", {"ticket": "x"}),
        "옛 세션으로 조회": restored("GET", by_doc(DOC_A), cookie=g.cookies["alice"]),
        "옛 세션으로 저장": restored("POST", "/api/records", {"field_name": "contact", "value": "막혀야 함"}, cookie=g.cookies["alice"]),
        "운영자의 신고 목록": restored("GET", "/api/recoveries", cookie=g.cookies["oscar"]),
        "API 키로 조회": with_key("alice", by_doc(DOC_A)),
        "신원 없음": call("GET", by_doc(DOC_A), base=backup.RESTORE_APP),
    }
    logged = [(e["reason_code"], e["result"]) for e in restored_audit(*(r.request_id for r in requests.values()))]
    evidence.step("복원 직후", results={k: answer(r) for k, r in requests.items()}, audited=len(logged))
    assert {answer(r) for r in requests.values()} == {(503, "SERVICE_HOLD")}
    assert logged == [("SERVICE_HOLD", "ERROR")] * len(requests)

    def refused(**kwargs) -> str:
        with pytest.raises(RuntimeError) as e:
            backup.open_restored(**kwargs)
        return str(e.value)

    unverified = refused()
    g.result = backup.compare(g.done["manifest"])  # 결과의 확인은 G01 에서 한다
    now = datetime.now(timezone.utc)
    fresh = backup.backup_accounts(tmp_path)

    def broken(name: str, change) -> Path:
        path = tmp_path / name
        shutil.copytree(fresh, path)
        change(path)
        return path

    def dated(when: datetime):
        def change(path: Path) -> None:
            manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
            (path / "manifest.json").write_text(json.dumps(manifest | {"created_at": when.isoformat()}), encoding="utf-8")
        return change

    lab.compose("stop", "eam-db", capture=True)  # 원본의 계정 DB 까지 멈춘 상황
    try:
        gone = refused()
    finally:
        lab.compose("start", "eam-db", capture=True)
        lab.compose("up", "-d", "--wait", "eam-db", capture=True)
    made = datetime.fromisoformat(g.done["manifest"]["created_at"])
    cases = {
        "문서 확인 전": unverified,
        "계정 DB 에 접속할 수 없음": gone,
        "내용이 바뀐 계정 백업": refused(accounts=broken("bad", lambda p: (p / backup.EAM_FILE).write_bytes(b"x"))),
        "계정 DB 가 없는 백업": refused(accounts=broken("none", lambda p: (p / "manifest.json").write_text(json.dumps({"format": 1, "files": {}})))),
        "장애보다 11분 오래된 계정 백업": refused(accounts=fresh, failed_at=now + timedelta(minutes=11)),
        "업무 백업보다 오래된 계정 백업": refused(accounts=broken("older", dated(made - timedelta(seconds=1))), failed_at=made),
        "미래의 계정 백업": refused(accounts=broken("future", dated(now + timedelta(hours=1)))),
    }
    still = answer(with_key("alice", by_doc(DOC_A)))
    evidence.step("열기 거부", reasons=cases, still=still)
    assert "확인 전" in cases["문서 확인 전"] and "접속할 수 없습니다" in cases["계정 DB 에 접속할 수 없음"]
    assert "목록과 다릅니다" in cases["내용이 바뀐 계정 백업"] and "없습니다" in cases["계정 DB 가 없는 백업"]
    assert all("시각이 맞지 않습니다" in cases[k] for k in ("장애보다 11분 오래된 계정 백업", "업무 백업보다 오래된 계정 백업", "미래의 계정 백업"))
    assert still == (503, "SERVICE_HOLD")


@pytest.mark.scenario("G01", "백업한 때의 문서는 모두 원본과 같고, 필요한 키가 모두 있다")
def test_g01_documents(evidence, g):
    r = g.result
    evidence.step("원본과 비교", verdict=backup.verdict(r), **r)
    evidence.step("OTP 키", needed=g.done["manifest"]["needed_kek_versions"][lab.OTP_KEK], restored=lab.kek_version(lab.OTP_KEK, backup.RESTORE_BAO))
    assert backup.verdict(r) == "past" and r["tables_match_manifest"] and not r["missing_kek"] and not r["kek_rotated_since"]
    assert r["documents_differ"] == 0 and r["documents_only_in_restored"] == 0 and r["documents_without_key"] == 0
    assert r["documents_blocked_same_ciphertext"] > 0
    # 양쪽에서 똑같이 안 풀리는 것은 앞선 변조 시험(T1)이 일부러 망가뜨린 문서다 (번호를 증거와 맞춰 본 결과는 TESTS.md)
    assert set(r["unreadable_in_both"]) <= {"(500, 'DECRYPT_FAILED') -> (500, 'DECRYPT_FAILED')"}
    assert r["readable"] + sum(r["unreadable_in_both"].values()) == r["documents"] and r["fixed_documents_correct"] == r["fixed_documents"]
    assert r["access_reopened"] == [f"grant {g.grant}", "tenant tenant-c"]


@pytest.mark.scenario("G03", "정리하고 열면 백업 뒤에 끊은 권한은 하나도 통하지 않는다")
def test_g03_reconcile(evidence, g):
    evidence.step("원본", before_backup=g.s0, after_revocation=g.s1)
    assert set(g.s0.values()) == {OK} and OK not in g.s1.values()

    # 대조: 정리하지 않고 열면 되살아난다. 뒤의 거부가 만료 때문이 아니라 정리 때문이라고 말할 수 있어야 한다
    spent = id_token("alice")
    assert identify(spent).status == 200  # 백업 뒤에 원본에서 썼다
    open_without_cleanup()
    revived = restored_access(g) | {"olga 의 옛 휴대폰": answer(otp(identified("olga"), totp(g.phones["olga"]))),
                                    "원본에서 쓴 본인확인 결과": answer(restored("POST", "/auth/login", {"id_token": spent}))}
    lab.psql("UPDATE service_state SET hold = true;", backup.RESTORE)
    evidence.step("대조: 정리하지 않고 억지로 연 상태", results=revived)
    assert set(revived.values()) == {OK}

    # 여는 순간 직전에 원본에서 쓴 것들
    spent, code, used_step = id_token("alice"), fresh_code("alice"), now_step()
    entered = enter(identify(spent).body["ticket"], code)
    assert entered.status == 200
    started = time.monotonic()
    g.opened = backup.open_restored()
    g.open_step = now_step()
    evidence.step("정리하고 열기", seconds=round(time.monotonic() - started, 1), **g.opened)
    assert g.opened["accounts"] == dict.fromkeys(lab.USERS, "ACTIVE") | {"olga": "RECOVERING", "amy": "DISABLED"}
    assert list(g.opened["recoveries"]) == ["olga"] and g.opened["roles_changed"] == 1 and g.opened["accounts_not_in_backup"] == []
    assert "alice" in g.opened["phone_kept"] and "olga" not in g.opened["phone_kept"]  # 둘 다 세대 번호가 올랐지만 이유가 다르다

    time.sleep(1.1)  # 본인확인 결과의 발급 시각은 초 단위라서, 연 시각과 같은 초에 만든 것은 거부된다
    replay = answer(restored("POST", "/auth/login", {"id_token": spent}))
    replayed_code = answer(otp(identified("alice"), code))
    in_window = now_step() - used_step <= 1
    denied = restored_access(g) | {
        "olga 의 옛 휴대폰": answer(otp(identified("olga"), totp(g.phones["olga"]))),
        "olga 의 새 휴대폰": answer(otp(identified("olga"), totp(g.new_phone))),
        "amy 의 로그인": answer(restored("POST", "/auth/login", {"id_token": id_token("amy")})),
        "원본에서 쓴 본인확인 결과": replay, "원본에서 쓴 OTP 숫자": replayed_code}
    evidence.step("정리하고 연 뒤 같은 요청", results=denied, code_still_in_window=in_window)
    gone, recovering, disabled = (401, "UNAUTHENTICATED"), (403, "ACCOUNT_RECOVERING"), (403, "ACCOUNT_DISABLED")
    assert denied == {
        "olga 의 세션": gone, "alice 의 세션": gone, "amy 의 세션": gone,
        "alice 의 예외 허가": (403, "FORBIDDEN_TENANT"), "bob 의 운영자 역할": (403, "FORBIDDEN_ROLE"),
        "회사 C 의 문서": (403, "TENANT_BLOCKED"), "amy 의 API 키": disabled, "amy 의 로그인": disabled,
        "olga 의 옛 휴대폰": recovering, "olga 의 새 휴대폰": recovering,
        "원본에서 쓴 본인확인 결과": (401, "LOGIN_TOKEN_EXPIRED"), "원본에서 쓴 OTP 숫자": (401, "OTP_USED")}
    assert in_window

    with pytest.raises(RuntimeError, match="이미 열려"):
        backup.open_restored()


@pytest.mark.scenario("G04", "정상 사용자는 쓰던 휴대폰으로 들어오고, 분실한 사람은 승인을 받아 돌아온다")
def test_g04_normal_users(evidence, g):
    step = wait_step(g.open_step)
    boss, alice = (otp(identified(a), totp(idp._phones[a] if a == "alice" else g.phones[a], step)) for a in ("oscar", "alice"))
    listed = restored("GET", "/api/recoveries", cookie=boss.cookie).body
    recovery = g.opened["recoveries"]["olga"]
    g.alice_phone = idp._phones["alice"]
    evidence.step("쓰던 휴대폰으로 로그인", oscar=answer(boss), alice=answer(alice), listed=[[r["actor_id"], r["status"]] for r in listed])
    assert answer(boss) == answer(alice) == OK and [r["recovery_id"] for r in listed] == [recovery]

    own, other = restored("GET", by_doc(DOC_A), cookie=alice.cookie), restored("GET", by_doc(DOC_B, "tenant-b"), cookie=alice.cookie)
    made = restored("POST", "/api/records", {"doc_no": f"{DOC_A}-new", "field_name": "contact", "value": "복구 뒤 저장"}, cookie=alice.cookie)
    again = restored("GET", by_doc(f"{DOC_A}-new"), cookie=alice.cookie)
    evidence.step("alice", own=answer(own), own_text_matches=own.body.get("value") == TEXT[DOC_A], other_company=answer(other),
                  create=answer(made), read_back=again.body.get("value") == "복구 뒤 저장")
    assert answer(own) == OK and own.body["value"] == TEXT[DOC_A] and answer(other) == (403, "FORBIDDEN_TENANT")
    assert made.status == 201 and again.body["value"] == "복구 뒤 저장"

    with pytest.raises(ValueError, match="승인되지 않은"):
        lab.issue_enroll_code("olga", project=backup.RESTORE)
    approved = restored("POST", f"/api/recoveries/{recovery}/approve", {"reason": "가상 본인확인: 사번과 영상 통화"}, cookie=boss.cookie)
    t, code = identified("olga"), lab.issue_enroll_code("olga", project=backup.RESTORE)
    enrolled = restored("POST", "/auth/otp/enroll", {"ticket": t, "enroll_code": code})
    secret, step = secret_of(enrolled), now_step()
    confirmed = restored("POST", "/auth/otp/confirm", {"ticket": t, "code": totp(secret, step)})
    olga = otp(t, totp(secret, step + 1))
    settings = restored("GET", SETTINGS, cookie=olga.cookie).body
    changed = restored("PATCH", SETTINGS, {"version": settings["version"], "changes": {"print_limit": 7}}, cookie=olga.cookie)
    steps = {"승인": answer(approved), "등록": answer(enrolled), "확인": answer(confirmed), "로그인": answer(olga), "설정 변경": answer(changed)}
    evidence.step("olga", results=steps)
    assert list(steps.values()) == [(204, None), OK, (204, None), OK, OK]
    opened_by = lab.psql(f"SELECT kind, result, applied_at IS NOT NULL, request_id FROM change_log WHERE change_key = 'reopen:{recovery}';", backup.RESTORE, service="eam-db")
    evidence.step("복원 환경의 EAM 에 남은 기록 (E05)", reopen=opened_by.split("|")[:3])
    assert opened_by == f"REOPEN|ALLOW|t|{confirmed.request_id}"
    g.returned = SimpleNamespace(approved=approved, confirmed=confirmed, login=olga)
    g.hidden += [t, code, base64.b32encode(secret).decode(), *(r.cookie.split("=", 1)[1] for r in (boss, alice, olga))]


@pytest.mark.scenario("G05", "원본의 신고부터 복원 뒤의 로그인까지 감사 기록이 이어진다")
def test_g05_audit_chain(evidence, g):
    def brief(e: dict) -> list:
        return [e["action"], e["actor_id"], e["result"]]

    eam = [json.loads(x) for x in lab.psql("SELECT row_to_json(c) FROM change_log c WHERE actor_id = 'olga' AND result = 'ALLOW' ORDER BY at DESC LIMIT 4;",
                                           backup.RESTORE, service="eam-db").splitlines()][::-1]
    cleaned = [json.loads(x) for x in lab.psql("SELECT row_to_json(e) FROM audit_event e WHERE action = 'restore.account';",
                                               backup.RESTORE, user="lab_audit").splitlines()]
    olga = [e for e in cleaned if e["target_id"] == "olga"]
    recovery = g.opened["recoveries"]["olga"]
    after = [e for r in (g.returned.approved, g.returned.confirmed) for e in restored_audit(r.request_id) if e["target_id"] == recovery]
    entered = [e for e in restored_audit(g.returned.login.request_id) if e["action"] == "auth.login"]
    evidence.step("원본", chain=[brief(e) for e in g.original_chain])
    evidence.step("계정 DB 의 기록 (원본의 신고 → 정리 → 복원 뒤의 재등록)", kinds=[e["kind"] for e in eam], same_report=eam[0]["request_id"] == g.reported_request)
    evidence.step("정리", accounts=len(cleaned),
                  olga=[{k: e["detail"][k] for k in ("before", "after")} for e in olga])
    evidence.step("복원 뒤", chain=[brief(e) for e in (*after, *entered)])
    assert [e["action"] for e in g.original_chain] == ["recovery.report", "recovery.approve", "auth.otp.confirm"]
    assert [e["kind"] for e in eam] == ["REPORT_LOST", "REOPEN", "RESTORE", "REOPEN"] and eam[0]["request_id"] == g.reported_request
    assert sorted(e["target_id"] for e in cleaned) == sorted(lab.USERS)
    assert len(olga) == 1 and (olga[0]["detail"]["source_request_id"], olga[0]["detail"]["recovery_id"]) == (g.reported_request, recovery)
    assert [e["action"] for e in after] == ["recovery.approve", "auth.otp.confirm"] and [brief(e) for e in entered] == [["auth.login", "olga", "ALLOW"]]

    texts = {
        "복원본 감사 기록": lab.psql("SELECT x::text FROM audit_event x WHERE at > now() - interval '30 minutes';", backup.RESTORE, user="lab_audit"),
        "복원한 앱 로그": lab.compose("logs", "--no-log-prefix", "app-a", project=backup.RESTORE, capture=True).stdout,
        "계정 DB 의 요청 기록": lab.psql("SELECT c::text FROM change_log c;", backup.RESTORE, service="eam-db"),
        "이 시험의 증거": "".join(p.read_text(encoding="utf-8") for p in lab.RESULTS.glob("G0*.json")) + (lab.RESULTS / "TOK-03.json").read_text(encoding="utf-8"),
    }
    hidden = [*g.hidden, *TEXT.values(), *(k["api_key"] for k in lab.api_keys().values())]
    found = {name: sum(v in text for v in hidden) for name, text in texts.items()}
    evidence.step("비밀 값과 원문 검색", searched=len(hidden), found=found, log_has_requests=g.returned.login.request_id in texts["복원한 앱 로그"])
    assert set(found.values()) == {0} and g.returned.login.request_id in texts["복원한 앱 로그"]

    same = (backup.db_state(), backup.kek_versions()) == g.original
    evidence.step("원본", unchanged=same)
    assert same


@pytest.mark.scenario("E05", "계정 DB 까지 잃으면 계정 백업으로 열고, 정지된 계정은 정지된 채로 열린다")
def test_e05_accounts_from_backup(evidence, g, tmp_path):
    """원본에서 alice 를 정지하고 계정 DB 만 백업한다. 복원 환경은 세대 번호를 원본과 같게 되돌려 다시 막아 둔다."""
    epochs = lab.psql("SELECT string_agg(format('(%L, %s)', actor_id, epoch), ', ') FROM account_auth;")
    lab.psql(f"UPDATE account_auth a SET epoch = v.epoch FROM (VALUES {epochs}) AS v(actor_id, epoch) WHERE a.actor_id = v.actor_id; "
             "UPDATE service_state SET hold = true, verified = 'complete';", backup.RESTORE)
    try:
        assert suspend("alice") == "ALLOW"
        saved = backup.backup_accounts(tmp_path)
        lab.compose("stop", "eam-db", capture=True)  # 원본의 계정 DB 를 읽지 않는다는 것을 확인하려고 멈춘다
        opened, opened_step = backup.open_restored(accounts=saved), now_step()
    finally:
        lab.compose("start", "eam-db", capture=True)
        lab.compose("up", "-d", "--wait", "eam-db", capture=True)
        reset_account("alice")
    time.sleep(1.1)
    phone = g.alice_phone
    closed = {"API 키": answer(with_key("alice", by_doc(DOC_A))), "로그인": answer(otp(identified("alice"), totp(phone)))}
    evidence.step("정지된 계정", opened=opened["accounts"]["alice"], results=closed, phone_kept="alice" in opened["phone_kept"])
    assert opened["accounts"]["alice"] == "SUSPENDED" and opened["accounts"]["oscar"] == "ACTIVE" and "alice" in opened["phone_kept"]
    assert closed == {"API 키": (403, "ACCOUNT_SUSPENDED"), "로그인": (403, "ACCOUNT_SUSPENDED")}

    boss = otp(identified("oscar"), totp(g.phones["oscar"], wait_step(opened_step)))
    released = restored("POST", "/api/accounts/alice/release", {"reason": "E05 시험"}, cookie=boss.cookie)
    alice = otp(identified("alice"), totp(phone, now_step()))
    logged = lab.psql(f"SELECT kind, requested_by, result, applied_at IS NOT NULL FROM change_log WHERE request_id = '{released.request_id}';",
                      backup.RESTORE, service="eam-db")
    own = answer(restored("GET", by_doc(DOC_A), cookie=alice.cookie))
    evidence.step("다른 운영자가 해제", release=answer(released), login=answer(alice), eam_log=logged, own_document=own)
    assert released.body == {"applied": True} and answer(alice) == own == OK and logged == "RELEASE|oscar|ALLOW|t"
