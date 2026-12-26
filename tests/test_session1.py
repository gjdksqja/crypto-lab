"""1회차 시나리오 (TESTS.md 와 ID 일치).

실행: .venv\\Scripts\\python -m pytest tests -v
환경을 바꾸는 시험(T1-06, ENV-01)은 파일 끝에 있어 마지막에 실행된다.
"""

from __future__ import annotations

import json
import random
import subprocess
import time

import pytest

import lab

APP = lab.APP_A
BAO = lab.BAO_ADDR


# ---------------------------------------------------------------- helpers

def tamper_sql(sql: str) -> None:
    lab.psql(sql)


def audit_for(**match) -> dict:
    """App A 감사 로그에서 조건에 맞는 마지막 이벤트."""
    out = lab.compose("logs", "app-a", "--no-log-prefix", "--since", "5m", capture=True).stdout
    events = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    return [e for e in events if all(e.get(k) == v for k, v in match.items())][-1]


def wait_bao_responds() -> None:
    lab.wait_for("OpenBao 응답", lambda: lab.http("GET", f"{BAO}/v1/sys/seal-status")[0] == 200, timeout=60)


# ---------------------------------------------------------------- T1-01

@pytest.mark.scenario("T1-01", "같은 회사 사용자가 자기 회사 레코드를 복호화")
def test_t1_01_round_trip(evidence):
    manifest = json.loads((lab.RESULTS / "seed-manifest.json").read_text(encoding="utf-8"))
    sample = random.Random(1).sample(manifest, 20)
    readers = {"tenant-a": "amy", "tenant-b": "ben"}  # 시드를 쓴 사람(alice/bob)과 다른 같은 회사 사용자
    matched = 0
    for rec in sample:
        actor = readers[rec["tenant_id"]]
        status, body = lab.read_record(actor, rec["record_id"])
        ok = status == 200 and body.get("value") == lab.seed_value(rec["tenant_id"], rec["seed_index"])
        matched += ok
        evidence.step("GET /api/records/{id}", actor=actor, record_id=rec["record_id"], status=status,
                      dek_id=body.get("dek_id"), kek_version=body.get("kek_version"), value_matches_seed=ok)
    evidence.step("summary", sampled=len(sample), matched=matched)
    assert matched == len(sample)


# ---------------------------------------------------------------- T1-02

@pytest.mark.parametrize("position", ["first_byte", "tag_last_byte", "nonce"])
@pytest.mark.scenario("T1-02", "DB에서 암호문을 변조하면 복호화 거부")
def test_t1_02_tampered_ciphertext_rejected(evidence, position):
    status, created = lab.create_record("alice", f"T1-02 변조 시험 {position}")
    assert status == 201
    rid = created["record_id"]
    before, _ = lab.read_record("alice", rid)

    sql = {
        "first_byte": f"UPDATE record SET ct = set_byte(ct, 0, get_byte(ct, 0) # 1) WHERE record_id = '{rid}';",
        "tag_last_byte": f"UPDATE record SET ct = set_byte(ct, octet_length(ct) - 1, "
                         f"get_byte(ct, octet_length(ct) - 1) # 1) WHERE record_id = '{rid}';",
        "nonce": f"UPDATE record SET nonce = set_byte(nonce, 0, get_byte(nonce, 0) # 1) WHERE record_id = '{rid}';",
    }[position]
    tamper_sql(sql)
    status, body = lab.read_record("alice", rid)

    evidence.data["scenario_id"] = f"T1-02-{position}"
    evidence.step("POST /api/records", actor="alice", record_id=rid, status=201)
    evidence.step("GET before tamper", record_id=rid, status=before)
    evidence.step(f"DB tamper: {position} (1 bit flip)", record_id=rid)
    evidence.step("GET after tamper", record_id=rid, status=status, reason_code=body.get("reason_code"),
                  response_has_value="value" in body)
    assert before == 200
    assert status == 500 and body["reason_code"] == "DECRYPT_FAILED"
    assert "value" not in body


# ---------------------------------------------------------------- T1-03

@pytest.mark.scenario("T1-03", "다른 회사 사용자의 접근 거부 (OpenBao 호출 전)")
def test_t1_03_cross_tenant_denied(evidence):
    status, created = lab.create_record("alice", "T1-03 회사 A 레코드")
    assert status == 201
    rid = created["record_id"]

    status, body = lab.read_record("bob", rid)
    ev = audit_for(request_id=body["request_id"])
    evidence.step("GET /api/records/{id} as tenant-b user", actor="bob", record_id=rid, status=status,
                  reason_code=body.get("reason_code"), request_id=body.get("request_id"), audit_kms_ops=ev["kms_ops"], audit_dek_cache=ev["dek_cache"])
    assert status == 403 and body["reason_code"] == "FORBIDDEN_TENANT"
    assert ev["kms_ops"] == [] and ev["dek_cache"] is None, "인가 실패 시 OpenBao 도 캐시의 키도 쓰지 않아야 한다"

    status, body = lab.read_record("alice", rid)
    evidence.step("GET same record as owner", actor="alice", record_id=rid, status=status)
    assert status == 200


@pytest.mark.scenario("T1-03b", "인증 실패: API 키 없음 / 틀린 키")
def test_t1_03b_unauthenticated(evidence):
    rid = json.loads((lab.RESULTS / "seed-manifest.json").read_text(encoding="utf-8"))[0]["record_id"]
    s1, b1 = lab.http("GET", f"{APP}/api/records/{rid}")
    s2, b2 = lab.http("GET", f"{APP}/api/records/{rid}", headers={"Authorization": "Bearer wrong-key-0000000000000"})
    evidence.step("GET without Authorization", record_id=rid, status=s1, reason_code=b1.get("reason_code"))
    evidence.step("GET with wrong API key", record_id=rid, status=s2, reason_code=b2.get("reason_code"))
    assert (s1, b1["reason_code"]) == (401, "UNAUTHENTICATED")
    assert (s2, b2["reason_code"]) == (401, "UNAUTHENTICATED")


# ---------------------------------------------------------------- T1-04

@pytest.mark.scenario("T1-04", "암호문을 다른 레코드로 옮기면 AAD 불일치로 거부")
def test_t1_04_ciphertext_swap_rejected(evidence):
    _, x = lab.create_record("alice", "T1-04 레코드 X")
    _, y = lab.create_record("alice", "T1-04 레코드 Y")
    _, b = lab.create_record("bob", "T1-04 회사 B 레코드")
    xid, yid, bid = x["record_id"], y["record_id"], b["record_id"]

    # (1) 같은 회사, 같은 DEK: X 의 (nonce, ct) 를 Y 에 복사 → record_id 가 AAD 에 있으므로 실패해야 함
    tamper_sql(f"UPDATE record y SET nonce = x.nonce, ct = x.ct FROM record x "
               f"WHERE y.record_id = '{yid}' AND x.record_id = '{xid}';")
    s_y, body_y = lab.read_record("alice", yid)
    s_x, _ = lab.read_record("alice", xid)
    evidence.step("copy (nonce, ct) X → Y (same tenant, same DEK)", source=xid, target=yid)
    evidence.step("GET Y", record_id=yid, status=s_y, reason_code=body_y.get("reason_code"))
    evidence.step("GET X (원본은 정상)", record_id=xid, status=s_x)

    # (2) 회사 B 레코드의 (dek_id, nonce, ct) 를 회사 A 레코드 X 에 복사 → DEK 회사 불일치
    tamper_sql(f"UPDATE record x SET dek_id = b.dek_id, nonce = b.nonce, ct = b.ct FROM record b "
               f"WHERE x.record_id = '{xid}' AND b.record_id = '{bid}';")
    s_x2, body_x2 = lab.read_record("alice", xid)
    evidence.step("copy (dek_id, nonce, ct) tenant-b → tenant-a record X", source=bid, target=xid)
    evidence.step("GET X", record_id=xid, status=s_x2, reason_code=body_x2.get("reason_code"))

    assert (s_y, body_y["reason_code"]) == (500, "DECRYPT_FAILED")
    assert s_x == 200
    assert (s_x2, body_x2["reason_code"]) == (500, "DECRYPT_FAILED")


# ---------------------------------------------------------------- T1-05

@pytest.mark.scenario("T1-05", "OpenBao 권한 경계: 앱 토큰 vs 관리자 토큰")
def test_t1_05_openbao_policy_boundary(evidence):
    app, admin = lab.app_token(), lab.admin_token()
    kek = "tenant-a-kek"

    def call_full(who: str, token: str, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        status, resp = lab.http(method, f"{BAO}/v1/{path}", body, token=token)
        evidence.step(f"{method} /v1/{path}", token_role=who, status=status)  # 응답 본문은 기록하지 않음
        return status, resp

    def call(who: str, token: str, method: str, path: str, body: dict | None = None) -> int:
        return call_full(who, token, method, path, body)[0]

    status, resp = call_full("app-crypto", app, "POST", f"transit/datakey/plaintext/{kek}", {})
    wrapped = resp.get("data", {}).get("ciphertext")
    del resp  # 평문 DEK 가 들어 있으므로 더 쓰지 않는다
    results = {
        "app datakey": status,
        "app decrypt(unwrap)": call("app-crypto", app, "POST", f"transit/decrypt/{kek}", {"ciphertext": wrapped}),
        "app rotate": call("app-crypto", app, "POST", f"transit/keys/{kek}/rotate"),
        "app key config": call("app-crypto", app, "POST", f"transit/keys/{kek}/config", {"min_decryption_version": 1}),
        "app create key": call("app-crypto", app, "POST", "transit/keys/app-made-key", {}),
        "app export": call("app-crypto", app, "GET", f"transit/export/encryption-key/{kek}"),
        "app read policies": call("app-crypto", app, "GET", "sys/policies/acl"),
        "admin read key": call("kms-admin", admin, "GET", f"transit/keys/{kek}"),
        "admin decrypt(unwrap)": call("kms-admin", admin, "POST", f"transit/decrypt/{kek}", {"ciphertext": wrapped}),
        "admin datakey": call("kms-admin", admin, "POST", "transit/datakey/wrapped/" + kek, {}),
        "admin export": call("kms-admin", admin, "GET", f"transit/export/encryption-key/{kek}"),
    }
    expected = {
        "app datakey": 200, "app decrypt(unwrap)": 200,
        "app rotate": 403, "app key config": 403, "app create key": 403, "app export": 403, "app read policies": 403,
        "admin read key": 200, "admin decrypt(unwrap)": 403, "admin datakey": 403, "admin export": 403,
    }
    evidence.step("summary", actual=results, expected=expected)
    assert results == expected
    # 키 회전이 실제로 일어나지 않았는지 (관리자 토큰으로 확인)
    _, key = lab.http("GET", f"{BAO}/v1/transit/keys/{kek}", token=admin)
    evidence.step("latest_version after test", latest_version=key["data"]["latest_version"])
    assert key["data"]["latest_version"] == 1


# ---------------------------------------------------------------- T1-06 (환경 변경)

@pytest.mark.scenario("T1-06", "키가 캐시에 없을 때 OpenBao 중지·sealed 상태에서 fail-closed")
def test_t1_06_kms_down_fails_closed(evidence):
    _, created = lab.create_record("alice", "T1-06 KMS 장애 시험")
    rid = created["record_id"]
    lab.restart_app("app-a")  # 캐시를 비운다. 캐시에 키가 있을 때의 동작은 K04 에서 확인한다
    evidence.step("docker compose restart app-a (캐시 비움)")
    try:
        lab.compose("stop", "openbao", capture=True)
        s_read, b_read = lab.read_record("alice", rid)
        s_write, b_write = lab.create_record("alice", "T1-06 장애 중 쓰기")
        evidence.step("docker compose stop openbao")
        evidence.step("GET while stopped", record_id=rid, status=s_read, reason_code=b_read.get("reason_code"),
                      response_has_value="value" in b_read)
        evidence.step("POST while stopped", status=s_write, reason_code=b_write.get("reason_code"))

        lab.compose("start", "openbao", capture=True)
        wait_bao_responds()
        sealed = lab.seal_status().get("sealed")
        s_sealed, b_sealed = lab.read_record("alice", rid)
        evidence.step("docker compose start openbao (unseal 전)", sealed=sealed)
        evidence.step("GET while sealed", record_id=rid, status=s_sealed, reason_code=b_sealed.get("reason_code"))
    finally:
        lab.compose("start", "openbao", capture=True)
        lab.unseal()
    s_after, _ = lab.read_record("alice", rid)
    evidence.step("unseal 후 GET", record_id=rid, status=s_after)

    assert (s_read, b_read["reason_code"]) == (503, "KMS_UNAVAILABLE") and "value" not in b_read
    assert (s_write, b_write["reason_code"]) == (503, "KMS_UNAVAILABLE")
    assert sealed is True
    assert (s_sealed, b_sealed["reason_code"]) == (503, "KMS_UNAVAILABLE")
    assert s_after == 200


# ---------------------------------------------------------------- ENV-01 (환경 변경)

@pytest.mark.scenario("ENV-01", "OpenBao 재시작 후에도 Raft 저장소의 키와 데이터 유지")
def test_env_01_raft_persistence(evidence):
    _, created = lab.create_record("amy", "ENV-01 영속성 시험")
    rid = created["record_id"]
    admin = lab.admin_token()
    _, before = lab.http("GET", f"{BAO}/v1/transit/keys/tenant-a-kek", token=admin)

    lab.compose("restart", "openbao", capture=True)
    wait_bao_responds()
    sealed_after_restart = lab.seal_status().get("sealed")
    lab.unseal()
    lab.restart_app("app-a")  # 캐시로 읽으면 OpenBao 의 키가 살아 있는지 확인한 것이 아니다

    status_key, after = lab.http("GET", f"{BAO}/v1/transit/keys/tenant-a-kek", token=admin)
    s_read, _ = lab.read_record("amy", rid)
    evidence.step("GET /v1/transit/keys/tenant-a-kek before restart",
                  latest_version=before["data"]["latest_version"])
    evidence.step("docker compose restart openbao", sealed_after_restart=sealed_after_restart)
    evidence.step("unseal → GET key", status=status_key, latest_version=after.get("data", {}).get("latest_version"))
    ops = audit_for(target_id=rid, action="record.read")["kms_ops"]
    evidence.step("GET record created before restart", record_id=rid, status=s_read, audit_kms_ops=ops)

    assert sealed_after_restart is True  # 자동 unseal 없음 → 재시작하면 sealed
    assert status_key == 200 and after["data"]["latest_version"] == before["data"]["latest_version"]
    assert s_read == 200 and len(ops) == 1
