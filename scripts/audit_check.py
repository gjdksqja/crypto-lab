"""감사 기록 점검: 앱과 OpenBao 의 기록 맞춰 보기, 경보 규칙 (DESIGN.md 16.3, 16.4절).

`python scripts/lab.py audit-match | audit-alerts` 로 실행한다. 알려 주기만 하고 아무것도 막지 않는다.
"""

from __future__ import annotations

import json
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, NamedTuple

import lab

KMS_LOG = "/openbao/logs/audit.log"
KEY_USE = ("transit/decrypt/", "transit/datakey/", "transit/encrypt/")  # 데이터 키나 OTP 비밀 값을 풀고, 새로 받고, 잠그는 경로
RECHECK = "cache-recheck:"


# ---------------------------------------------------------------- 앱과 OpenBao 의 기록 맞춰 보기

class KmsCall(NamedTuple):
    at: datetime
    path: str
    request_id: str   # 앱이 보낸 X-Request-Id. 없으면 빈 문자열
    remote: str
    error: str
    lines: int        # 이 호출이 감사 파일에 남긴 줄 수 (요청, 응답)


def kms_calls() -> list[KmsCall]:
    """OpenBao 감사 파일에서 키를 쓴 호출만 모은다. 요청과 응답 줄은 OpenBao 가 붙인 번호로 묶는다."""
    text = lab.compose("exec", "-T", "openbao", "cat", KMS_LOG, capture=True).stdout
    found: dict[str, KmsCall] = {}
    for line in text.splitlines():
        entry = json.loads(line)
        req = entry["request"]
        if not req.get("path", "").startswith(KEY_USE):
            continue
        headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
        first = found.get(req["id"])
        found[req["id"]] = KmsCall(first.at if first else datetime.fromisoformat(entry["time"]), req["path"],
                                   (headers.get("x-request-id") or [""])[0], req.get("remote_address", ""),
                                   entry.get("error", ""), first.lines + 1 if first else 1)
    return list(found.values())


def match(hours: float) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    calls = kms_calls()
    recent = [c for c in calls if c.at >= since]
    rows = [r.split("|") for r in lab.psql(
        "SELECT extract(epoch FROM at), coalesce(request_id::text, ''), coalesce(detail->>'dek_cache', '-'), "
        "jsonb_array_length(detail->'kms_ops'), action FROM audit_event "
        # 키를 받은 뒤에 기록하므로 앞뒤로 조금 넓게 읽는다
        f"WHERE (action LIKE 'record.%' OR action LIKE 'auth.%') AND at > now() - interval '{float(hours) + 0.1} hours';", user="lab_audit").splitlines()]
    # 번호가 없는 기록끼리 짝을 맞추지 않는다. 앱은 항상 번호를 보내므로, 번호 없는 키 사용은 앱을 거치지 않은 것이다
    known, called = {r[1] for r in rows if r[1]}, {c.request_id for c in calls if c.request_id}
    log_start = min((c.at for c in calls), default=datetime.now(timezone.utc)).timestamp()
    in_period = [r for r in rows if float(r[0]) >= since.timestamp()]
    documents = [r for r in in_period if r[4].startswith("record.")]
    recheck = [c for c in recent if c.request_id.startswith(RECHECK)]
    unknown = [c for c in recent if not c.request_id.startswith(RECHECK) and c.request_id not in known]
    return {
        "app_requests": len(documents),
        "cache": dict(Counter(r[2] for r in documents)),  # hit: 키 요청 없음이 정상, -: 키를 쓰기 전에 끝남
        "kms_calls_linked": len(recent) - len(recheck) - len(unknown),
        "kms_calls_recheck": len(recheck),
        "kms_without_app": unknown,
        "app_without_kms": [r[1] for r in in_period if int(r[3]) and float(r[0]) > log_start and r[1] not in called],
    }


# ---------------------------------------------------------------- 경보 규칙

class Event(NamedTuple):
    event_id: str
    at_us: int        # 마이크로초. 경계(정확히 5분)를 소수 오차 없이 가르기 위해 정수로 센다
    tenant: str
    actor: str
    action: str
    result: str
    reason: str
    target: str


class Alert(NamedTuple):
    rule: str
    tenant: str
    actor: str
    first_us: int
    last_us: int
    count: int        # 경보로 묶인 사건 수 (D02 는 서로 다른 문서 수)


class Rule(NamedTuple):
    name: str
    window_s: int
    threshold: int
    applies: Callable[[Event], bool]
    counted: Callable[[Event], str]  # 같은 값은 한 번만 센다


RULES = (
    Rule("D01", 300, 3, lambda e: e.reason == "FORBIDDEN_TENANT", lambda e: e.event_id),
    Rule("D02", 600, 20, lambda e: e.action == "record.read" and e.result == "ALLOW", lambda e: e.target),
)


def alerts(events: Iterable[Event]) -> list[Alert]:
    unique = sorted({e.event_id: e for e in events}.values(), key=lambda e: (e.at_us, e.event_id))
    return [a for rule in RULES for a in _apply(rule, [e for e in unique if rule.applies(e)])]


def _apply(rule: Rule, events: list[Event]) -> list[Alert]:
    windows: dict[tuple[str, str], deque[Event]] = {}
    counts: dict[tuple[str, str], Counter] = {}
    open_cases: dict[tuple[str, str], tuple[int, set[str]]] = {}  # 진행 중인 경보: (시작, 센 값)
    last: dict[tuple[str, str], int] = {}
    done: list[Alert] = []

    def close(who: tuple[str, str]) -> None:
        first, seen = open_cases.pop(who)
        done.append(Alert(rule.name, *who, first, last[who], len(seen)))

    for e in events:
        who = (e.tenant, e.actor)
        window, count = windows.setdefault(who, deque()), counts.setdefault(who, Counter())
        window.append(e)
        count[rule.counted(e)] += 1
        while window[0].at_us <= e.at_us - rule.window_s * 1_000_000:  # (지금 - 기간, 지금]
            old = rule.counted(window.popleft())
            count[old] -= 1
            if not count[old]:
                del count[old]
        if len(count) >= rule.threshold:
            if who in open_cases:
                open_cases[who][1].add(rule.counted(e))
            else:
                open_cases[who] = (window[0].at_us, set(count))
            last[who] = e.at_us
        elif who in open_cases:
            close(who)
    for who in list(open_cases):
        close(who)
    return sorted(done, key=lambda a: a.first_us)


def load(hours: float) -> list[Event]:
    out = lab.psql("SELECT event_id, (extract(epoch FROM at) * 1000000)::bigint, coalesce(tenant_id, ''), coalesce(actor_id, ''), "
                   "action, result, coalesce(reason_code, ''), coalesce(target_id, '') FROM audit_event "
                   f"WHERE actor_type = 'user' AND at > now() - interval '{float(hours)} hours';", user="lab_audit")
    return [Event(r[0], int(r[1]), *r[2:]) for r in (line.split("|") for line in out.splitlines())]


# ---------------------------------------------------------------- 출력

def main(step: str, hours: float) -> None:
    if step == "audit-match":
        r = match(hours)
        lab.log(f"최근 {hours:g}시간: 앱 업무 기록 {r['app_requests']}건 (키 캐시 {r['cache']})")
        lab.log(f"키 서버 호출: 업무와 이어짐 {r['kms_calls_linked']}건, 권한 확인 {r['kms_calls_recheck']}건")
        lab.log(f"앱 기록에 짝이 없는 키 사용 {len(r['kms_without_app'])}건, 키 서버 기록이 없는 앱의 키 요청 {len(r['app_without_kms'])}건")
        for c in r["kms_without_app"][-20:]:
            print(f"  {c.at:%Y-%m-%d %H:%M:%S}Z | {c.path} | {c.remote} | 번호 {c.request_id or '없음'} | {'거부됨' if c.error else '성공'}")
        for request_id in r["app_without_kms"][-20:]:
            print(f"  키 서버 기록 없음 | 요청 {request_id}")
    else:
        found = alerts(load(hours))
        lab.log(f"최근 {hours:g}시간: 검토할 사건 {len(found)}건 (자동 차단하지 않음)")
        for a in found:
            first, last = (datetime.fromtimestamp(us / 1e6).strftime("%m-%d %H:%M:%S") for us in (a.first_us, a.last_us))
            unit = "다른 회사 자료 거부" if a.rule == "D01" else "서로 다른 문서 조회"
            print(f"  {a.rule} | {a.tenant} {a.actor} | {first} ~ {last} | {unit} {a.count}건")
