# DATA-FORMAT.md — 데이터 형태 정리

상태: `구현` | 기준 시점: 2026-12-31 (예시 값은 2026-12-06) | 예시 값은 실제 로컬 DB에서 가져온 비민감 값(일부 생략)

---

## 1. 한눈에 보기 — 무엇이 어디에 있나

| 데이터 | 형태 | 위치 | 비고 |
|---|---|---|---|
| KEK (회사별 Transit 키) | AES-256-GCM 키, 버전 있음 | **OpenBao 안에만** | 앱·DB로 나오지 않음. export 불가 |
| 평문 DEK | 32바이트 | **앱 메모리에만**, 캐시에 최대 1시간 | 1분마다 KMS 권한을 확인하고, 거부되면 지움. DB·로그에 없음 |
| wrapped DEK | `vault:v1:...` 문자열 | DB `dek.wrapped_dek` | KEK로 감싼 DEK. OpenBao가 있어야 풀 수 있음 |
| 업무 원문 | UTF-8 문자열 | 요청·응답 본문에만 | DB에는 암호문만 |
| 암호문 | `nonce`(12B) + `ct`(암호문‖tag 16B) | DB `record` | |
| 계정의 상태, 역할, 예외 허가 | 표 | **원본은 계정 DB**, 업무 DB에는 일부만 | 앱은 읽기만. EAM만 고침 |
| 계정 변경 요청 기록 | 표 | 계정 DB `change_log` | 거부한 요청도 남음 |
| API 키 원문 | 랜덤 문자열 | `C:\dev\crypto-lab-secrets\api-keys.json` | DB에는 SHA-256 해시만 |
| OpenBao 토큰·unseal 키 | 문자열 | `C:\dev\crypto-lab-secrets\` | 저장소 밖 |

---

## 2. 데이터 흐름

### 쓰기 `POST /api/records`

```text
1. CallerFilter: Bearer 키 → SHA-256 → app_user 조회 → Actor(alice, tenant-a)
     중계 서버를 거쳤으면: 중계 서버 키 → 세션 → app_user 조회 → 경로의 회사와 비교
2. record_id = 새 UUID                     (AAD에 넣기 위해 암호화 전에 생성)
3. DekService.forEncrypt(tenant-a)
     ├─ ACTIVE DEK 없음 → OpenBao POST /v1/transit/datakey/plaintext/tenant-a-kek
     │                    → 평문 DEK + wrapped DEK → dek 테이블에 wrapped만 저장
     └─ ACTIVE DEK 있음 → OpenBao POST /v1/transit/decrypt/tenant-a-kek (unwrap) → 평문 DEK
4. dek.encrypt_count + 1 (상한 확인)
5. nonce = SecureRandom 12바이트
6. AAD = Aad.build(1, tenant-a, "record", field_name, record_id, dek_id)
7. ct = AES-256-GCM(DEK, nonce, 원문, AAD)   → 암호문 ‖ tag(16B)
8. record 테이블에 (record_id, tenant_id, field_name, dek_id, fmt_ver, nonce, ct) 저장
9. audit_event 테이블에 감사 기록 저장
     4, 8, 9는 한 트랜잭션. 하나라도 실패하면 모두 취소
10. 평문 DEK 0으로 지움, 같은 감사 기록을 stdout에 1줄 출력
```

### 읽기 `GET /api/records/{record_id}`

```text
1. 인증 (위와 같음)
2. record 조회 → 없으면 404
3. record.tenant_id ≠ actor.tenant_id → 403 FORBIDDEN_TENANT   ← OpenBao 호출 전에 거부
4. dek 조회 → dek.tenant_id ≠ record.tenant_id 이면 DECRYPT_FAILED
5. OpenBao unwrap → 평문 DEK                  (이 서버의 캐시에 있으면 생략, 적재 후 1시간)
6. AAD 다시 구성 → AES-GCM 복호화 → tag/AAD 불일치면 DECRYPT_FAILED
7. 평문 DEK 0으로 지움
8. audit_event 테이블에 감사 기록 저장 → 실패하면 503 AUDIT_UNAVAILABLE, 원문은 돌려주지 않음
9. 같은 감사 기록을 stdout에 1줄 출력
```

---

## 3. DB 테이블 (업무 DB는 `infra/postgres/schema.sql`, 계정 DB는 `infra/eam/schema.sql`)

### `tenant` — 회사와 KEK 연결

| 컬럼 | 타입 | 예시 |
|---|---|---|
| tenant_id | TEXT PK | `tenant-a` |
| blocked_at, blocked_reason | TIMESTAMPTZ, TEXT | 평소 NULL. 값이 있으면 긴급 차단 중 |
| kek_name | TEXT UNIQUE | `tenant-a-kek` |

### `app_user` — 호출자 (인증용)

| 컬럼 | 타입 | 예시 |
|---|---|---|
| actor_id | TEXT PK | `alice` |
| tenant_id | TEXT FK | `tenant-a` |
| api_key_sha256 | TEXT UNIQUE | `edccb5d8e716…` (64자 hex, 키 원문 아님) |
| role | TEXT | `MEMBER`(문서만) 또는 `OPERATOR`(회사 설정만) |
| created_at | TIMESTAMPTZ | |

가상 사용자: `alice`, `amy` (tenant-a) / `bob`, `ben` (tenant-b) / `carol` (tenant-c). 운영자: `olga`, `oscar` (tenant-a)

### `dek` — 회사별 DEK 세대

| 컬럼 | 타입 | 예시 | 의미 |
|---|---|---|---|
| dek_id | UUID PK | `4c3003a8-a542-…` | AAD에 들어감 |
| tenant_id | TEXT FK | `tenant-a` | |
| generation | INT | `1` | **앱이 관리하는 DEK 세대.** DEK를 교체하면 2, 3… |
| kms_id | TEXT | `openbao-main` | 어느 KMS가 감쌌나. 풀 때 이 KMS로 보낸다 |
| kek_name | TEXT | `tenant-a-kek` | 어느 KEK로 감쌌나 |
| kek_version | INT | `1` | **KEK 버전.** wrapped_dek의 `v1`과 같음 |
| wrapped_dek | TEXT | `vault:v1:J/4MDdxrYgnC1GR…` (89자) | KEK로 감싼 DEK |
| status | TEXT | `ACTIVE` / `RETIRED` | 회사마다 ACTIVE는 최대 1개 (부분 유니크 인덱스) |
| encrypt_count | BIGINT | `155` | 이 DEK로 암호화한 건수 (상한 `lab.dek-max-encryptions` = 1,000,000) |
| created_at | TIMESTAMPTZ | | |

> **generation과 kek_version은 다르다.** KEK를 회전하면(OpenBao) kek 쪽 버전만 오르고 DEK는 그대로다. DEK를 교체하면(앱) generation이 오른다. 2회차에서 실험한다.

### `record` — 암호화된 업무 데이터

| 컬럼 | 타입 | 예시 | 의미 |
|---|---|---|---|
| record_id | UUID PK | `e2fce8ba-3a20-…` | 앱이 암호화 전에 생성 |
| tenant_id | TEXT FK | `tenant-a` | 인가 확인 + AAD |
| doc_no | TEXT | `D7` | 업무 문서 번호. (tenant_id, doc_no)가 유일. AAD에는 없음 |
| field_name | TEXT | `contact` | AAD |
| dek_id | UUID FK | `4c3003a8-…` | 어느 DEK로 암호화했나 |
| fmt_ver | SMALLINT | `1` | 암호문 포맷 버전 (AAD에 포함) |
| nonce | BYTEA(12) | `e4716da967bf37bbe57ec708` | 레코드마다 새로 생성 |
| ct | BYTEA | 58바이트, `4cba3865edb8d3e4…` | 암호문 ‖ tag(마지막 16바이트) |
| created_by | TEXT | `alice` | |
| created_at | TIMESTAMPTZ | | |

### `access_grant` — 다른 회사 자료를 읽을 수 있는 예외 허가

칸의 뜻은 [DESIGN.md 9.2절](DESIGN.md), 정의는 `infra/postgres/schema.sql`. 원본은 계정 DB에 있고 여기 있는 것은 사본이다. 앱 계정은 조회만 할 수 있다.

### `tenant_setting` — 회사 설정

`settings`(JSONB), `version`, `updated_by`, `updated_at`. 앱은 `print_limit`만 바꿀 수 있고, 모르는 칸은 건드리지도 응답에 넣지도 않는다. 규칙은 [DESIGN.md 17.4절](DESIGN.md).

### `spring_session`, `spring_session_attributes` — 로그인 세션

Spring Session이 정한 모양 그대로다. 사용자는 `principal_name`에 있고, 회사와 허가는 넣지 않는다. 시각은 1970년부터의 밀리초다.

### `used_login_token` — 이미 쓴 본인확인 결과

`token_id`(결과의 `jti`)와 만료 시각만 있다. 만료되고 1시간이 지나면 지운다.

### `login_ticket`, `otp_enroll_code` — 대기표, OTP 등록 번호

둘 다 원문의 SHA-256 해시, 사용자, 만료 시각만 있다. 대기표는 로그인에 성공하면 지우고, 등록 번호는 `used_at`에 쓴 시각을 남긴다. 앱은 등록 번호를 만들 수 없다.

### `account_auth` — 계정의 인증 상태 (사본)

원본은 계정 DB의 `account`이고 EAM 서비스만 고친다(아래 계정 DB). 사용자마다 한 행. `status`는 `ACTIVE`, `SUSPENDED`(운영자가 정지), `RECOVERING`(기기 분실 신고), `DISABLED`(퇴사 등). `epoch`는 세대 번호로, 신고, 정지, 비활성화하면 1 오르고 내려가지 않는다. 로그인 세션(`lab.auth_epoch`), `login_ticket.auth_epoch`, `access_grant.auth_epoch`에 만든 때의 번호가 들어 있고, 지금 번호와 다르면 쓸 수 없다.

### `account_recovery` — 기기 분실 신고와 승인

`recovery_id`(감사 기록의 `target_id`와 같은 값), 신고한 `actor_id`, `status`(`REPORTED` → `APPROVED` → `COMPLETED`, 또는 `CANCELLED`), 승인한 사람과 시각, 확인한 근거(`approve_reason`). 사용자마다 끝나지 않은 신고는 하나다. `otp_enroll_code.recovery_id`가 복구용 등록 번호를 이 신고에 묶는다.

### `notice` — 보낼 알림

`event_id`, 대상 `actor_id`, `kind`(`RECOVERY_REPORTED`, `RECOVERY_COMPLETED`), `recovery_id`, 시도 횟수, 보낸 시각(`sent_at`, 아직이면 NULL). 연락처와 비밀 값은 넣지 않는다.

### `service_state` — 서비스를 열어도 되는가

한 줄만 있다. `hold`가 true면 모든 요청이 503 `SERVICE_HOLD`다. 앱은 조회만 할 수 있다. `verified`(문서 확인 결과), `backup_at`(복원한 백업의 시각), `opened_at`(연 시각. 그 전에 발급된 본인확인 결과는 받지 않는다). DESIGN.md 22.2절.

### `otp_credential` — 등록한 OTP

`wrapped_secret`은 비밀 값 20바이트를 OpenBao의 `auth-otp-kek`로 직접 잠근 값이다(`vault:v1:…`). `last_step`은 마지막으로 성공한 30초 구간의 번호(1970년부터의 초 ÷ 30)이고, 이보다 뒤의 숫자만 받는다. 상태는 `PENDING`(확인 전, 10분), `ACTIVE`, `REVOKED`다.

### `audit_event` — 업무 감사 기록

앱 계정은 추가만, `lab_audit` 계정은 읽기만 할 수 있다. 내용은 6절.

### 계정 DB (`eam-db` 컨테이너의 `eam`, EAM 서비스만 접속)

| 표 | 내용 |
|---|---|
| `account` | 계정의 원본: 회사, 역할, 상태, 세대 번호 |
| `access_grant` | 예외 허가의 원본. 칸은 업무 DB의 사본과 같다 |
| `tenant_block` | 긴급 차단한 회사와 사유. 풀면 행이 없어진다 |
| `change_log` | 변경 요청 기록. 거부한 것도 남는다. 추가만 할 수 있고, 고칠 수 있는 칸은 `applied_at`뿐이다 |

`change_log`의 칸: `change_key`(같은 요청을 한 번만 처리하기 위한 번호), `request_id`(앱의 `audit_event`와 같은 값), `caller`(`app` 또는 `admin`), `requested_by`, `kind`(`REPORT_LOST`, `REOPEN`, `SUSPEND`, `RELEASE`, `CREATE`, `SET_ROLE`, `DISABLE`, `ACTIVATE`, `GRANT`, `REVOKE`, 회사 차단인 `BLOCK`, `UNBLOCK`, 복원한 뒤 정리인 `RESTORE`), `actor_id`, `tenant_id`(회사 차단이면 그 회사), `reason`, `before`, `after`, `result`, `reason_code`, `applied_at`(업무 DB에 반영한 시각. 허용했는데 비어 있으면 아직 반영되지 않은 것).

EAM에 보내는 요청과 답:

```json
// POST http://eam:8080/changes   (헤더 X-Eam-Key)
{"kind": "SUSPEND", "change_key": "suspend:bc8c5123-…", "actor_id": "alice", "requested_by": "oscar", "reason": "도용 확인", "request_id": "bc8c5123-…"}
// 처리했으면 거부여도 200
{"result": "ALLOW", "reason_code": null, "applied": true, "change_id": "…", "grant_id": null}
```

---

## 4. 바이트 수준 형식

### 레코드 암호문 (`record.nonce`, `record.ct`)

```text
nonce : [12 bytes]                         SecureRandom
ct    : [ N bytes 암호문 ][ 16 bytes tag ]   N = 원문 UTF-8 길이 (GCM은 길이를 숨기지 않음)
예    : 시드 값 42바이트 → ct 58바이트
```

### wrapped DEK (`dek.wrapped_dek`, OpenBao Transit 형식)

```text
vault:v1:<base64( OpenBao 내부 nonce ‖ 암호화된 32바이트 DEK ‖ tag )>
└접두사┘└KEK 버전┘
예: 89자 = "vault:v1:"(9) + base64 80자(60바이트)
```

내부 구조는 OpenBao 구현에 속한다. 앱은 접두사의 버전 번호만 해석하고 나머지는 그대로 저장·전달한다.

### AAD (`Aad.java`, fmt_ver = 1)

```text
[4B 길이][ "crypto-lab/aad" ]
[2B fmt_ver = 0x0001]
[4B 길이][ tenant_id   UTF-8 ]   예: "tenant-a"
[4B 길이][ table       UTF-8 ]   "record"
[4B 길이][ field_name  UTF-8 ]   예: "contact"
[4B 길이][ record_id   ASCII ]   UUID 36자
[4B 길이][ dek_id      ASCII ]   UUID 36자
```

OTP 비밀 값의 추가 인증 데이터는 `"crypto-lab/otp"`, `actor_id`, `credential_id`를 같은 방법(길이 4바이트 + 내용)으로 이어 붙인다.

길이 접두사(빅엔디언 4바이트) 덕분에 `("ab","c")`와 `("a","bc")`가 같은 바이트열이 되지 않는다. AAD는 DB에 저장하지 않고, 읽을 때 행의 값으로 다시 만든다. 그래서 행의 값이나 암호문 위치가 바뀌면 복호화가 실패한다.

---

## 5. API 형식 (JSON 필드는 snake_case)

### 요청

```http
POST /api/records
Authorization: Bearer <api_key>
Content-Type: application/json

{"field_name": "contact", "value": "tenant-a 가상고객 0000 / 010-0000-1234"}
```

- `doc_no`(선택): 영문·숫자로 시작, `[A-Za-z0-9_-]` 최대 64자. 생략하면 `R-<record_id>`
- `field_name`: 소문자로 시작, `[a-z0-9_]` 최대 32자
- `value`: UTF-8 최대 4096바이트

### 중계 서버를 거친 요청 (`http://127.0.0.1:8090`)

```http
POST /route-T1/auth/login
{"id_token": "<머리.내용.서명>"}            → 200 {"ticket"}   대기표. 아직 로그인된 것이 아니다 (5분)

POST /route-T1/auth/otp
{"ticket": "...", "code": "123456"}        → 200 {"actor_id", "tenant_id"} + 쿠키 LAB_SESSION

POST /route-T1/auth/otp/enroll
{"ticket": "...", "enroll_code": "..."}    → 200 {"otpauth_uri"}   비밀 값이 들어 있다. 이때 한 번만 준다
POST /route-T1/auth/otp/confirm
{"ticket": "...", "code": "123456"}        → 204   이때부터 로그인할 수 있다

GET  /route-T1/api/records/by-doc-no/D7     → 앱의 /api/records/by-doc-no/D7 과 같은 응답
POST /route-T1/auth/logout                  → 204
```

중계 서버가 앱에 전달하는 헤더는 `Content-Type`, `Cookie`(`LAB_SESSION`만), 직접 붙이는 `X-Lab-Relay-Key`와 `X-Lab-Tenant`뿐이다.

회사 설정 (운영자만):

```http
GET   /route-T1/api/settings   → 200 {"tenant_id": "tenant-a", "version": 7, "settings": {"print_limit": 100, "retention_days": 365}}
PATCH /route-T1/api/settings   {"version": 7, "changes": {"print_limit": 50}} → 200 (바뀐 설정, version 8)
```

본인확인 결과(ID 토큰, RS256 서명)의 내용:

| 항목 | 뜻 |
|---|---|
| `iss`, `aud` | 발급한 곳, 받을 곳(`crypto-lab`) |
| `sub` | 사용자 (`app_user.actor_id`) |
| `exp` | 만료 시각. 지금부터 5분보다 멀면 받지 않는다 |
| `jti` | 한 번만 쓰는 번호 |

### 응답

```json
// 201 Created  (POST)
{"record_id": "e2fce8ba-…", "tenant_id": "tenant-a", "doc_no": "D7", "field_name": "contact",
 "dek_id": "4c3003a8-…", "dek_generation": 1, "kek_name": "tenant-a-kek", "kek_version": 1}

// 200 OK  (GET /api/records/{record_id}, GET /api/records/by-doc-no/{doc_no})
{"record_id": "e2fce8ba-…", "tenant_id": "tenant-a", "doc_no": "D7", "field_name": "contact",
 "value": "tenant-a 가상고객 0000 / 010-0000-1234",
 "dek_id": "4c3003a8-…", "dek_generation": 1, "kek_name": "tenant-a-kek", "kek_version": 1}

// 오류 (모든 실패 공통) — 키, 토큰, 원문, 스택 트레이스는 넣지 않음
{"reason_code": "FORBIDDEN_TENANT", "request_id": "bc8c5123-…"}
```

### reason_code

| HTTP | reason_code | 언제 |
|---|---|---|
| 400 | BAD_REQUEST | 입력 형식 오류, 잘못된 UUID |
| 401 | UNAUTHENTICATED | API 키 없음/불일치, 세션 없음/만료 |
| 401 | UNTRUSTED_RELAY | 중계 서버임을 증명하지 못함 |
| 401 | LOGIN_TOKEN_INVALID, LOGIN_TOKEN_EXPIRED, LOGIN_TOKEN_USED | 본인확인 결과가 틀림, 만료됨, 이미 씀 |
| 401 | LOGIN_TICKET_INVALID | 대기표가 없거나 틀림, 만료됨, 이미 로그인에 씀 |
| 401 | OTP_INVALID, OTP_USED | 숫자가 틀림, 이미 쓴 숫자 |
| 429 | OTP_LOCKED | 5번 이어서 틀려 15분 동안 막힘 |
| 403 | OTP_NOT_ENROLLED | 확인까지 끝난 OTP 등록이 없음 |
| 403 | ENROLL_CODE_INVALID | 등록 번호가 없거나 틀림, 남의 것, 만료됨, 이미 씀 |
| 409 | OTP_ALREADY_ENROLLED | 이미 등록함 |
| 403 | ROUTE_TENANT_MISMATCH | 경로의 회사와 사용자의 소속이 다름, 등록되지 않은 사용자 |
| 403 | FORBIDDEN_ROLE | 이 역할로는 쓸 수 없는 기능 (운영자의 문서 조회, 일반 사용자의 설정 조회 등) |
| 400 | SETTING_NOT_EDITABLE | 바꿀 수 있는 설정이 아님 |
| 409 | SETTING_CHANGED | 읽은 뒤에 다른 사람이 설정을 바꿈. 다시 읽고 고친다 |
| 404, 413, 502 | ROUTE_NOT_FOUND, BODY_TOO_LARGE, UPSTREAM_UNAVAILABLE | 중계 서버가 앱에 보내지 않고 거부함 (`request_id` 없음) |
| 403 | FORBIDDEN_TENANT | 다른 회사 레코드, 유효한 예외 허가 없음 (문서가 없는 경우도 같은 응답) |
| 404 | RECORD_NOT_FOUND | 없는 record_id, 내 회사에 없는 doc_no (※ record_id 조회는 다른 회사 레코드에 403을 주므로 존재 여부가 드러남 — 남은 문제) |
| 409 | DOC_NO_CONFLICT | 같은 회사에 같은 doc_no가 이미 있음 |
| 409 | DEK_EXHAUSTED | DEK 암호화 상한 도달 |
| 500 | DECRYPT_FAILED | tag/AAD 불일치, 변조, DEK 회사 불일치 |
| 500 | ENCRYPT_FAILED, INTERNAL_ERROR | |
| 502 | KMS_FORBIDDEN, KMS_ERROR | OpenBao가 권한 거부/형식 오류 (설정 문제) |
| 403 | TENANT_BLOCKED | 회사 긴급 차단 중 |
| 503 | DEK_SWITCHING | 저장하는 동안 키가 계속 바뀌어 재시도 3번을 넘김 |
| 503 | AUDIT_UNAVAILABLE | 감사 기록을 저장하지 못해 조회나 저장을 막음 |
| 503 | SESSION_UNAVAILABLE | 로그인 세션을 저장하지 못함. 같은 대기표와 숫자로 다시 시도할 수 있다 |
| 503 | SERVICE_HOLD | 복원한 뒤 아직 열지 않음 |
| 401 | SESSION_REVOKED | 분실 신고나 비활성화로 세대 번호가 올라 이 세션을 쓸 수 없음 |
| 403 | ACCOUNT_RECOVERING, ACCOUNT_DISABLED | 계정 복구 중, 비활성 계정 |
| 409, 404, 403 | RECOVERY_OPEN · RECOVERY_NOT_PENDING, RECOVERY_NOT_FOUND, SELF_APPROVAL | 이미 신고함 · 승인할 상태가 아님, 없는 신고(다른 회사 포함), 본인 승인 |
| 403 | ACCOUNT_SUSPENDED, SELF_NOT_ALLOWED | 정지된 계정, 자기 계정의 정지나 해제 |
| 404, 409 | ACCOUNT_NOT_FOUND, ACCOUNT_NOT_CHANGEABLE | 없는 계정(다른 회사 포함), 지금 상태에서 할 수 없는 정지나 해제 |
| 503 | EAM_UNAVAILABLE | 계정 서비스에 변경을 요청할 수 없음. 계정은 그대로다 |
| 503 | BLOCK_NOT_SAVED | EAM은 막았지만 업무 DB에 아직 반영되지 않음. **옛 세션이 아직 통한다.** EAM이 될 때까지 다시 쓴다 |
| 503 | RECOVERY_NOT_SAVED, NOTICE_UNAVAILABLE | 계정은 막혔지만 신고나 알림을 저장하지 못함. 신고를 다시 하면 된다 |
| 503 | KMS_UNAVAILABLE | OpenBao 연결 불가, sealed, 5xx |
| 503 | KMS_NOT_CONFIGURED | 앱 토큰 없음, 등록하지 않은 KMS |

---

## 6. 감사 이벤트 (DB `audit_event` 표가 원본, 앱 stdout에 JSON Lines 사본)

DB에서는 `event_id`, `at`(아래 `timestamp`), `request_id`, `instance_id`, `actor_id`, `actor_type`, `tenant_id`, `action`, `target_tenant_id`, `target_id`, `doc_no`, `result`, `reason_code`가 각각 칸이고 나머지는 `detail`(JSONB)에 들어간다. 성공(`ALLOW`)은 이 표에 저장된 경우에만 생긴다.

```json
{"event_id":"76da058d-…","timestamp":"2026-12-06T09:42:02.976277187Z",
 "request_id":"db4c8b19-…","instance_id":"app-a",
 "actor_id":"alice","actor_type":"user","tenant_id":"tenant-a",
 "action":"record.read","target_id":"e2fce8ba-…",
 "dek_cache":"miss","kms_id":"openbao-main","key_id":"tenant-a-kek","key_version":1,"dek_id":"4c3003a8-…","dek_generation":1,
 "result":"ALLOW","reason_code":null,
 "kms_ops":["unwrap:tenant-a-kek:v1"]}
```

| 필드 | 의미 |
|---|---|
| action | `record.create`, `record.read`, `auth.login`, `auth.logout`, `setting.change`. 역할 때문에 거부한 요청은 `auth.role`, 누구인지 확인하지 못해 거부한 요청은 `auth.api_key`(직접), `auth.relay`(중계 서버) |
| before, after, version | 설정 변경의 이전 값, 새 값, 새 버전 |
| via | 중계 서버를 거쳤으면 `relay:<회사>`. 직접 온 요청에는 없다 |
| result | `ALLOW` / `DENY`(4xx) / `ERROR`(5xx) |
| target_tenant_id, grant_id | 다른 회사 자료를 요청한 경우의 대상 회사와 허용 근거. `tenant_id`는 요청한 사람의 회사 |
| dek_cache | `hit`(캐시의 키 사용), `miss`(KMS로 품), `null`(키를 쓰는 단계까지 가지 않음, 예: 권한 거부) |
| dek_retries | 저장하는 사이 키가 바뀌어 다시 암호화한 횟수 (저장과 재암호화만) |
| kms_ops | 이 요청에서 성공한 KMS 호출. `[]`만으로는 키를 안 썼다고 볼 수 없다. `dek_cache`를 함께 본다 |
| request_id | 응답 헤더 `X-Request-Id`, 오류 응답의 `request_id`와 같음 |

원문, 평문 DEK, 토큰, API 키는 넣지 않는다.

### OpenBao 감사 기록 (`openbao-audit` 볼륨의 `audit.log`)

호출마다 요청과 응답이 JSON 한 줄씩 남고, 같은 `request.id`로 묶인다. 이 실습에서 쓰는 항목만 적는다.

| 항목 | 의미 |
|---|---|
| `request.path` | `transit/decrypt/<KEK>`(데이터 키 풀기), `transit/datakey/plaintext/<KEK>`(새로 받기) |
| `request.headers["x-request-id"]` | 앱의 `audit_event.request_id`와 같은 값. 권한 확인이면 `cache-recheck:<서버>` |
| `request.remote_address`, `error` | 호출한 주소, 거부된 이유 |

토큰과 잠긴 키, 풀린 키는 HMAC으로 바뀌어 남는다.

---

## 7. 비밀 파일 (`C:\dev\crypto-lab-secrets\`, 저장소 밖) — 이름과 용도만

| 파일 | 내용 | 누가 쓰나 |
|---|---|---|
| `postgres.env` | DB 관리자 계정 `lab` | compose (postgres), `lab.py`, 테스트 |
| `audit-db.env` | 감사 조회 전용 DB 계정 `lab_audit` | `lab.py` (계정 생성) |
| `backup-token.json` | OpenBao 스냅샷만 받을 수 있는 토큰 | scripts/backup.py |
| `backup-public.pem`, `backup-private.pem` | 백업 파일을 잠그는 공개키(비밀 아님)와 푸는 개인키 | scripts/backup.py |
| `app-db.env` | 앱 전용 DB 계정 `lab_app` | compose (app-a, app-b) |
| `reencrypt-db.env` | 재암호화 전용 DB 계정 `lab_reencrypt` | compose (reencrypt) |
| `eam-db.env` | 계정 DB 관리자 | compose (eam-db), `lab.py` |
| `eam.env` | EAM 서비스가 두 DB에 접속하는 계정, 부르는 쪽 키의 해시 | compose (eam) |
| `eam-app.env`, `eam-admin-key.json` | EAM에 요청할 때 쓰는 키. 앱용과 `lab.py`용이 다르다 | compose (app-a, app-b), `lab.py` |
| `openbao-init.json` | unseal 키 1개, root 토큰 | `lab.py init/unseal/setup-kms` |
| `kms-admin-token.json` | 관리자 토큰 (`kms-admin` 정책, 720h) | `lab.py`, 테스트 |
| `app.env` | 앱 토큰 (`app-crypto` 정책, 720h) | compose → App A |
| `api-keys.json` | 가상 사용자 API 키 원문 | `lab.py`, 테스트 |
| `relay.env` | 중계 서버임을 증명하는 비밀 키 | compose (relay) |
| `idp-private.pem` | 본인확인 기관(모사)의 서명 키 | 테스트 |
| `login.env` | 중계 서버 키의 해시, 기관의 공개 키 (비밀 아님) | compose (app-a, app-b) |

### 백업 폴더 (`C:\dev\crypto-lab-backups\<시각>\`)

| 파일 | 형식 |
|---|---|
| `db.dump.cms` | `pg_dump -Fc` 결과를 CMS(AES-256-GCM, RSA-3072 공개키)로 암호화 |
| `eam.dump.cms` | 계정 DB의 `pg_dump -Fc` 결과를 같은 방식으로 암호화. 형식 1(2026-12-31 이전)에는 없음 |
| `openbao.snap.cms` | OpenBao Raft 스냅샷을 같은 방식으로 암호화 |
| `manifest.json` | 암호화하지 않음. 형식 번호, 시각, 버전, 표별 `행 수:해시`, 감사 기록 최소 건수, 회사별 필요한 KEK 버전, 파일 SHA-256 |

`backup-accounts`로 만든 폴더는 이름이 `_accounts`로 끝나고 `eam.dump.cms`와 `manifest.json`만 있다.

## 8. 증거 파일 (`results/session1/`)

| 파일 | 내용 |
|---|---|
| `seed-manifest.json` | 시드 레코드의 record_id, tenant_id, seed_index, dek_id, kek_version (원문 없음. 원문은 `lab.seed_value()`로 다시 계산) |
| `<시나리오 ID>.json` | 단계별 요청 경로, 행위자, 응답 코드, reason_code, 식별자 |
| `runs/<실행시각>/` | 실행별 보관본 (실패한 실행의 증거가 덮어써지지 않도록) |
| `junit.xml` | pytest 결과 |
