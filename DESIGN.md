# DESIGN.md — 1회차 설계

상태: `구현` — 1회차 구현 완료, 시험 결과는 [TESTS.md](TESTS.md) | 작성: 2026-12-06 | 기준 문서: [보안 실습 V2.1](reference/crypto-system-lab-prompt-v2.1.md) (1회차 설계 당시 기준은 [PROJECT-PROMPT.md](PROJECT-PROMPT.md)) | 데이터 형태: [DATA-FORMAT.md](DATA-FORMAT.md)

## 구현 결과 요약 (2026-12-06)

- 설계 D1~D6을 그대로 구현했다. 소스 위치는 [README.md](README.md)의 "소스 위치" 참고.
- 버전 확정: OpenBao 2.7.3, PostgreSQL 17, Spring Boot 4.2.0, Java 21.
- 설계에서 바꾼 점:
  - D3 저장 구조에서 `encrypt_count`는 암호화 **전에** 1 증가시킨다(예약). 레코드 저장이 실패하면 실제보다 크게 세어지지만, 상한을 넘는 쪽으로는 틀리지 않는다.
  - 쓰기에서도 기존 ACTIVE DEK를 쓸 때마다 unwrap한다(캐시 없음). 그래서 쓰기·읽기 모두 요청당 OpenBao 호출이 1회다. 2회차 캐시 실험의 비교 기준이다.
  - 다른 회사 레코드에 대한 응답이 403이라 레코드 존재 여부가 드러난다(404와 구분됨). 1회차에서는 그대로 두고 남은 문제로 기록한다.
- 남은 문제 추가: OpenBao 재시작 직후 일시적으로 `KMS_UNAVAILABLE`이 난 사례가 1회 있었다(원인 미확정, TESTS.md).

> 표기: **[결정됨]** = 사용자와 논의해 확정한 핵심 설계, **[AI 결정]** = 단순 구현 결정(바꿔도 됨), **[확인됨]** = 공식 문서에서 확인한 사실, **[미확인]** = 구현할 때 다시 확인할 것.

## V2.1 전환 (2026-12-26, 사용자 확정)

- 기준 문서를 보안 실습 V2.1로 바꿨다. D1~D6은 V2.1의 1회차 기본안과 맞으므로 유지한다.
- 이름 대응: V2.1의 `T1`/`T2` = `tenant-a`/`tenant-b`, `U1` = alice·amy, `U2` = bob·ben. `U3`, `O1`, `M1`, `M2`는 5회차 이후에 추가한다.
- V2.1과 아직 다른 점:
  - 문서 번호: V2.1은 두 회사에 같은 번호 `D7`을 둔다. 지금은 `record_id`가 전역 UUID 기본 키라 같은 번호를 만들 수 없다(K01 보완 때 결정).
  - 감사: V2.1은 1회차부터 OpenBao 감사 장치 기록을 확인한다. 아직 켜지 않았다.
- 비밀 파일을 저장소 밖으로 옮기고 접근 권한을 현재 사용자, SYSTEM, 관리자 그룹으로 좁혔다. 이전 폴더는 이 PC의 인증된 사용자 모두가 수정할 수 있었다.

## 결정 요약 (2026-12-06, 사용자 확정)

| ID | 결정 | 대안(기각) |
|---|---|---|
| D1 | **회사별 DEK 세대** — 회사마다 활성 DEK 1개, 세대 번호로 교체 | 레코드별 DEK, 혼합 |
| D2 | **회사별 Transit 키** — `tenant-a-kek`, `tenant-b-kek` | 키 1개 + 파생, 키 1개 |
| D3 | **AAD = 레코드 위치까지** — `fmt_ver, tenant_id, table, field_name, record_id, dek_id` | 회사만, 위치 + 행 버전 |
| D4 | **사용자별 정적 API 키** — DB에는 해시만 저장, `Authorization: Bearer` | 헤더 신뢰, JWT |
| D5, D6 | AI 결정(아래 3절) — 앱 토큰은 datakey·decrypt만 허용, KMS 장애 시 fail-closed(503) | |

---

## 1. 1회차 최소 구성

```text
Python 테스트 실행기 (호스트, pytest)
        │ HTTP (127.0.0.1:8081)
        ▼
  Spring Boot App A ───(HTTP, 앱 토큰)───▶ OpenBao (Transit, Raft 단일 노드, 127.0.0.1:8200)
        │
        └──(JDBC, 앱 DB 계정)──▶ PostgreSQL (127.0.0.1:5432)
```

| 구성 요소 | 1회차 | 비고 |
|---|---|---|
| OpenBao | 포함 | 단일 노드 Raft, Docker named volume. TLS 끔(로컬 한정, 아래 6절) |
| PostgreSQL | 포함 | named volume. 암호문, nonce, wrapped DEK, 메타데이터만 저장 |
| App A | 포함 | Spring Boot, Java 21 |
| App B | **제외** | 2회차(캐시·버전 전환 실험)에서 같은 이미지로 추가 |
| 테스트 실행기 | 포함 | 호스트의 Python 3.12 + pytest. 컨테이너로 만들지 않음 |
| 감사 로그(JSON Lines) | 최소 | 앱이 stdout에 JSON 한 줄씩 출력하는 정도. 4회차에 확장 |
| OpenSearch, Vue, k6, 로드밸런서 | 제외 | |

- **[AI 결정]** 모든 포트는 `127.0.0.1`에만 바인딩한다(같은 네트워크의 다른 기기에서 접근 불가).
- **[확인됨]** OpenBao 공식 이미지: `docker.io/openbao/openbao` (또는 `ghcr.io/openbao/openbao`). 최신 릴리스는 v2.7.3(2026-11-19)로 보임 → **[미확인]** 구현 시 릴리스 페이지에서 다시 확인하고 태그를 고정한다(`latest` 사용 금지).
- **[확인됨]** Raft 최소 설정: `storage "raft" { path, node_id }` + 최상위 `cluster_addr` 필수. 스냅샷: `bao operator raft snapshot save/restore` (3회차에 사용).
- **[확인됨]** 공식 설치 문서는 Docker 실행 시 `--memory-swappiness=0`을 권장한다 → Compose에 반영.
- **[AI 결정]** 초기화는 `bao operator init -key-shares=1 -key-threshold=1`(실습 단순화). 출력은 저장소 밖 `C:\dev\crypto-lab-secrets\`에만 저장(2026-12-26 이전에는 프로젝트 안 `.local-secrets/`). 자동 unseal은 쓰지 않으므로 OpenBao 컨테이너를 재시작할 때마다 unseal 스크립트를 실행해야 한다. 이것도 장애 시 동작을 관찰하는 실험 대상으로 삼는다.

---

## 2. 키 계층과 용어

| 용어 | 이 실습에서의 의미 | 위치 |
|---|---|---|
| KEK | OpenBao Transit 키 (`aes256-gcm96`). 앱으로 원본이 나오지 않음 | OpenBao |
| KEK 버전 | Transit 키 버전. 회전(`POST /transit/keys/:name/rotate`)하면 증가. wrapped DEK 앞의 `vault:vN:` 접두사로 식별 | OpenBao |
| DEK | 앱이 AES-256-GCM 연산에 쓰는 데이터 키. `POST /transit/datakey/plaintext/:name`으로 발급받는다 | 평문은 앱 메모리에만, DB에는 wrapped 형태만 |
| DEK 세대 | 앱이 관리하는 DEK 교체 번호. **KEK 버전과 별개** | DB `dek` 테이블 |
| unwrap | wrapped DEK를 `POST /transit/decrypt/:name`으로 풀어 평문 DEK를 얻는 것 | |

- KEK 회전 ≠ DEK 교체 ≠ 데이터 재암호화. 세 가지는 별개 작업이다(2회차에서 실험).
- **[AI 결정]** 1회차에는 **캐시를 쓰지 않는다**. 복호화 요청마다 unwrap을 호출한다. 이것이 2회차 캐시 실험의 비교 기준선이 된다.

---

## 3. 핵심 설계 결정

### D1. DEK를 어떤 단위로 재사용할까 **[결정됨: B. 회사별 DEK 세대]**

| 안 | 내용 | 장점 | 단점·위험 |
|---|---|---|---|
| A. 레코드별 DEK | 쓰기마다 새 DEK 발급, 레코드 행에 wrapped DEK 저장 | DEK 하나가 유출돼도 영향은 레코드 1건. nonce 충돌 걱정이 거의 없음 | 쓰기마다 KMS 호출. **2회차 키 캐싱 실험의 의미가 약해짐**(캐시할 공유 키가 없음). 기존 실무 방식과 비슷해 학습할 거리가 적음 |
| **B. 회사별 DEK 세대 (추천)** | 회사마다 활성 DEK 1개(세대 번호 있음). `dek` 테이블에 wrapped DEK 저장, 레코드는 `dek_id`로 참조 | 2회차 캐시, 세대 전환, 인스턴스 간 불일치 실험과 바로 연결됨. KMS 호출 수를 비교하기 쉬움 | DEK 하나가 유출되면 그 세대 전체가 영향. 같은 DEK로 많은 암호문을 만들므로 **랜덤 nonce 충돌 한도를 관리해야 함**(아래 D3) |
| C. 혼합 | 회사별 KEK 아래 레코드별 DEK, 캐시는 unwrap 결과만 | 범위 제한과 캐시를 둘 다 실험 | 1회차에 하기엔 복잡함 |

추천 B. 이유: 이번 실습의 우선순위(키 캐싱, 버전 관리, 백업 시점 불일치)를 실험할 대상이 생긴다. 위험(유출 범위, nonce 한도)은 문서에 남기고 테스트로 다룬다.

### D2. KEK(Transit 키)를 어떻게 나눌까 **[결정됨: A. 회사별 Transit 키]**

| 안 | 내용 | 장점 | 단점 |
|---|---|---|---|
| **A. 회사별 Transit 키 (추천)** | `tenant-a-kek`, `tenant-b-kek` | OpenBao 정책을 키 경로별로 나눌 수 있음. 회사별 회전, 백업 시점 불일치 실험이 쉬움 | 회사가 늘면 키와 정책도 늘어남 |
| B. 키 1개 + 키 파생 | `derived=true`, `context=tenant_id` | 키 개수가 고정됨 | 정책 경계를 회사별로 나눌 수 없음. context를 잘못 넘기는 버그를 따로 막아야 함 |
| C. 키 1개, 파생 없음 | 모든 회사가 같은 KEK | 가장 단순 | 회사 간 경계를 앱 코드에만 의존 |

### D3. 암호문 포맷, nonce, AAD **[결정됨: AAD B. 레코드 위치까지]**

**[AI 결정]** 저장 구조(안):

```text
dek        (dek_id PK, tenant_id, generation, kek_name, wrapped_dek TEXT  -- "vault:vN:...",
            status ACTIVE|RETIRED, created_at, encrypt_count)
record     (record_id UUID PK, tenant_id, field_name, dek_id FK,
            fmt_ver SMALLINT, nonce BYTEA(12), ct BYTEA  -- 암호문||tag(16B)를 한 컬럼에, created_at)
```

- 알고리즘: Java 표준 `Cipher.getInstance("AES/GCM/NoPadding")`, 128비트 tag. AES를 직접 구현하지 않는다.
- nonce: `SecureRandom` 96비트, 암호화할 때마다 새로 생성. 같은 DEK로 2^32건을 넘게 암호화하지 않도록 `encrypt_count`로 상한을 둔다(실습 데이터는 수천 건이라 도달하지 않지만, 정책으로 기록).
- `record_id`는 암호화 **전에** 앱이 UUID로 만든다(AAD에 넣기 위해서).

AAD 범위 선택지:

| 안 | AAD 내용 | 막아 주는 것 | 못 막는 것 |
|---|---|---|---|
| A. 회사만 | `fmt_ver, tenant_id` | 다른 회사 행으로 암호문 복사 | 같은 회사 안에서 레코드끼리 암호문 바꿔치기 |
| **B. 레코드 위치까지 (추천)** | `fmt_ver, tenant_id, table, field_name, record_id, dek_id` | 다른 회사·레코드·필드로 암호문 복사, DEK 참조 조작 | 같은 레코드의 옛 암호문으로 되돌리기(rollback) |
| C. B + 버전 카운터 | B + 행 버전 | rollback까지 | 1회차 범위를 넘음 |

추천 B. AAD는 길이 접두사를 붙인 고정 순서 바이트열로 만들어, 구분자 혼동이 없게 한다.

### D4. 앱 호출자 인증 방식 **[결정됨: B. 사용자별 정적 API 키]**

테스트 실행기 → 앱 연결에서 "누가 요청하는가"를 어떻게 알 것인가. **네트워크 도달, 호출자 인증, 접근 권한은 서로 다른 확인 항목이다.**

| 안 | 내용 | 1회차 비용 | 한계 |
|---|---|---|---|
| A. 헤더 신뢰 | `X-Actor-Id` 헤더를 그대로 믿고, actor → tenant 매핑으로 인가만 검사 | 가장 적음 | **인증 없음**: 헤더만 바꾸면 누구든 사칭할 수 있음. 인가 로직만 시험한다고 문서에 명시 |
| **B. 사용자별 정적 API 키 (추천)** | 테스트 사용자마다 랜덤 키 발급, DB에는 해시만 저장. `Authorization: Bearer` | 약 20~30분 추가 | 키 회전, 만료 없음. 실서비스 인증 수준이 아님 |
| C. Spring Security + JWT | 서명된 토큰 | 큼 | 1회차 시간 예산 초과 |

추천 B. 이유: "다른 회사 권한으로 접근 거부" 시험이 헤더 조작이 아닌 실제 인증된 신원에 대해 이뤄진다. 시간이 부족하면 A로 낮추고 한계를 기록한다.

### D5. OpenBao 권한 경계 **[AI 결정, 검토 요청]**

| 주체 | 인증 | 허용 | 거부(시험 대상) |
|---|---|---|---|
| root 토큰 | init 출력 | 초기 설정에만 사용 후 보관. **앱에 주지 않음** | |
| 관리자(`kms-admin` 정책) | 토큰 | `transit/keys/*` 생성, 설정, 회전 | export, backup(1회차에는 아무도 허용하지 않음) |
| 앱(`app-crypto` 정책) | 토큰(1회차), AppRole은 후속 | `transit/datakey/plaintext/tenant-*-kek`, `transit/decrypt/tenant-*-kek` (update) | `transit/keys/*/rotate`, `transit/keys/*/config`, `transit/export/*`, `sys/*` |

- Transit 키는 `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false`로 만든다. **[확인됨]** `exportable`과 `allow_plaintext_backup`은 한 번 켜면 끌 수 없다.
- 앱 토큰 하나가 두 회사 KEK를 모두 쓸 수 있다. 따라서 **회사 간 경계는 앱의 인가 로직과 AAD가 지키고, OpenBao는 관리 작업과 업무 작업을 나누는 경계**를 지킨다. 회사별 앱 토큰 분리는 후속 비교 과제로 남긴다.

### D6. KMS 장애 시 초기 동작 **[AI 결정 — 기준 문서의 요구사항]**

- 1회차에는 캐시가 없으므로 OpenBao에 연결할 수 없거나 sealed 상태면 **암호화와 복호화 모두 실패(503)**. 평문 반환, 우회 경로, 무조건 허용 fallback은 만들지 않는다.
- 오류 응답에는 `reason_code`(`KMS_UNAVAILABLE`, `DECRYPT_FAILED`, `FORBIDDEN_TENANT` 등)만 넣고, 키, 토큰, 원문은 넣지 않는다.

---

## 4. 비교안 — Transit에서 직접 연산 (구현하지 않음, 비교만)

| 항목 | 기본안: 앱에서 AES-GCM (envelope) | 비교안: `transit/encrypt`·`decrypt` 직접 호출 |
|---|---|---|
| 평문 DEK 위치 | 앱 메모리(캐시하면 더 오래 머무름) | 앱에 오지 않음 |
| KMS 호출 | 1회차: 복호화마다 unwrap. 2회차: 캐시하면 줄어듦 | 업무 요청마다 1회 |
| KMS 감사 범위 | 캐시를 쓰면 개별 업무 요청이 KMS 로그에 안 남음 | 모든 연산 요청이 남음 |
| 앱 권한의 의미 | unwrap 권한 = 해당 KEK로 감싼 모든 DEK를 풀 수 있음 | decrypt 권한 = 해당 키로 만든 모든 암호문을 풀 수 있음 |

---

## 5. 1회차 완료 기준과 시험 목록

| ID | 시나리오 | 기대 결과 | 우선순위 |
|---|---|---|---|
| ENV-01 | `docker compose up` → init/unseal 스크립트 → `docker compose restart openbao` → unseal | 재시작 후에도 Transit 키가 남아 있음(Raft 영속성) | 필수 |
| T1-01 | 회사 A 사용자가 자기 레코드 복호화 | 200, 값이 시드 값과 같음(테스트에서 해시로 비교) | 필수 |
| T1-02 | DB에서 `ct`의 1바이트를 바꾼 뒤 복호화 | 거부(`DECRYPT_FAILED`), 평문 없음 | 필수 |
| T1-03 | 회사 B 사용자가 회사 A 레코드 요청 | 403 `FORBIDDEN_TENANT`, OpenBao 호출 없음 | 필수 |
| T1-04 | 레코드 X의 `nonce, ct`를 레코드 Y에 복사 | AAD 불일치로 거부 | 선택 |
| T1-05 | 앱 토큰으로 datakey/decrypt 시도, rotate 시도 | 앞의 둘은 200, rotate는 403 | 선택(이월 가능) |
| T1-06 | OpenBao 중지(또는 seal) 후 복호화 | 503 `KMS_UNAVAILABLE`, fallback 없음 | 선택 |

**1회차 완료 = ENV-01 + T1-01 + T1-02 또는 T1-03 중 하나 이상**, 그리고 `results/session1/`에 비민감 증거(요청 경로, 응답 코드, reason_code, record_id, dek_id, KEK 버전)를 남긴다.

### 예상 소요와 범위 축소안

| 작업 | 예상 | 줄이는 방법 |
|---|---|---|
| Compose, OpenBao init/unseal, 정책, 키 생성 스크립트 | 60~80분 | 정책을 앱 정책 하나로 시작 |
| Spring 앱(암복호화 API, DEK 발급·unwrap, 인가) | 50~70분 | D4를 A안으로 낮춤 |
| 시드 데이터, pytest, 증거 저장 | 30~40분 | 회사당 20건으로 줄임 |
| 문서(TESTS.md, 이 문서 갱신) | 15~20분 | |

솔직히 3시간 안에 필수 항목을 끝내는 것도 빠듯하다. 선택 항목은 2회차로 넘어갈 가능성이 높다.

---

## 6. 로컬 한정 약한 설정 (기록)

| 설정 | 이유 | 운영에서는 |
|---|---|---|
| OpenBao listener `tls_disable = true` | 로컬 실습 단순화, 포트는 127.0.0.1에만 | TLS 필수 |
| unseal 키 1개(`-key-shares=1`) | 실습 단순화 | 여러 키로 나눠 여러 사람이 보관, 또는 자동 unseal |
| 앱 인증이 정적 토큰 | AppRole 등은 후속 | 짧은 수명 토큰과 자동 갱신 |
| PostgreSQL 비밀번호를 `.env`로 | `.gitignore`에 포함 | 비밀 관리 시스템 |

## 7. 남은 문제

- Java에서 `byte[]` DEK를 다 쓴 뒤 0으로 지우더라도 JVM 복사본, `SecretKeySpec` 내부 사본까지 지운다는 보장은 없다. 기준 문서대로 메모리 덤프는 검증하지 않고, 데이터 흐름으로만 판단한다.
- `datakey`의 `associated_data` 지원 여부는 **[미확인]** → 1회차에는 DEK wrap에 AAD를 쓰지 않는다.
- Spring Boot 버전과 OpenBao Java 클라이언트를 쓸지(또는 `RestClient`로 직접 호출할지)는 구현 시 정한다. **[AI 결정 예정]** 의존성을 줄이려고 `RestClient` 직접 호출 쪽으로 기울어 있다.
