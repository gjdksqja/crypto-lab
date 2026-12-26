# TESTS.md — 시험 기록

상태 표기: `계획` / `구현` / `실험 통과` / `실험 실패` / `미검증`

## 실행 방법

```powershell
.venv\Scripts\python -m pytest tests -v --junitxml results/session1/junit.xml
```

사전 조건: `python scripts/lab.py all` 완료, OpenBao unsealed (`python scripts/lab.py status`).
단위 테스트(`app/src/test/.../AesGcmTest.java`, 5건)는 `docker compose build app-a`에서 자동 실행된다.

## 1회차 시나리오

| ID | 시나리오 | 기대 결과 | 실제 결과 | 상태 | 증거 |
|---|---|---|---|---|---|
| ENV-01 | 레코드 생성 → `docker compose restart openbao` → unseal → 키 조회·레코드 읽기 | 재시작 직후 sealed, unseal 후 KEK 버전 동일, 레코드 200 | sealed=true, latest_version 1→1, 200 | 실험 통과 | `ENV-01.json` |
| T1-01 | 시드 200건 중 20건을 같은 회사의 **다른 사용자**(amy, ben)가 읽음 | 200, 값이 시드 값과 같음 | 20/20 일치 | 실험 통과 | `T1-01.json` |
| T1-02 | DB에서 1비트 변조: ct 첫 바이트 / tag 마지막 바이트 / nonce | 500 `DECRYPT_FAILED`, 응답에 value 없음 | 3가지 모두 기대대로 | 실험 통과 | `T1-02-*.json` |
| T1-03 | 회사 B 사용자(bob)가 회사 A 레코드 요청 | 403 `FORBIDDEN_TENANT`, 감사 로그 `kms_ops=[]` | 403, `kms_ops=[]`, 소유자는 200 | 실험 통과 | `T1-03.json` |
| T1-03b | API 키 없음 / 틀린 키 | 401 `UNAUTHENTICATED` | 둘 다 401 | 실험 통과 | `T1-03b.json` |
| T1-04 | (1) 같은 회사·같은 DEK 레코드 X의 (nonce, ct)를 Y에 복사 (2) 회사 B 레코드의 (dek_id, nonce, ct)를 회사 A 레코드에 복사 | 둘 다 `DECRYPT_FAILED`, 원본 X는 200 | 기대대로 | 실험 통과 | `T1-04.json` |
| T1-05 | 앱 토큰·관리자 토큰으로 OpenBao 경로 11개 호출 | 앱: datakey·decrypt만 200, 나머지 403 / 관리자: 키 조회만 200, decrypt·datakey·export 403 | 11개 모두 기대대로, 키 버전 1 유지 | 실험 통과 | `T1-05.json` |
| T1-06 | OpenBao 중지 → 읽기·쓰기 / 시작(sealed) → 읽기 / unseal → 읽기 | 503 `KMS_UNAVAILABLE` ×3, 응답에 value 없음, unseal 후 200 | 기대대로 (6회 중 5회) | **실험 통과 (1회 실패, 아래)** | `T1-06.json` |

### 반복 실행 결과 (2026-12-06)

| 실행 | 결과 |
|---|---|
| 1 | 10 passed |
| 2 | **8 passed, 2 failed** (T1-06, ENV-01) |
| 3~6 | 10 passed (4회 연속) |

### 회귀 실행 결과 (2026-12-26, 비밀 폴더 이동 후)

| 실행 | 결과 | 증거 |
|---|---|---|
| 1~3 | 10 passed (3회 연속) | `runs/20261226T*/` |

- 앱은 2026-12-06에 만든 이미지로 실행했다. 현재 소스와의 차이는 `application.properties`의 주석 한 줄이다.
- **이미지 재빌드는 실패했다.** Norton이 HTTPS를 검사하면서 인증서를 `Norton Web/Mail Shield Root` 발급으로 바꾸고, 빌드 컨테이너의 Java는 이 발급자를 신뢰하지 않아 `PKIX path building failed`가 났다. PC와 컨테이너 양쪽에서 발급자를 확인했다. 인증서 검증을 끄는 우회는 하지 않았다. **해결(2026-12-26):** Norton 루트 인증서를 빌드 단계의 Java에만 등록해 재빌드했다. 실행 이미지에는 없음을 확인했다.
- 위 회귀 실행 때는 단위 테스트(`AesGcmTest`)를 다시 실행하지 못했다. 재빌드가 풀린 뒤 빌드 과정에서 통과했다.

## V2.1 시험 ID 대조 (2026-12-26)

기준: [보안 실습 V2.1](reference/crypto-system-lab-prompt-v2.1.md). `일부`는 V2.1 기준으로 통과가 아니다.

| V2.1 ID | 기존 시험 | 분류 | 빠진 것 |
|---|---|---|---|
| K01 | `test_k01.py` | 실험 통과 | |
| K02 | T1-03 | 실험 통과 | |
| K03 | T1-02, T1-04, `test_k03.py`, `AadBindingTest` | 실험 통과 | |
| K07 | T1-05 | 실험 통과 | |
| K04~K06, K08 | 없음 | 미구현 | 캐시, 키 세대 전환, App B |
| B01~B03 | 없음 | 미구현 | 백업, 격리 복원 |
| A01~A02 | 없음 | 미구현 | OpenBao 감사 장치, 탐지 규칙 (앱 업무 로그만 있음) |
| T·O·C·G | 없음 | 미구현 | 5~8회차 |

### K01 기대 결과 (구현 전에 작성, 2026-12-26)

두 회사가 같은 문서 번호를 하나씩 저장한다. 번호는 실행마다 `D7-<실행시각>`으로 만들어 기존 데이터를 지우지 않는다.

| 단계 | 기대 결과 |
|---|---|
| alice(회사 A)와 bob(회사 B)이 같은 번호로 저장 | 둘 다 201, `record_id`와 `dek_id`는 서로 다름 |
| alice가 같은 번호로 한 번 더 저장 | 409 `DOC_NO_CONFLICT`, 기존 본문 유지 |
| 앱 재시작 후 같은 회사의 다른 사용자(amy, ben)가 조회 | 각자 자기 회사 본문과 일치 |
| 회사 A에만 있는 번호를 bob이 조회 | 404, OpenBao 호출 0건 |
| DB 전체 덤프와 앱 로그에서 본문 표식 검색 | 0건 (문자열과 16진수 형태 모두) |

### K01 실행 결과 (2026-12-26, 실제 통합)

기대 결과 5개 항목이 모두 일치했다. 전체 시험 11건을 3회 연속 실행해 모두 통과했다. 증거: `results/session1/K01.json`, `runs/`.

- 원문 검색은 DB 덤프에서 문서 번호와 암호문(16진수)이 실제로 찾아지는지 먼저 확인한 뒤, 본문 표식이 0건임을 확인했다.
- 기존 레코드 288건은 지우지 않고 `doc_no`만 채웠다. 적용 전후의 암호문, nonce, DEK 참조 해시가 같았다.
- 확인하지 않은 것: 같은 번호의 **동시** 저장, 같은 회사 안에서 DB의 `doc_no`를 맞바꾸는 조작(DESIGN.md 9.1의 남은 문제).

### K03 기대 결과 (시험 작성 전에 기록, 2026-12-26)

정상 문서를 만든 뒤 DB에서 **한 항목만** 바꾸고 조회한다. 되돌리면 다시 읽혀야 한다. `kms_ops`를 보면 어느 단계에서 막혔는지 알 수 있다.

| DB에서 바꾼 것 | 기대 결과 | 막는 곳 |
|---|---|---|
| `field_name` | 500 `DECRYPT_FAILED`, unwrap 1회 | AES-GCM의 AAD 검증 |
| `record_id` | 500 `DECRYPT_FAILED`, unwrap 1회 | AES-GCM의 AAD 검증 |
| 같은 회사 다른 문서의 nonce와 암호문을 복사 | 500 `DECRYPT_FAILED`, unwrap 1회 | AES-GCM의 AAD 검증 |
| `tenant_id`를 회사 B로 | 500 `DECRYPT_FAILED`, unwrap 0회 | DEK의 회사 확인 (AAD까지 가지 않음) |
| `dek_id`를 회사 B의 DEK로 | 500 `DECRYPT_FAILED`, unwrap 0회 | DEK의 회사 확인 |
| `fmt_ver`를 2로 | 500 `DECRYPT_FAILED`, unwrap 0회 | 형식 버전 확인 |
| `doc_no` | **200, 정상 복호화** | 막지 않음. AAD에 넣지 않기로 한 값 |

앞단에서 막히는 항목과 `table`은 단위 시험(`AadBindingTest`)에서 키와 nonce를 그대로 두고 AAD만 한 항목씩 바꿔 확인한다. 같은 시험에서 AAD 없음, 회사만, 회사와 레코드까지 넣은 경우를 비교한다.

### K03 실행 결과 (2026-12-26, 단위 + 실제 통합)

기대 결과 7개 항목이 모두 일치했다. 단위 시험 14건(`AadBindingTest` 9, `AesGcmTest` 5)과 전체 통합 시험 12건이 통과했다. 증거: `results/session1/K03.json`.

| 1번 문서의 nonce와 암호문을 통째로 복사한 곳 | AAD 없음 | 회사만 | 회사 + 레코드 (현재) |
|---|---|---|---|
| 같은 회사의 다른 문서 | 풀림 | **풀림** | 거부 |
| 다른 회사 (같은 키라고 가정) | 풀림 | 거부 | 거부 |

- 거부 응답은 모두 `DECRYPT_FAILED` 하나다. AAD 불일치, 암호문 변조, 틀린 키를 구분하지 못하며, AAD로 "어느 회사에서 옮겨 온 데이터"인지 알아낼 수도 없다.
- 실제 앱에서 회사가 바뀐 경우는 AAD보다 먼저 DEK의 회사 확인에서 막힌다. AAD는 그 확인이 빠졌을 때의 다음 방어선이다.

**다음 작업 한 개: 앱의 DB 계정 권한 줄이기.** 그다음이 예외 허가(`access_grant`)다.

### 실패 기록: 2회차 실행의 T1-06, ENV-01

- **현상:** T1-06에서 OpenBao를 다시 시작해 unseal한 뒤에도 앱의 OpenBao 호출이 `KMS_UNAVAILABLE`(503)로 실패했다. 이어진 ENV-01은 첫 레코드 생성부터 실패했다. 약 10초 뒤에는 정상으로 돌아왔다.
- **확인한 것:** OpenBao 로그상 09:44:03에 unseal과 active 전환이 끝났고, 앱 실패는 09:44:09~10이었다. 따라서 OpenBao 준비 상태 문제는 아니다.
- **재현 시도:** restart 후 즉시 호출, stop/start 후 즉시 호출, 전체 실행 4회. 모두 재현되지 않았다. stop/start 전후 OpenBao 컨테이너 IP는 같았다(172.18.0.3).
- **가설 (미검증):**
  1. 앱(JDK HttpClient)의 커넥션 풀에 남은 끊긴 연결로 POST가 나가 실패했다(POST는 자동 재시도 안 함).
  2. 컨테이너 IP가 바뀌었는데 JVM DNS 캐시(기본 30초)가 옛 주소를 썼다.
- **조치:** `TransitClient`가 I/O 실패의 원인 예외 종류를 WARN 로그로 남기도록 했다. 실행별 증거 보관(`results/session1/runs/`)을 추가했다. 이전에는 원래 실패한 실행의 증거가 재실행에 덮어써졌다.
- **의미:** 장애 복구 직후에도 앱이 일정 시간 fail-closed로 남을 수 있다. 데이터 노출은 없지만 가용성 문제다. 2회차(캐시, 장애 시 동작)에서 재시도 정책과 함께 다시 다룬다.

## 검증하지 못한 범위

- 동시성: 두 요청이 동시에 첫 DEK를 만드는 경합(코드에 `DuplicateKeyException` 처리만 있고 시험 안 함), App B 없음
- rollback: 같은 레코드의 옛 (nonce, ct)로 되돌리는 공격은 막지 못함 (설계상 범위 밖, DESIGN.md D3)
- DEK 암호화 상한 도달(`DEK_EXHAUSTED`) 시험 안 함
- 평문 DEK의 메모리 잔존: `byte[]`는 0으로 지우지만 JCA 내부 사본은 확인하지 않음(기준 문서대로 메모리 덤프 검증 안 함)
- OpenBao Audit Device, 백업·복원, 키 회전 후 동작: 2~4회차
- 성능 수치: 측정하지 않음
