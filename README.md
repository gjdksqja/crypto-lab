# crypto-lab — 암호화 시스템 검증 실습

상태(2026-12-31): V1(1~4회차)과 V2의 5~8회차, 계정 서비스(EAM) 분리 1단계 완료. 전체 시험 88건 통과. V2에 남은 것은 복원한 환경으로 실제 전환 → [TESTS.md](TESTS.md)
기준 문서: [보안 실습 V2.1](reference/crypto-system-lab-prompt-v2.1.md) (2026-12-26부터. 이전 기준과 환경 기록은 [PROJECT-PROMPT.md](PROJECT-PROMPT.md)) · 설계: [DESIGN.md](DESIGN.md) · 데이터 형태: [DATA-FORMAT.md](DATA-FORMAT.md) · **결정과 문제 해결 이력: [HISTORY.md](HISTORY.md)**

> 로컬 격리 실습 환경이다. 가상 데이터만 쓰며, 보안 인증이나 운영 수준의 안전성을 검증한 것이 아니다.
> 모든 포트는 `127.0.0.1`에만 열린다. OpenBao는 TLS 없이 동작한다(로컬 한정, DESIGN.md 6절).

## 구성

```text
사용자
  │
  ▼
중계 서버 [Spring Boot]
  │
  ▼
앱 A, B [Spring Boot] ──┬──▶ OpenBao          회사별 KEK로 데이터 키를 풀어 줌
                        ├──▶ 업무 DB          문서를 읽고 씀. 계정 정보 일부는 읽기만
                        └──▶ EAM [FastAPI]    계정을 바꿀 때만 HTTP로 요청
                               ├──▶ 계정 DB   원본을 고치고 요청을 기록
                               └──▶ 업무 DB   바뀐 계정 정보를 반영

백업   OpenBao + 업무 DB + 계정 DB ──▶ 암호화해서 Docker 밖에 보관
복원   백업 ──▶ 분리된 환경 ──▶ 계정 DB의 최신 계정과 맞춘 뒤에만 열림
```

시험은 PC의 pytest가 중계 서버(8090)나 앱(8081, 8082)으로 요청을 보낸다. 두 DB는 PC에 포트를 열지 않는다.

| 구성 요소 | 버전 |
|---|---|
| OpenBao | 2.7.3 (`openbao/openbao:2.7.3`) |
| PostgreSQL | 17 (`postgres:17-alpine`) |
| App | Spring Boot 4.2.0, Java 21 (Temurin), Gradle 9 (Docker 안에서 빌드) |
| EAM | Python 3.12, FastAPI 0.170.7, uvicorn 0.58.0, psycopg 3.3.11 |
| 테스트 | Python 3.12, pytest 8.4.2 |
| 실행 환경 | Windows 11 + WSL2 + Docker Desktop 4.101 (엔진 29.10.1) |

## 소스 위치

```text
C:\dev\crypto-lab
├─ compose.yaml                     # 컨테이너 8개 정의 (openbao, postgres, app-a, app-b, relay, relay-door, eam, eam-db)
├─ compose.restore.yaml             # 복원 환경에서만 덧붙이는 설정 (밖으로 나가는 길 차단)
├─ infra/openbao/
│  ├─ bao.hcl                       # OpenBao 서버 설정 (Raft, listener, 감사 장치)
│  └─ policies/
│     ├─ app-crypto.hcl             # 앱 토큰 정책: datakey, decrypt, OTP 전용 키로 잠그고 풀기만
│     ├─ kms-admin.hcl              # 관리자 정책: 키 생성·회전·설정, export/backup 거부
│     └─ backup.hcl                 # 백업 정책: 스냅샷만
├─ infra/postgres/                  # ★ schema.sql(테이블), app-role.sql(DB 계정 권한). lab.py migrate가 실행. restore-open.sql은 복원 뒤 권한 정리
├─ scripts/lab.py                   # 운영 스크립트: 초기화, unseal, 정책·토큰·키, 사용자, 시드
├─ scripts/otp_phone.py             # 휴대폰의 구글 OTP 앱에 등록하는 창 (.venv 의 python 으로 실행)
├─ scripts/audit_check.py           # ★ 앱과 OpenBao 의 감사 기록 맞춰 보기, 경보 규칙 D01·D02
├─ scripts/backup.py                # ★ 백업, 별도 환경에 복원, 원본과 비교, 정리하고 열기 (lab.py backup / restore / restore-open)
├─ eam/                             # ★ 계정 서비스. eam.py 하나가 전부. 계정 DB의 표와 권한은 infra/eam/schema.sql
├─ relay/                           # ★ 중계 서버 (별도 Spring Boot 앱). RelayController.java 하나가 전부
├─ app/                             # Spring Boot 앱
│  ├─ Dockerfile, build.gradle
│  └─ src/main/java/lab/crypto/
│     ├─ crypto/AesGcm.java         # ★ AES-256-GCM (JCA), nonce 생성
│     ├─ crypto/Aad.java            # ★ AAD 바이트열 구성 (길이 접두사)
│     ├─ kms/Kms.java, KmsRegistry.java  # ★ KMS 인터페이스, DB에 적힌 KMS 고르기
│     ├─ kms/TransitClient.java     # ★ OpenBao 호출: datakey 발급, unwrap, 토큰 연장
│     ├─ kms/TokenRenewer.java      # ★ 앱이 쓰는 토큰의 기간을 12시간마다 스스로 연장
│     ├─ dek/EncryptedWriter.java   # ★ 키 확인과 저장을 한 트랜잭션으로, 키가 바뀌면 다시 암호화
│     ├─ record/ReencryptJob.java   # ★ 옛 키 문서를 현재 키로 바꾸는 별도 작업
│     ├─ record/VerifyJob.java      # 문서를 모두 풀어 원본과 복원본을 비교하는 별도 작업
│     ├─ dek/DekCache.java          # ★ 푼 데이터 키 캐시 (1시간, 서버마다 따로)
│     ├─ dek/DekService.java        # ★ 회사별 DEK 세대: 생성, 조회, 암호화 건수 상한
│     ├─ record/RecordService.java  # ★ 암복호화 흐름, 인가(회사 일치) 확인 순서
│     ├─ record/RecordController.java  # API
│     ├─ auth/SecurityConfig.java   # Spring Security 필터 순서와 주소별 규칙
│     ├─ auth/CallerFilter.java     # ★ 누가 보냈는지 확인: 중계 서버 + 세션, 또는 API 키
│     ├─ auth/ServiceState.java     # ★ 복원한 뒤 정리가 끝날 때까지 모든 요청을 막음
│     ├─ auth/IdTokenVerifier.java  # ★ 본인확인 결과의 서명, 발급한 곳, 받을 곳, 유효기간 검사
│     ├─ auth/LoginController.java  # ★ 두 단계 로그인(본인확인 → 대기표 → OTP 숫자 → 세션), 로그아웃
│     ├─ auth/LoginTickets.java     # ★ 대기표: 만들기, 주인 확인, 한 번만 쓰기
│     ├─ auth/OtpCredentials.java   # ★ OTP 저장과 숫자 확인: 틀린 횟수 제한, 쓴 숫자 막기
│     ├─ auth/OtpEnrollController.java  # OTP 등록과 확인
│     ├─ auth/RecoveryController.java, Recoveries.java  # ★ 기기 분실 신고, 승인, 계정 다시 열기
│     ├─ auth/EamClient.java        # ★ 계정을 바꿀 때 EAM에 보내는 요청
│     ├─ auth/AccountController.java  # 운영자의 계정 정지와 해제
│     ├─ auth/Accounts.java         # ★ 사용자, 계정 상태와 세대 번호 조회
│     ├─ auth/Totp.java             # OTP 숫자 계산 (RFC 6238, java-otp)
│     ├─ setting/SettingService.java  # ★ 회사 설정 한 칸 수정 (낙관적 락, 감사 기록과 한 트랜잭션)
│     ├─ audit/AuditEvent.java, AuditLog.java  # ★ 감사 기록: DB 표에 저장, 못 남기면 문서를 막음
│     └─ web/                       # 오류 응답, request_id, reason_code
│  └─ src/main/resources/
│     └─ application.properties
│  └─ src/test/java/.../AesGcmTest.java  # 단위 테스트 (빌드 시 실행)
├─ tests/test_session1.py           # 1회차 시나리오 (T1-01 ~ T1-06, ENV-01)
├─ tests/idp.py                     # 본인확인 기관과 휴대폰 OTP 앱 모사
├─ results/session1/                # 비민감 증거 (최신 + runs/<실행시각>/)
└─ reference/                       # 기준 문서 원본 (수정하지 않음)

C:\dev\crypto-lab-secrets            # ⚠ 저장소 밖: unseal 키, root/관리자/앱/백업 토큰, API 키, DB 비밀번호, 백업을 푸는 개인키
C:\dev\crypto-lab-backups            # 저장소 밖: 암호화한 백업. 비밀 폴더가 없으면 풀 수 없다
```

★ = 보안 핵심 모듈 (검토 우선순위가 높음)

## 실행

사전 조건: Docker Desktop이 켜져 있어야 한다 (`docker version`에 Server가 표시되는지 확인).

```powershell
python scripts/lab.py all
```

처음 실행하면 다음을 순서대로 한다: 비밀 파일 생성 → OpenBao·PostgreSQL 기동 → OpenBao 초기화·unseal → Transit·정책·토큰·KEK 생성 → 앱 빌드·기동 → 사용자 7명 → 레코드 200건. 이미 된 단계는 건너뛴다.

테스트 (처음 한 번만 venv 준비):

```powershell
python -m venv .venv
```
```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
```
```powershell
.venv\Scripts\python -m pytest tests -v
```

## 재시작 · 종료

PC 재부팅, Docker Desktop이나 WSL 종료, `docker compose restart openbao` 뒤에는 OpenBao가 **sealed** 상태로 올라온다(자동 unseal 없음). 다음 명령으로 푼다.

```powershell
docker compose up -d
```
```powershell
python scripts/lab.py unseal
```

상태 확인:

```powershell
python scripts/lab.py status
```

OpenBao 토큰의 남은 기간 확인과 교체 (앱 토큰은 앱이 스스로 연장하지만, 30일 넘게 꺼 두면 만료된다):

```powershell
python scripts/lab.py tokens
```
```powershell
python scripts/lab.py token-rotate app
```

계정 DB만 백업 (몇 초, 자주):

```powershell
python scripts/lab.py backup-accounts
```

백업, 별도 환경에 복원, 권한을 정리하고 열기, 복원 환경 삭제 (원본은 계속 돈다):

```powershell
python scripts/lab.py backup
```
```powershell
python scripts/lab.py restore
```
```powershell
python scripts/lab.py restore-open
```
```powershell
python scripts/lab.py restore-down
```

종료 (데이터는 볼륨에 남는다):

```powershell
docker compose down
```

> **주의:** `openbao-init.json`(unseal 키)이나 `backup-private.pem`을 지우면 **기존 백업도 모두 풀 수 없다.** 백업을 남기려면 초기화 전에 비밀 폴더를 따로 복사해 둔다.

**완전 초기화** (OpenBao 키, DB 데이터 모두 삭제, 되돌릴 수 없음): `docker compose down -v` 후 `C:\dev\crypto-lab-secrets\`의 `openbao-init.json`, `kms-admin-token.json`, `app.env`, `api-keys.json`을 지우고 `python scripts/lab.py all`.

## 백업과 복원

```powershell
python scripts/lab.py backup
```
```powershell
python scripts/lab.py restore
```
```powershell
python scripts/lab.py restore-open
```
```powershell
python scripts/lab.py restore-down
```

`restore-open`은 살아 있는 계정 DB에서 최신 계정을 가져와 맞춘 뒤에 연다. 계정 DB도 잃었으면 `restore-open --accounts <계정 백업>`으로 지정한다. 장애보다 10분 넘게 오래된 계정 백업으로는 열리지 않는다.

`restore`는 원본을 켜 둔 채 별도 환경(앱 `127.0.0.1:8181`, 읽기만 가능)에 복원하고 원본과 비교한 결과를 보여 준다. 원본을 덮어쓰지 않는다. `restore-down`은 그 복원 환경만 지운다. 설계는 DESIGN.md 15절.

키와 DB는 같은 폴더의 것을 함께 쓴다. 키만 다른 백업에서 가져와야 하면 `restore --from <DB 백업> --keys <키 백업>`으로 지정한다. 못 읽는 문서가 있으면 `partial`로 판정한다.

예전 백업을 복원하면(`restore --from <백업>`) `past`로 판정하고, 빠진 문서 수와 다시 열린 권한을 보여 준다. 원본과 똑같은 `complete`가 아니면 명령은 실패 코드로 끝난다.

## 감사 기록 보기

```powershell
python scripts/lab.py audit --actor alice --hours 1
```
```powershell
python scripts/lab.py audit --failed
```

`--doc`(문서 번호), `--tenant`(자료를 가진 회사), `--request`(응답 헤더 `X-Request-Id`)로도 찾는다. 원본은 DB의 `audit_event` 표이고, 읽기만 되는 계정(`lab_audit`)으로 조회한다. 같은 내용이 앱 로그에도 남는다. **감사 표에 기록하지 못한 요청(`AUDIT_UNAVAILABLE`)은 앱 로그에서만 볼 수 있다:**

```powershell
docker compose logs app-a app-b --no-log-prefix | Select-String 'AUDIT_UNAVAILABLE'
```

앱 기록과 OpenBao 감사 기록을 맞춰 보고, 검토할 사건을 찾는다. 둘 다 알려 주기만 하고 아무것도 막지 않는다. 설계는 DESIGN.md 16.3, 16.4절.

```powershell
python scripts/lab.py audit-match --hours 1
```
```powershell
python scripts/lab.py audit-alerts --hours 24
```

## 주의

- 키 교체: `keys`, `rotate-kek`, `rewrap`, `switch-dek`, `reencrypt` (각각 `--tenant`). 순서는 DESIGN.md 13절. 시험은 `tenant-c`에서 한다. 다른 회사는 먼저 `backup`을 받고, 교체한 뒤에 한 번 더 받는다.
- DB에 직접 접속: `docker compose exec postgres sh -c 'psql -U $POSTGRES_USER -d $POSTGRES_DB'`
- 회사 긴급 차단: `python scripts/lab.py block --tenant tenant-b --reason "..."`, 해제는 `unblock --tenant tenant-b`.
- 계정 변경 요청 기록(EAM): `python scripts/lab.py changes [--actor alice]`, 역할 변경은 `set-role`, 퇴사 처리는 `disable`.
- 예외 허가: `python scripts/lab.py grant --help`, 목록은 `grants`, 회수는 `revoke --id <grant_id>`.
- 비밀 파일은 `C:\dev\crypto-lab-secrets\`, 백업은 `C:\dev\crypto-lab-backups\`에 둔다. 둘 다 저장소와 OneDrive 밖이다. 두 폴더는 현재 사용자, SYSTEM, 관리자 그룹만 접근할 수 있다.
- 백신이 `scripts/lab.py`를 의심스러운 동작으로 보고 격리할 수 있다(2026-12-27, Norton의 `IDP.Generic`). 이전 커밋과 비교해 바뀐 내용을 확인한 뒤 복원하고, 그 파일 하나만 예외로 등록한다.
- 백신이 HTTPS를 검사하는 PC에서는 앱 빌드가 `PKIX path building failed`로 실패할 수 있다. 그 백신의 루트 인증서(공개 부분)를 `C:\dev\crypto-lab-secrets\build-extra-ca.pem`에 두면 빌드 단계에서만 쓴다. 필요 없으면 빈 파일로 둔다.
- root 토큰은 초기 설정에만 쓰고 앱에는 주지 않는다. 앱은 `app-crypto` 정책 토큰만 쓴다.
