-- crypto-lab 스키마. 관리자 계정으로 `python scripts/lab.py migrate`가 실행한다 (반복 실행해도 안전)
-- 앱은 이 파일을 실행하지 않으며 테이블을 만들거나 바꿀 권한이 없다.
-- 평문 데이터 키와 업무 원문은 저장하지 않는다.

CREATE TABLE IF NOT EXISTS tenant (
    tenant_id   TEXT PRIMARY KEY,
    kek_name    TEXT NOT NULL UNIQUE          -- OpenBao Transit 키 이름
);

-- 회사마다 KMS 를 고르던 칸은 없앴다. 새 데이터 키의 KMS 는 앱 설정 lab.new-key-kms 하나로 정한다 (DESIGN.md 11.2절)
ALTER TABLE tenant DROP COLUMN IF EXISTS kms_id;

-- 회사 긴급 차단. 값이 있으면 이 회사 자료의 조회와 저장을 모두 거부한다. 앱 계정은 바꿀 수 없다
ALTER TABLE tenant ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMPTZ;
ALTER TABLE tenant ADD COLUMN IF NOT EXISTS blocked_reason TEXT
    CONSTRAINT tenant_block_reason CHECK ((blocked_at IS NULL) = (blocked_reason IS NULL));

INSERT INTO tenant (tenant_id, kek_name) VALUES
    ('tenant-a', 'tenant-a-kek'),
    ('tenant-b', 'tenant-b-kek'),
    ('tenant-c', 'tenant-c-kek')     -- 키 교체 시험용
ON CONFLICT (tenant_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS app_user (
    actor_id        TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenant (tenant_id),
    api_key_sha256  TEXT NOT NULL UNIQUE,     -- API 키 원문은 저장하지 않는다
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 역할 (DESIGN.md 17.4절). MEMBER 는 문서만, OPERATOR 는 회사 설정만 다룬다. 앱 계정은 바꿀 수 없다
ALTER TABLE app_user ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'MEMBER'
    CONSTRAINT app_user_role CHECK (role IN ('MEMBER', 'OPERATOR'));

-- 회사 설정. 앱은 허용된 칸 하나씩만 고친다. 앱이 모르는 칸이 들어 있을 수 있다
CREATE TABLE IF NOT EXISTS tenant_setting (
    tenant_id   TEXT PRIMARY KEY REFERENCES tenant (tenant_id),
    settings    JSONB NOT NULL CHECK (jsonb_typeof(settings) = 'object'),
    version     INT NOT NULL DEFAULT 1,       -- 고칠 때마다 1씩 오른다. 읽은 뒤에 바뀌었는지 확인하는 값
    updated_by  TEXT NOT NULL DEFAULT 'migrate',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO tenant_setting (tenant_id, settings)
SELECT tenant_id, '{"print_limit": 100, "retention_days": 365, "beta_viewer": {"enabled": true}}' FROM tenant
ON CONFLICT (tenant_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS dek (
    dek_id          UUID PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenant (tenant_id),
    generation      INT  NOT NULL,            -- 앱이 관리하는 DEK 세대 (KEK 버전과 별개)
    kek_name        TEXT NOT NULL,
    kek_version     INT  NOT NULL,            -- wrap할 때 쓰인 KEK 버전 (wrapped_dek 접두사와 같음)
    wrapped_dek     TEXT NOT NULL,            -- "vault:vN:..." 형식, KEK로 감싼 DEK
    status          TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
    encrypt_count   BIGINT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, generation)
);

-- 이 데이터 키를 잠근 KMS (앱 설정 lab.kms.<kms_id> 와 같은 이름). 풀 때는 반드시 이 KMS 로 보낸다
ALTER TABLE dek ADD COLUMN IF NOT EXISTS kms_id TEXT;
UPDATE dek SET kms_id = 'openbao-main' WHERE kms_id IS NULL;
ALTER TABLE dek ALTER COLUMN kms_id SET NOT NULL;

-- 회사마다 ACTIVE DEK는 최대 1개
CREATE UNIQUE INDEX IF NOT EXISTS dek_one_active_per_tenant ON dek (tenant_id) WHERE status = 'ACTIVE';

CREATE TABLE IF NOT EXISTS record (
    record_id   UUID PRIMARY KEY,             -- 암호화 전에 앱이 생성 (AAD에 포함)
    tenant_id   TEXT NOT NULL REFERENCES tenant (tenant_id),
    field_name  TEXT NOT NULL,
    dek_id      UUID NOT NULL REFERENCES dek (dek_id),
    fmt_ver     SMALLINT NOT NULL,
    nonce       BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ct          BYTEA NOT NULL,               -- AES-GCM 암호문 || 16바이트 tag
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS record_tenant_idx ON record (tenant_id);

-- K01: 업무 문서 번호. 회사 안에서만 유일하다 (두 회사가 같은 번호를 가질 수 있다)
-- 기존 행은 지우지 않고 record_id로 만든 번호를 채운다. 반복 실행해도 안전하다.
ALTER TABLE record ADD COLUMN IF NOT EXISTS doc_no TEXT;
UPDATE record SET doc_no = 'R-' || record_id WHERE doc_no IS NULL;
ALTER TABLE record ALTER COLUMN doc_no SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS record_doc_no_per_tenant ON record (tenant_id, doc_no);

-- 예외 허가: 다른 회사 자료를 특별한 경우에만 읽게 한다 (DESIGN.md 9.2절)
-- 같은 그룹사라는 이유로 자동 허가하지 않는다. 앱 계정은 조회만 할 수 있다.
CREATE TABLE IF NOT EXISTS access_grant (
    grant_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id          TEXT NOT NULL REFERENCES app_user (actor_id),    -- 누가
    target_tenant_id  TEXT NOT NULL REFERENCES tenant (tenant_id),     -- 어느 회사를
    action            TEXT NOT NULL CHECK (action = 'READ'),
    resource_type     TEXT NOT NULL,                                   -- 업무 자료 종류 (record.field_name)
    scope             TEXT NOT NULL CHECK (scope IN ('ONE', 'ALL')),
    doc_no            TEXT,
    reason            TEXT NOT NULL CHECK (btrim(reason) <> ''),
    granted_by        TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ,
    CONSTRAINT grant_scope_doc CHECK ((scope = 'ONE') = (doc_no IS NOT NULL)),
    CONSTRAINT grant_not_self CHECK (granted_by <> actor_id),
    CONSTRAINT grant_period CHECK (expires_at > created_at AND expires_at <= created_at
        + CASE scope WHEN 'ALL' THEN interval '24 hours' ELSE interval '30 days' END)
);

CREATE INDEX IF NOT EXISTS access_grant_lookup ON access_grant (actor_id, target_tenant_id);

-- 업무 감사 기록 (DESIGN.md 16절). 앱은 추가만 할 수 있고, 읽기는 lab_audit 계정으로만 한다.
-- 원문, 키, 토큰은 넣지 않는다. 다른 표를 가리키지 않으므로 사용자를 지워도 기록은 남는다.
CREATE TABLE IF NOT EXISTS audit_event (
    event_id          UUID PRIMARY KEY,
    at                TIMESTAMPTZ NOT NULL,
    request_id        UUID,                   -- 응답 헤더 X-Request-Id 와 같은 값. 내부 작업이면 NULL
    instance_id       TEXT NOT NULL,
    actor_id          TEXT,                   -- 인증에 실패했으면 NULL
    actor_type        TEXT NOT NULL,
    tenant_id         TEXT,                   -- 요청한 사람의 회사
    action            TEXT NOT NULL,
    target_tenant_id  TEXT,                   -- 다른 회사 자료를 요청했을 때의 대상 회사
    target_id         TEXT,
    doc_no            TEXT,
    result            TEXT NOT NULL CHECK (result IN ('ALLOW', 'DENY', 'ERROR')),
    reason_code       TEXT,
    detail            JSONB NOT NULL          -- 키 버전, 캐시 적중, KMS 호출, 허가 번호 등
);

CREATE INDEX IF NOT EXISTS audit_event_at ON audit_event (at);
CREATE INDEX IF NOT EXISTS audit_event_actor ON audit_event (actor_id, at);
CREATE INDEX IF NOT EXISTS audit_event_doc ON audit_event (doc_no, at);

-- 이미 쓴 본인확인 결과의 번호 (DESIGN.md 17.2절). 같은 결과로 두 번 로그인할 수 없게 한다. 만료되고 1시간이 지나면 지운다
CREATE TABLE IF NOT EXISTS used_login_token (
    token_id    TEXT PRIMARY KEY,
    expires_at  TIMESTAMPTZ NOT NULL
);

-- 본인확인을 통과한 사람에게 주는 대기표 (DESIGN.md 19.1절). 원문은 저장하지 않는다. OTP 숫자까지 맞으면 지우고 세션을 만든다
CREATE TABLE IF NOT EXISTS login_ticket (
    ticket_sha256  TEXT PRIMARY KEY,
    actor_id       TEXT NOT NULL REFERENCES app_user (actor_id),
    expires_at     TIMESTAMPTZ NOT NULL
);

-- OTP 등록 번호 (DESIGN.md 19.2절). 관리자가 만들어 사용자에게 준다. 앱은 확인하고 썼다고 표시할 수만 있다
CREATE TABLE IF NOT EXISTS otp_enroll_code (
    code_sha256  TEXT PRIMARY KEY,
    actor_id     TEXT NOT NULL REFERENCES app_user (actor_id),
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ
);

-- 등록한 OTP. 비밀 값은 OpenBao 의 auth-otp-kek 로 잠겨 있고, 다른 행으로 옮기면 풀리지 않는다 (DESIGN.md 19.5절)
CREATE TABLE IF NOT EXISTS otp_credential (
    credential_id   UUID PRIMARY KEY,         -- 등록할 때마다 새로 만드는 식별자. 잠글 때 사용자와 함께 묶는다
    actor_id        TEXT NOT NULL REFERENCES app_user (actor_id),
    status          TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACTIVE', 'REVOKED')),
    kms_id          TEXT NOT NULL,
    kek_name        TEXT NOT NULL,
    wrapped_secret  TEXT NOT NULL,
    last_step       BIGINT NOT NULL DEFAULT 0, -- 마지막으로 성공한 30초 구간의 번호. 이보다 뒤의 숫자만 받는다
    failed_count    INT NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    confirmed_at    TIMESTAMPTZ
);
-- 사용자마다 쓰는 등록과 확인을 기다리는 등록은 하나씩
CREATE UNIQUE INDEX IF NOT EXISTS otp_one_active ON otp_credential (actor_id) WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX IF NOT EXISTS otp_one_pending ON otp_credential (actor_id) WHERE status = 'PENDING';

-- 계정의 인증 상태 (DESIGN.md 21절). 앱이 회사, 역할, API 키를 고칠 수 없게 app_user 와 나눴다. 행이 없는 사용자는 로그인할 수 없다
CREATE TABLE IF NOT EXISTS account_auth (
    actor_id    TEXT PRIMARY KEY REFERENCES app_user (actor_id),
    status      TEXT NOT NULL DEFAULT 'ACTIVE',
    epoch       INT NOT NULL DEFAULT 1,       -- 세대 번호. 오르면 그 전의 세션, 대기표, 예외 허가를 쓸 수 없다
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE account_auth DROP CONSTRAINT IF EXISTS account_auth_status_check;
ALTER TABLE account_auth ADD CONSTRAINT account_auth_status_check CHECK (status IN ('ACTIVE', 'SUSPENDED', 'RECOVERING', 'DISABLED'));
-- 여기부터의 계정 정보(account_auth, app_user.role, access_grant)는 EAM 이 가진 원본의 사본이다. EAM 서비스만 고친다 (DESIGN.md 23절)
INSERT INTO account_auth (actor_id) SELECT actor_id FROM app_user ON CONFLICT DO NOTHING;

-- 만들어진 때의 세대 번호. 이 칸이 생기기 전의 대기표(0)는 쓸 수 없고, 허가는 첫 세대의 것으로 본다
ALTER TABLE login_ticket ADD COLUMN IF NOT EXISTS auth_epoch INT NOT NULL DEFAULT 0;
ALTER TABLE access_grant ADD COLUMN IF NOT EXISTS auth_epoch INT NOT NULL DEFAULT 1;
ALTER TABLE access_grant ALTER COLUMN auth_epoch DROP DEFAULT;

-- 기기 분실 신고와 승인
CREATE TABLE IF NOT EXISTS account_recovery (
    recovery_id     UUID PRIMARY KEY,
    actor_id        TEXT NOT NULL REFERENCES app_user (actor_id),    -- 신고한 사람이자 복구할 계정
    status          TEXT NOT NULL DEFAULT 'REPORTED' CHECK (status IN ('REPORTED', 'APPROVED', 'COMPLETED', 'CANCELLED')),
    reported_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    approved_by     TEXT REFERENCES app_user (actor_id),
    approved_at     TIMESTAMPTZ,
    approve_reason  TEXT,                     -- 본인이 맞는지 무엇으로 확인했는가
    completed_at    TIMESTAMPTZ,
    CONSTRAINT recovery_not_self CHECK (approved_by <> actor_id),
    CONSTRAINT recovery_approved CHECK (status NOT IN ('APPROVED', 'COMPLETED')
        OR (approved_by IS NOT NULL AND approved_at IS NOT NULL AND btrim(approve_reason) <> ''))
);
CREATE UNIQUE INDEX IF NOT EXISTS recovery_one_open ON account_recovery (actor_id) WHERE status IN ('REPORTED', 'APPROVED');

-- 복구용 등록 번호는 승인된 신고에 묶는다. 처음 등록할 때는 NULL
ALTER TABLE otp_enroll_code ADD COLUMN IF NOT EXISTS recovery_id UUID REFERENCES account_recovery (recovery_id);

-- 보낼 알림. 계정 변경과 함께 저장하고 lab.py notify 가 따로 보낸다. 받는 쪽은 event_id 로 중복을 거른다
CREATE TABLE IF NOT EXISTS notice (
    event_id     UUID PRIMARY KEY,
    actor_id     TEXT NOT NULL,
    kind         TEXT NOT NULL,
    recovery_id  UUID,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts     INT NOT NULL DEFAULT 0,
    sent_at      TIMESTAMPTZ
);

-- 서비스를 열어도 되는가 (DESIGN.md 22.2절). 한 줄만 있고 앱은 조회만 한다. 복원 스크립트가 앱을 켜기 전에 hold 를 true 로 바꾼다
CREATE TABLE IF NOT EXISTS service_state (
    only_row   BOOLEAN PRIMARY KEY DEFAULT true CHECK (only_row),
    hold       BOOLEAN NOT NULL,
    reason     TEXT,
    verified   TEXT,                          -- 복원한 문서를 확인한 결과 (complete, past 등)
    backup_at  TIMESTAMPTZ,                   -- 복원한 백업을 받은 시각
    opened_at  TIMESTAMPTZ                    -- 이 시각 전에 발급된 본인확인 결과는 받지 않는다
);
INSERT INTO service_state (hold) VALUES (false) ON CONFLICT DO NOTHING;

-- 로그인 세션. Spring Session 이 정한 표 모양 그대로다 (org/springframework/session/jdbc/schema-postgresql.sql)
CREATE TABLE IF NOT EXISTS spring_session (
    primary_id             CHAR(36) NOT NULL,
    session_id             CHAR(36) NOT NULL,
    creation_time          BIGINT NOT NULL,   -- 1970년부터의 밀리초
    last_access_time       BIGINT NOT NULL,
    max_inactive_interval  INT NOT NULL,      -- 초
    expiry_time            BIGINT NOT NULL,
    principal_name         VARCHAR(100),      -- 로그인한 사용자
    CONSTRAINT spring_session_pk PRIMARY KEY (primary_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS spring_session_ix1 ON spring_session (session_id);
CREATE INDEX IF NOT EXISTS spring_session_ix2 ON spring_session (expiry_time);
CREATE INDEX IF NOT EXISTS spring_session_ix3 ON spring_session (principal_name);

CREATE TABLE IF NOT EXISTS spring_session_attributes (
    session_primary_id  CHAR(36) NOT NULL,
    attribute_name      VARCHAR(200) NOT NULL,
    attribute_bytes     BYTEA NOT NULL,
    CONSTRAINT spring_session_attributes_pk PRIMARY KEY (session_primary_id, attribute_name),
    CONSTRAINT spring_session_attributes_fk FOREIGN KEY (session_primary_id) REFERENCES spring_session (primary_id) ON DELETE CASCADE
);
