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
