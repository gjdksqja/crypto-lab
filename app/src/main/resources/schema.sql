-- crypto-lab 스키마 (앱 기동 시 실행, 반복 실행해도 안전)
-- 평문 데이터 키와 업무 원문은 저장하지 않는다.

CREATE TABLE IF NOT EXISTS tenant (
    tenant_id   TEXT PRIMARY KEY,
    kek_name    TEXT NOT NULL UNIQUE          -- OpenBao Transit 키 이름
);

INSERT INTO tenant (tenant_id, kek_name) VALUES
    ('tenant-a', 'tenant-a-kek'),
    ('tenant-b', 'tenant-b-kek')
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
