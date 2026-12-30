-- 계정 DB (DESIGN.md 23절). 계정의 원본과 변경 요청 기록. `python scripts/lab.py eam` 이 관리자 계정으로 실행한다.

CREATE TABLE IF NOT EXISTS account (
    actor_id    TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    role        TEXT NOT NULL CHECK (role IN ('MEMBER', 'OPERATOR')),
    status      TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'RECOVERING', 'DISABLED')),
    epoch       INT NOT NULL DEFAULT 1,       -- 세대 번호. 오르면 그 전의 세션, 대기표, 예외 허가를 쓸 수 없다
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 다른 회사 자료를 읽을 수 있는 예외 허가. 규칙은 업무 DB 의 사본과 같다
CREATE TABLE IF NOT EXISTS access_grant (
    grant_id          UUID PRIMARY KEY,
    actor_id          TEXT NOT NULL REFERENCES account (actor_id),
    target_tenant_id  TEXT NOT NULL,
    action            TEXT NOT NULL CHECK (action = 'READ'),
    resource_type     TEXT NOT NULL,
    scope             TEXT NOT NULL CHECK (scope IN ('ONE', 'ALL')),
    doc_no            TEXT,
    reason            TEXT NOT NULL CHECK (btrim(reason) <> ''),
    granted_by        TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ,
    auth_epoch        INT NOT NULL,
    CONSTRAINT grant_scope_doc CHECK ((scope = 'ONE') = (doc_no IS NOT NULL)),
    CONSTRAINT grant_not_self CHECK (granted_by <> actor_id),
    CONSTRAINT grant_period CHECK (expires_at > created_at AND expires_at <= created_at
        + CASE scope WHEN 'ALL' THEN interval '24 hours' ELSE interval '30 days' END)
);

-- 긴급 차단한 회사. 풀면 행을 지운다. 언제 누가 막고 풀었는지는 change_log 에 남는다
CREATE TABLE IF NOT EXISTS tenant_block (
    tenant_id   TEXT PRIMARY KEY,
    reason      TEXT NOT NULL CHECK (btrim(reason) <> ''),
    blocked_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 변경 요청 기록. 거부한 것도 남긴다. 비밀 값은 넣지 않는다
CREATE TABLE IF NOT EXISTS change_log (
    change_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    change_key    TEXT NOT NULL,              -- 요청한 쪽이 붙인 번호. 같은 번호로 다시 보내면 한 번만 처리한다
    at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    request_id    UUID,                       -- 앱의 감사 기록(audit_event)과 같은 요청 번호
    caller        TEXT NOT NULL,              -- 어느 프로그램이 보냈나: app, admin
    requested_by  TEXT NOT NULL,              -- 누가 요청했나
    kind          TEXT NOT NULL,
    actor_id      TEXT,                       -- 누구의 계정인가. 회사 차단이면 비어 있다
    grant_id      UUID,
    reason        TEXT,
    before        JSONB,
    after         JSONB,
    result        TEXT NOT NULL CHECK (result IN ('ALLOW', 'DENY')),
    reason_code   TEXT,
    applied_at    TIMESTAMPTZ                 -- 업무 DB 의 사본에 쓴 시각. 허용했는데 비어 있으면 아직 반영되지 않은 것이다
);
ALTER TABLE change_log ALTER COLUMN actor_id DROP NOT NULL;
ALTER TABLE change_log ADD COLUMN IF NOT EXISTS tenant_id TEXT;  -- 회사 차단이면 그 회사
CREATE UNIQUE INDEX IF NOT EXISTS change_once ON change_log (change_key) WHERE result = 'ALLOW';
CREATE INDEX IF NOT EXISTS change_pending ON change_log (at) WHERE result = 'ALLOW' AND applied_at IS NULL;
CREATE INDEX IF NOT EXISTS change_actor ON change_log (actor_id, at);

-- 권한. 서비스 계정은 기록을 추가할 수만 있고, 고칠 수 있는 칸은 applied_at 뿐이다. 계정이나 기록을 지울 수 없다
REVOKE ALL ON DATABASE eam FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, eam_service;
GRANT CONNECT ON DATABASE eam TO eam_service;
GRANT USAGE ON SCHEMA public TO eam_service;
GRANT SELECT, INSERT, UPDATE ON account TO eam_service;
GRANT SELECT, INSERT, UPDATE (revoked_at) ON access_grant TO eam_service;
GRANT SELECT, INSERT, UPDATE (applied_at) ON change_log TO eam_service;
GRANT SELECT, INSERT, DELETE ON tenant_block TO eam_service;
