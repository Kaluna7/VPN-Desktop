CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           CITEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    display_name    TEXT NOT NULL DEFAULT '',
    role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    disabled_at     TIMESTAMPTZ,
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id       UUID NOT NULL,
    refresh_hash    TEXT NOT NULL UNIQUE,
    user_agent      TEXT NOT NULL DEFAULT '',
    ip_addr         TEXT,
    expires_at      TIMESTAMPTZ NOT NULL,
    replaced_by     UUID REFERENCES sessions(id) ON DELETE SET NULL,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_family_idx ON sessions(family_id);

CREATE TABLE IF NOT EXISTS devices (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    platform          TEXT NOT NULL CHECK (platform IN ('windows','linux','macos','android','ios')),
    public_key        TEXT NOT NULL,
    device_token_hash TEXT,
    last_seen_at      TIMESTAMPTZ,
    revoked_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, public_key)
);
CREATE INDEX IF NOT EXISTS devices_user_idx ON devices(user_id);
CREATE INDEX IF NOT EXISTS devices_token_idx ON devices(device_token_hash);

CREATE TABLE IF NOT EXISTS vpn_servers (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    country_code    TEXT NOT NULL,
    city            TEXT NOT NULL,
    hostname        TEXT NOT NULL,
    endpoint        TEXT NOT NULL,
    port            INTEGER NOT NULL DEFAULT 51820,
    subnet          CIDR NOT NULL UNIQUE,
    gateway_ip      INET NOT NULL,
    dns_servers     INET[] NOT NULL DEFAULT '{}',
    public_key      TEXT NOT NULL,
    mtu             INTEGER NOT NULL DEFAULT 1420,
    egress_ip       TEXT,
    agent_url       TEXT NOT NULL,
    agent_cert_fp   TEXT NOT NULL,
    max_peers       INTEGER NOT NULL DEFAULT 250,
    load_percent    SMALLINT NOT NULL DEFAULT 0 CHECK (load_percent BETWEEN 0 AND 100),
    status          TEXT NOT NULL DEFAULT 'offline'
                    CHECK (status IN ('online','degraded','offline','maintenance')),
    status_field    TEXT NOT NULL DEFAULT 'active'
                    CHECK (status_field IN ('active','disabled')),
    last_health_at  TIMESTAMPTZ,
    latency_ms      INTEGER,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS server_peers (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id         UUID NOT NULL REFERENCES vpn_servers(id) ON DELETE CASCADE,
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id         UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    public_key        TEXT NOT NULL,
    preshared_key     TEXT NOT NULL,
    assigned_ip       INET NOT NULL UNIQUE,
    state             TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','suspended','revoked')),
    session_id        UUID,
    locked_at         TIMESTAMPTZ,
    last_handshake_at TIMESTAMPTZ,
    rx_bytes          BIGINT NOT NULL DEFAULT 0,
    tx_bytes          BIGINT NOT NULL DEFAULT 0,
    revoked_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (server_id, public_key),
    UNIQUE (server_id, device_id)
);
CREATE INDEX IF NOT EXISTS server_peers_server_idx ON server_peers(server_id) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS server_peers_device_idx ON server_peers(device_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id              BIGSERIAL PRIMARY KEY,
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_ip        TEXT,
    action          TEXT NOT NULL,
    target_type     TEXT NOT NULL DEFAULT '',
    target_id       TEXT NOT NULL DEFAULT '',
    outcome         TEXT NOT NULL CHECK (outcome IN ('success','failure')),
    detail          JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_log_at_idx ON audit_log(at DESC);
CREATE INDEX IF NOT EXISTS audit_log_actor_idx ON audit_log(actor_user_id, at DESC);
