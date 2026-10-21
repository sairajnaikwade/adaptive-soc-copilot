-- ============================================================
-- SOC CoPilot — PostgreSQL Schema
-- Run via: node src/db/migrate.js
-- ============================================================

-- Enable pgcrypto for gen_random_uuid()
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ---- clients -----------------------------------------------
-- Represents an organization/company using SOC CoPilot.
-- Super Admin belongs to no client (client_id = NULL).
CREATE TABLE IF NOT EXISTS clients (
  id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  name        VARCHAR(255) NOT NULL,
  is_active   BOOLEAN     NOT NULL DEFAULT TRUE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---- users -------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id       UUID        REFERENCES clients(id) ON DELETE SET NULL,
  name            VARCHAR(255) NOT NULL,
  email           VARCHAR(320) NOT NULL,
  password_hash   TEXT        NOT NULL,
  role            VARCHAR(20)  NOT NULL CHECK (role IN ('SUPER_ADMIN','ADMIN','ANALYST')),
  is_active       BOOLEAN     NOT NULL DEFAULT TRUE,
  last_login_at   TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Scoped account uniqueness:
-- Non-Super Admin: unique per (email, role, organization)
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_role_client 
  ON users (LOWER(email), role, client_id) 
  WHERE client_id IS NOT NULL;

-- Super Admin: unique per (email, role) with client_id IS NULL
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_role_super_admin 
  ON users (LOWER(email), role) 
  WHERE client_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_users_email     ON users(LOWER(email));
CREATE INDEX IF NOT EXISTS idx_users_client_id ON users(client_id);
CREATE INDEX IF NOT EXISTS idx_users_role      ON users(role);

-- ---- websites ----------------------------------------------
CREATE TABLE IF NOT EXISTS websites (
  id                      UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id               UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  website_id              VARCHAR(20)  UNIQUE NOT NULL,
  website_name            VARCHAR(255) NOT NULL,
  name                    VARCHAR(255) NOT NULL,
  website_url             VARCHAR(2048) NOT NULL,
  website_type            VARCHAR(50)  NOT NULL DEFAULT 'Web Application',
  description             TEXT,
  environment             VARCHAR(20)  NOT NULL DEFAULT 'Production',
  status                  VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE','DISABLED')),
  integration_status      VARCHAR(20)  NOT NULL DEFAULT 'PENDING'
                            CHECK (integration_status IN ('CONNECTED','PENDING','DISCONNECTED','REVOKED')),
  api_key_hash            TEXT,
  api_key_prefix          VARCHAR(30),
  secret_key_hash         TEXT,
  last_event_at           TIMESTAMPTZ,
  credentials_created_at  TIMESTAMPTZ,
  credentials_revoked_at  TIMESTAMPTZ,
  created_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_websites_client_id          ON websites(client_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_websites_website_id  ON websites(website_id);
CREATE INDEX IF NOT EXISTS idx_websites_api_key_hash       ON websites(api_key_hash);
CREATE INDEX IF NOT EXISTS idx_websites_integration_status ON websites(integration_status);

-- ---- otp_verifications -------------------------------------
-- Stores one active OTP record per user per login attempt.
-- OTP value itself is stored as a bcrypt hash.
CREATE TABLE IF NOT EXISTS otp_verifications (
  id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  otp_hash      TEXT        NOT NULL,
  expires_at    TIMESTAMPTZ NOT NULL,
  attempt_count INTEGER     NOT NULL DEFAULT 0,
  verified      BOOLEAN     NOT NULL DEFAULT FALSE,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_otp_user_id ON otp_verifications(user_id);

-- ---- refresh_tokens ----------------------------------------
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  TEXT        NOT NULL,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rt_user_id ON refresh_tokens(user_id);

-- ---- audit_logs --------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
  id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     UUID        REFERENCES users(id) ON DELETE SET NULL,
  event_type  VARCHAR(50)  NOT NULL,
  ip_address  VARCHAR(45),
  metadata    JSONB,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_user_id    ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_logs(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);

-- ---- security_events ---------------------------------------
-- Telemetry and security events ingested from protected client web applications.
-- Strict tenant isolation via client_id. Telemetry is sanitized (no credentials stored).
CREATE TABLE IF NOT EXISTS security_events (
  id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  event_id        VARCHAR(100) NOT NULL,
  website_id      VARCHAR(50)  NOT NULL,
  client_id       UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  event_type      VARCHAR(100) NOT NULL,
  timestamp       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  user_id         VARCHAR(255),
  role            VARCHAR(100),
  resource_type   VARCHAR(100),
  endpoint        VARCHAR(500),
  method          VARCHAR(20),
  result          VARCHAR(50)  NOT NULL DEFAULT 'UNKNOWN',
  severity        VARCHAR(20)  NOT NULL DEFAULT 'LOW'
                    CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  status          VARCHAR(30)  NOT NULL DEFAULT 'NEW'
                    CHECK (status IN ('NEW', 'INVESTIGATING', 'FLAGGED', 'ESCALATED', 'RESOLVED', 'FALSE_POSITIVE')),
  ip_address      VARCHAR(45),
  user_agent      TEXT,
  metadata        JSONB        NOT NULL DEFAULT '{}'::jsonb,
  flag_reason     TEXT,
  flagged_by      UUID         REFERENCES users(id) ON DELETE SET NULL,
  flagged_at      TIMESTAMPTZ,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sec_events_client_id  ON security_events(client_id);
CREATE INDEX IF NOT EXISTS idx_sec_events_website_id ON security_events(website_id);
CREATE INDEX IF NOT EXISTS idx_sec_events_event_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_sec_events_timestamp  ON security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_user_id    ON security_events(user_id);
CREATE INDEX IF NOT EXISTS idx_sec_events_result     ON security_events(result);
CREATE INDEX IF NOT EXISTS idx_sec_events_severity   ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_sec_events_status     ON security_events(status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sec_events_client_event_id ON security_events(client_id, event_id);

