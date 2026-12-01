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
  response_url            VARCHAR(2048),
  response_secret         TEXT,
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
                    CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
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
-- Tenant-scoped listing/counting (newest first) and per-website lookups: ingestion duplicate
-- check, per-website event counts. Measured at 300k events: duplicate check 34ms -> 0.1ms.
CREATE INDEX IF NOT EXISTS idx_sec_events_client_ts         ON security_events(client_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_client_site_event ON security_events(client_id, website_id, event_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sec_events_client_event_id ON security_events(client_id, event_id);

-- ---------------------------------------------------------------------------
-- 8. Analyst Flags (Escalation & Review workflows between Analyst and Admin)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analyst_flags (
  id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id         UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  event_id          UUID         NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
  incident_ref      VARCHAR(50),
  raised_by         UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  severity          VARCHAR(20)  NOT NULL DEFAULT 'HIGH',
  reason            TEXT         NOT NULL,
  recommendation    VARCHAR(50)  NOT NULL DEFAULT 'CONTINUE_MONITORING',
  evidence          TEXT,
  status            VARCHAR(30)  NOT NULL DEFAULT 'SUBMITTED',
  reviewed_by       UUID         REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at       TIMESTAMPTZ,
  admin_notes       TEXT,
  action_taken      VARCHAR(100),
  action_result     TEXT,
  resolved_by       UUID         REFERENCES users(id) ON DELETE SET NULL,
  resolved_at       TIMESTAMPTZ,
  resolution_notes  TEXT,
  created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_analyst_flags_client  ON analyst_flags(client_id);
CREATE INDEX IF NOT EXISTS idx_analyst_flags_event   ON analyst_flags(event_id);
CREATE INDEX IF NOT EXISTS idx_analyst_flags_status  ON analyst_flags(status);
CREATE INDEX IF NOT EXISTS idx_analyst_flags_raised  ON analyst_flags(raised_by);
CREATE INDEX IF NOT EXISTS idx_analyst_flags_created ON analyst_flags(created_at DESC);

-- ---------------------------------------------------------------------------
-- 9. Investigation Notes (Forensic evidence timeline)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS investigation_notes (
  id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id       UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  event_id        UUID         NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
  author_id       UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content         TEXT         NOT NULL,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_inv_notes_event  ON investigation_notes(event_id);
CREATE INDEX IF NOT EXISTS idx_inv_notes_client ON investigation_notes(client_id);

-- ---------------------------------------------------------------------------
-- 10. Blocked Entities (Active Response IP & Account containment)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS blocked_entities (
  id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id         UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  website_id        VARCHAR(50)  DEFAULT 'ALL',
  target_type       VARCHAR(20)  NOT NULL CHECK (target_type IN ('IP', 'ACCOUNT')),
  target_value      VARCHAR(255) NOT NULL,
  reason            TEXT         NOT NULL,
  incident_ref      VARCHAR(50),
  blocked_by        UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at        TIMESTAMPTZ,
  is_active         BOOLEAN      NOT NULL DEFAULT TRUE,
  sync_status       VARCHAR(30)  NOT NULL DEFAULT 'PENDING_SYNC',
  sync_response     TEXT,
  last_synced_at    TIMESTAMPTZ,
  unblocked_by      UUID         REFERENCES users(id) ON DELETE SET NULL,
  unblocked_at      TIMESTAMPTZ,
  unblock_reason    TEXT,
  created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_blocked_entities_client  ON blocked_entities(client_id);
CREATE INDEX IF NOT EXISTS idx_blocked_entities_website ON blocked_entities(website_id);
CREATE INDEX IF NOT EXISTS idx_blocked_entities_target  ON blocked_entities(target_type, target_value);
CREATE INDEX IF NOT EXISTS idx_blocked_entities_active  ON blocked_entities(is_active);
CREATE INDEX IF NOT EXISTS idx_blocked_entities_expires ON blocked_entities(expires_at);

-- ---------------------------------------------------------------------------
-- 11. Incidents (Formal security cases & Critical Response workflow)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incidents (
  id                        UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id               VARCHAR(50)  NOT NULL,
  client_id                 UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  website_id                VARCHAR(50)  NOT NULL,
  title                     VARCHAR(255) NOT NULL,
  description               TEXT,
  severity                  VARCHAR(20)  NOT NULL DEFAULT 'HIGH' CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  status                    VARCHAR(30)  NOT NULL DEFAULT 'OPEN' CHECK (status IN (
                              'OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE',
                              'PENDING_ACKNOWLEDGEMENT', 'ACKNOWLEDGED', 'AUTO_BLOCKED', 'MANUALLY_BLOCKED', 'BLOCK_FAILED', 'BLOCKED'
                            )),
  risk_score                INTEGER      DEFAULT 75,
  threat_confidence         INTEGER      DEFAULT 80,
  target_user               VARCHAR(255),
  external_user_id          VARCHAR(255),
  source_ip                 VARCHAR(45),
  event_ids                 TEXT[]       DEFAULT '{}',
  alert_refs                TEXT[]       DEFAULT '{}',
  flag_ids                  UUID[]       DEFAULT '{}',
  assigned_to               UUID         REFERENCES users(id) ON DELETE SET NULL,
  assigned_admin_id         UUID         REFERENCES users(id) ON DELETE SET NULL,
  assigned_analyst_id       UUID         REFERENCES users(id) ON DELETE SET NULL,
  detected_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  acknowledgement_deadline  TIMESTAMPTZ,
  acknowledged_at           TIMESTAMPTZ,
  acknowledged_by           UUID         REFERENCES users(id) ON DELETE SET NULL,
  auto_block_triggered      BOOLEAN      NOT NULL DEFAULT FALSE,
  response_type             VARCHAR(50)  DEFAULT 'NONE',
  response_status           VARCHAR(50)  DEFAULT 'NONE',
  erp_response              JSONB        DEFAULT '{}'::jsonb,
  notification_state        JSONB        DEFAULT '{}'::jsonb,
  evidence                  JSONB        DEFAULT '{}'::jsonb,
  resolved_by               UUID         REFERENCES users(id) ON DELETE SET NULL,
  resolved_at               TIMESTAMPTZ,
  resolution_notes          TEXT,
  admin_decision            VARCHAR(100),
  created_at                TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at                TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incidents_client_id  ON incidents(client_id);
CREATE INDEX IF NOT EXISTS idx_incidents_website_id ON incidents(website_id);
CREATE INDEX IF NOT EXISTS idx_incidents_status     ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity   ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_deadline   ON incidents(acknowledgement_deadline) WHERE status = 'PENDING_ACKNOWLEDGEMENT';
CREATE INDEX IF NOT EXISTS idx_incidents_user       ON incidents(external_user_id);

-- ---------------------------------------------------------------------------
-- 12. Incident Responses (Audit trail of ERP block/unblock actions)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incident_responses (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  response_id         VARCHAR(100) UNIQUE NOT NULL,
  incident_id         UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  client_id           UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  website_id          VARCHAR(50) NOT NULL,
  external_user_id    VARCHAR(255) NOT NULL,
  action              VARCHAR(50) NOT NULL, -- 'BLOCK_USER', 'UNBLOCK_USER'
  response_type       VARCHAR(50) NOT NULL, -- 'AUTOMATIC', 'MANUAL'
  initiated_by        UUID REFERENCES users(id) ON DELETE SET NULL,
  reason              TEXT NOT NULL,
  severity            VARCHAR(20) NOT NULL DEFAULT 'CRITICAL',
  issued_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at          TIMESTAMPTZ,
  status              VARCHAR(50) NOT NULL DEFAULT 'PENDING', -- 'PENDING', 'SENT', 'SUCCESS', 'FAILED', 'RETRYING'
  attempt_count       INTEGER NOT NULL DEFAULT 0,
  last_attempt_at     TIMESTAMPTZ,
  erp_status_code     INTEGER,
  erp_acknowledgement JSONB,
  error_details       TEXT,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_inc_resp_incident_id ON incident_responses(incident_id);
CREATE INDEX IF NOT EXISTS idx_inc_resp_client_id   ON incident_responses(client_id);
CREATE INDEX IF NOT EXISTS idx_inc_resp_status      ON incident_responses(status);
CREATE INDEX IF NOT EXISTS idx_inc_resp_user        ON incident_responses(external_user_id);
CREATE INDEX IF NOT EXISTS idx_inc_resp_created_at  ON incident_responses(created_at DESC);
