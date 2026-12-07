'use strict';
/**
 * migrate_honeypot.js
 * Migration for Honeypot Management module:
 * - honeypot_sessions: Tracks redirected and simulated attacker sessions in the decoy environment
 * - honeypot_activities: High-fidelity forensic capture of page visits, tampering attempts, downloads, searches
 * - honeypot_configurations: Tenant-scoped persistent configuration for honeypot operation
 * - honeypot_investigations: Analyst investigation cases with evidence dossiers
 *
 * Safe and idempotent.
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../../.env') });
const { pool } = require('./pool');

async function migrateHoneypot() {
  const client = await pool.connect();
  try {
    console.log('[MigrateHoneypot] Applying Honeypot Management schema...');

    await client.query(`
      -- 1. Honeypot Sessions
      CREATE TABLE IF NOT EXISTS honeypot_sessions (
        id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        session_id        VARCHAR(100) UNIQUE NOT NULL,
        client_id         UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        website_id        VARCHAR(50) NOT NULL DEFAULT 'WEB-003',
        user_id           VARCHAR(100) NOT NULL,
        user_identifier   VARCHAR(255),
        source_ip         VARCHAR(50) NOT NULL,
        user_agent        TEXT,
        incident_id       VARCHAR(100),
        status            VARCHAR(50) NOT NULL DEFAULT 'ACTIVE' 
                          CHECK (status IN ('ACTIVE', 'TERMINATED', 'EXPIRED', 'ISOLATED')),
        redirected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_activity_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        terminated_at     TIMESTAMPTZ,
        terminated_by     VARCHAR(100),
        activity_count    INTEGER NOT NULL DEFAULT 0,
        metadata          JSONB DEFAULT '{}'::jsonb,
        created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_hp_sess_client      ON honeypot_sessions(client_id);
      CREATE INDEX IF NOT EXISTS idx_hp_sess_session_id  ON honeypot_sessions(session_id);
      CREATE INDEX IF NOT EXISTS idx_hp_sess_status      ON honeypot_sessions(status);
      CREATE INDEX IF NOT EXISTS idx_hp_sess_user        ON honeypot_sessions(user_id);
      CREATE INDEX IF NOT EXISTS idx_hp_sess_website     ON honeypot_sessions(website_id);
      CREATE INDEX IF NOT EXISTS idx_hp_sess_created     ON honeypot_sessions(created_at DESC);

      -- Non-destructive additions for persistent account diversion & ERP confirmation tracking
      ALTER TABLE honeypot_sessions ADD COLUMN IF NOT EXISTS account_diversion_status VARCHAR(50) DEFAULT 'ACTIVE';
      ALTER TABLE honeypot_sessions ADD COLUMN IF NOT EXISTS erp_confirmation_status VARCHAR(50) DEFAULT 'PENDING';
      ALTER TABLE honeypot_sessions ADD COLUMN IF NOT EXISTS diversion_scope VARCHAR(50) DEFAULT 'SESSION';
      ALTER TABLE honeypot_sessions ADD COLUMN IF NOT EXISTS released_at TIMESTAMPTZ;
      ALTER TABLE honeypot_sessions ADD COLUMN IF NOT EXISTS released_by VARCHAR(100);
      ALTER TABLE honeypot_sessions ADD COLUMN IF NOT EXISTS release_reason TEXT;

      ALTER TABLE incidents ADD COLUMN IF NOT EXISTS erp_confirmation_status VARCHAR(50) DEFAULT 'PENDING';

      -- 2. Honeypot Activities (forensic event timeline)
      CREATE TABLE IF NOT EXISTS honeypot_activities (
        id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        session_id        VARCHAR(100) NOT NULL REFERENCES honeypot_sessions(session_id) ON DELETE CASCADE,
        client_id         UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        website_id        VARCHAR(50) NOT NULL DEFAULT 'WEB-003',
        incident_id       VARCHAR(100),
        activity_type     VARCHAR(100) NOT NULL,
        target_module     VARCHAR(100) NOT NULL,
        action_attempted  VARCHAR(100) NOT NULL,
        endpoint          VARCHAR(255),
        http_method       VARCHAR(10) DEFAULT 'GET',
        severity          VARCHAR(20) NOT NULL DEFAULT 'MEDIUM'
                          CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        payload_captured  JSONB DEFAULT '{}'::jsonb,
        forensic_details  JSONB DEFAULT '{}'::jsonb,
        created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_hp_act_session  ON honeypot_activities(session_id);
      CREATE INDEX IF NOT EXISTS idx_hp_act_client   ON honeypot_activities(client_id);
      CREATE INDEX IF NOT EXISTS idx_hp_act_type     ON honeypot_activities(activity_type);
      CREATE INDEX IF NOT EXISTS idx_hp_act_module   ON honeypot_activities(target_module);
      CREATE INDEX IF NOT EXISTS idx_hp_act_created  ON honeypot_activities(created_at DESC);

      -- 3. Honeypot Persistent Configuration
      CREATE TABLE IF NOT EXISTS honeypot_configurations (
        id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        client_id                UUID UNIQUE NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        enabled                  BOOLEAN NOT NULL DEFAULT true,
        auto_diversion_enabled   BOOLEAN NOT NULL DEFAULT true,
        response_timeout_seconds INTEGER NOT NULL DEFAULT 60,
        eligible_categories      JSONB NOT NULL DEFAULT '["FINANCIAL_INTEGRITY", "ACADEMIC_INTEGRITY", "BRUTE_FORCE", "PRIVILEGE_ESCALATION", "UNAUTHORIZED_ACCESS"]'::jsonb,
        email_notifications      BOOLEAN NOT NULL DEFAULT true,
        notification_recipients  TEXT DEFAULT 'soc-alerts@college.edu',
        created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_by               VARCHAR(100)
      );

      CREATE INDEX IF NOT EXISTS idx_hp_cfg_client ON honeypot_configurations(client_id);

      -- 4. Honeypot Investigations & Evidence Dossiers
      CREATE TABLE IF NOT EXISTS honeypot_investigations (
        id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        investigation_id   VARCHAR(100) UNIQUE NOT NULL,
        session_id         VARCHAR(100) REFERENCES honeypot_sessions(session_id) ON DELETE SET NULL,
        client_id          UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        website_id         VARCHAR(50) NOT NULL DEFAULT 'WEB-003',
        title              VARCHAR(255) NOT NULL,
        status             VARCHAR(50) NOT NULL DEFAULT 'OPEN'
                           CHECK (status IN ('OPEN', 'IN_REVIEW', 'CONTAINED', 'CLOSED')),
        analyst_notes      TEXT,
        threat_verdict     VARCHAR(50) DEFAULT 'DECEPTIVE_PROBE',
        evidence_summary   JSONB DEFAULT '{}'::jsonb,
        exported_at        TIMESTAMPTZ,
        created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_hp_inv_client     ON honeypot_investigations(client_id);
      CREATE INDEX IF NOT EXISTS idx_hp_inv_session    ON honeypot_investigations(session_id);
      CREATE INDEX IF NOT EXISTS idx_hp_inv_status     ON honeypot_investigations(status);
      CREATE INDEX IF NOT EXISTS idx_hp_inv_created    ON honeypot_investigations(created_at DESC);

      -- Populate default configuration for all existing clients if missing
      INSERT INTO honeypot_configurations (client_id, enabled, auto_diversion_enabled, response_timeout_seconds, eligible_categories, email_notifications, notification_recipients)
      SELECT c.id, true, true, 60, '["FINANCIAL_INTEGRITY", "ACADEMIC_INTEGRITY", "BRUTE_FORCE", "PRIVILEGE_ESCALATION", "UNAUTHORIZED_ACCESS"]'::jsonb, true, c.email
      FROM clients c
      WHERE NOT EXISTS (
        SELECT 1 FROM honeypot_configurations hc WHERE hc.client_id = c.id
      );
    `);

    console.log('[MigrateHoneypot] ✅ Honeypot Management schema applied successfully.');
  } catch (err) {
    console.error('[MigrateHoneypot] ❌ Migration failed:', err.message);
    throw err;
  } finally {
    client.release();
  }
}

if (require.main === module) {
  migrateHoneypot()
    .then(() => pool.end())
    .catch(() => {
      pool.end();
      process.exit(1);
    });
}

module.exports = { migrateHoneypot };
