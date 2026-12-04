'use strict';
/**
 * migrate_critical_incidents.js
 * Adds Critical Incident Response columns, updated status constraints,
 * and the incident_responses audit table.
 *
 * Safe and idempotent.
 * Usage: node src/db/migrate_critical_incidents.js
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../../.env') });

const { pool } = require('./pool');

async function migrateCriticalIncidents() {
  const client = await pool.connect();
  try {
    console.log('[MigrateCriticalIncidents] Applying Critical Incident Response schema...');

    await client.query(`
      ALTER TABLE websites
        ADD COLUMN IF NOT EXISTS response_url VARCHAR(2048),
        ADD COLUMN IF NOT EXISTS response_secret TEXT;

      ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_status_check;
      ALTER TABLE incidents ADD CONSTRAINT incidents_status_check
        CHECK (status IN (
          'OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE',
          'PENDING_ACKNOWLEDGEMENT', 'ACKNOWLEDGED', 'AUTO_BLOCKED', 'MANUALLY_BLOCKED', 'BLOCK_FAILED', 'BLOCKED',
          'DIVERTED_TO_HONEYPOT', 'DIVERSION_FAILED'
        ));

      ALTER TABLE incidents
        ADD COLUMN IF NOT EXISTS detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        ADD COLUMN IF NOT EXISTS acknowledgement_deadline TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS acknowledged_by UUID REFERENCES users(id) ON DELETE SET NULL,
        ADD COLUMN IF NOT EXISTS assigned_admin_id UUID REFERENCES users(id) ON DELETE SET NULL,
        ADD COLUMN IF NOT EXISTS assigned_analyst_id UUID REFERENCES users(id) ON DELETE SET NULL,
        ADD COLUMN IF NOT EXISTS external_user_id VARCHAR(255),
        ADD COLUMN IF NOT EXISTS auto_block_triggered BOOLEAN NOT NULL DEFAULT FALSE,
        ADD COLUMN IF NOT EXISTS response_type VARCHAR(50) DEFAULT 'NONE',
        ADD COLUMN IF NOT EXISTS response_status VARCHAR(50) DEFAULT 'NONE',
        ADD COLUMN IF NOT EXISTS erp_response JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS notification_state JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS evidence JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS honeypot_session_id VARCHAR(100),
        ADD COLUMN IF NOT EXISTS diversion_status VARCHAR(50) DEFAULT 'NONE',
        ADD COLUMN IF NOT EXISTS diversion_details JSONB DEFAULT '{}'::jsonb;

      UPDATE incidents SET external_user_id = target_user WHERE external_user_id IS NULL AND target_user IS NOT NULL;
      UPDATE incidents SET detected_at = created_at WHERE detected_at IS NULL;

      CREATE INDEX IF NOT EXISTS idx_incidents_deadline ON incidents(acknowledgement_deadline) WHERE status = 'PENDING_ACKNOWLEDGEMENT';
      CREATE INDEX IF NOT EXISTS idx_incidents_ext_user ON incidents(external_user_id);

      CREATE TABLE IF NOT EXISTS incident_responses (
        id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        response_id         VARCHAR(100) UNIQUE NOT NULL,
        incident_id         UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        client_id           UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        website_id          VARCHAR(50) NOT NULL,
        external_user_id    VARCHAR(255) NOT NULL,
        action              VARCHAR(50) NOT NULL,
        response_type       VARCHAR(50) NOT NULL,
        initiated_by        UUID REFERENCES users(id) ON DELETE SET NULL,
        reason              TEXT NOT NULL,
        severity            VARCHAR(20) NOT NULL DEFAULT 'CRITICAL',
        issued_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        expires_at          TIMESTAMPTZ,
        status              VARCHAR(50) NOT NULL DEFAULT 'PENDING',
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
    `);

    console.log('[MigrateCriticalIncidents] ✅ Critical Incident Response schema successfully applied.');
  } catch (err) {
    console.error('[MigrateCriticalIncidents] ❌ Migration failed:', err.message);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

if (require.main === module) {
  migrateCriticalIncidents();
}

module.exports = { migrateCriticalIncidents };
