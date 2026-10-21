'use strict';
/**
 * migrate.js — Run once to create all tables.
 * Usage: node src/db/migrate.js
 */
const fs = require('fs');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../../.env') });

const { pool } = require('./pool');

async function migrate() {
  const schemaPath = path.join(__dirname, 'schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf8');

  console.log('[Migrate] Connecting to PostgreSQL...');
  const client = await pool.connect();

  try {
    console.log('[Migrate] Running schema.sql...');
    await client.query(sql);

    // Apply idempotent column migrations in case tables already existed
    await client.query(`
      ALTER TABLE otp_verifications
        ADD COLUMN IF NOT EXISTS purpose VARCHAR(20) NOT NULL DEFAULT 'LOGIN';

      -- Drop global unique constraint on users.email if it exists
      ALTER TABLE users DROP CONSTRAINT IF EXISTS users_email_key;
      DROP INDEX IF EXISTS users_email_key;

      -- Normalize any existing email addresses
      UPDATE users SET email = LOWER(TRIM(email)) WHERE email != LOWER(TRIM(email));

      -- Create scoped unique indexes:
      -- Non-Super Admin: unique per (email, role, organization)
      CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_role_client 
        ON users (LOWER(email), role, client_id) 
        WHERE client_id IS NOT NULL;

      -- Super Admin: unique per (email, role) with client_id IS NULL
      CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_role_super_admin 
        ON users (LOWER(email), role) 
        WHERE client_id IS NULL;

      CREATE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(email));
      CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);
      
      ALTER TABLE websites
        ADD COLUMN IF NOT EXISTS website_id VARCHAR(20),
        ADD COLUMN IF NOT EXISTS name VARCHAR(255),
        ADD COLUMN IF NOT EXISTS website_type VARCHAR(50) DEFAULT 'Web Application',
        ADD COLUMN IF NOT EXISTS description TEXT,
        ADD COLUMN IF NOT EXISTS environment VARCHAR(20) DEFAULT 'Production',
        ADD COLUMN IF NOT EXISTS integration_status VARCHAR(20) DEFAULT 'PENDING',
        ADD COLUMN IF NOT EXISTS api_key_hash TEXT,
        ADD COLUMN IF NOT EXISTS api_key_prefix VARCHAR(30),
        ADD COLUMN IF NOT EXISTS secret_key_hash TEXT,
        ADD COLUMN IF NOT EXISTS last_event_at TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS credentials_created_at TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS credentials_revoked_at TIMESTAMPTZ;

      UPDATE websites SET name = website_name WHERE name IS NULL AND website_name IS NOT NULL;
      UPDATE websites SET website_name = name WHERE website_name IS NULL AND name IS NOT NULL;
    `);

    // Backfill website_id for existing rows that lack one
    const rowsWithoutId = await client.query(`
      SELECT id FROM websites WHERE website_id IS NULL ORDER BY created_at ASC
    `);

    for (const row of rowsWithoutId.rows) {
      const maxRes = await client.query(`
        SELECT website_id FROM websites
        WHERE website_id ~ '^WEB-[0-9]+$'
        ORDER BY CAST(SUBSTRING(website_id FROM 5) AS INTEGER) DESC
        LIMIT 1
      `);
      let nextNum = 1;
      if (maxRes.rows.length > 0 && maxRes.rows[0].website_id) {
        const m = maxRes.rows[0].website_id.match(/^WEB-(\d+)$/);
        if (m) nextNum = parseInt(m[1], 10) + 1;
      }
      const newWebId = `WEB-${String(nextNum).padStart(3, '0')}`;
      await client.query(`UPDATE websites SET website_id = $1 WHERE id = $2`, [newWebId, row.id]);
    }

    // Drop old check constraints before normalizing data
    await client.query(`
      ALTER TABLE websites DROP CONSTRAINT IF EXISTS websites_status_check;
      ALTER TABLE websites DROP CONSTRAINT IF EXISTS websites_integration_status_check;
    `);

    // Normalize status and integration_status values
    await client.query(`
      UPDATE websites
      SET status = CASE
        WHEN UPPER(status) = 'ACTIVE' OR status = 'active' THEN 'ACTIVE'
        WHEN UPPER(status) IN ('DISABLED', 'INACTIVE') OR status = 'inactive' THEN 'DISABLED'
        ELSE 'ACTIVE'
      END;

      UPDATE websites
      SET status = 'ACTIVE'
      WHERE status IS NULL;

      ALTER TABLE websites ALTER COLUMN status SET DEFAULT 'ACTIVE';
      ALTER TABLE websites ALTER COLUMN status SET NOT NULL;

      UPDATE websites
      SET integration_status = CASE
        WHEN UPPER(integration_status) = 'CONNECTED' THEN 'CONNECTED'
        WHEN UPPER(integration_status) = 'PENDING' THEN 'PENDING'
        WHEN UPPER(integration_status) = 'DISCONNECTED' THEN 'DISCONNECTED'
        WHEN UPPER(integration_status) = 'REVOKED' THEN 'REVOKED'
        ELSE 'PENDING'
      END;

      UPDATE websites
      SET integration_status = 'PENDING'
      WHERE integration_status IS NULL;

      ALTER TABLE websites ALTER COLUMN integration_status SET DEFAULT 'PENDING';
      ALTER TABLE websites ALTER COLUMN integration_status SET NOT NULL;

      ALTER TABLE websites ADD CONSTRAINT websites_status_check
        CHECK (status IN ('ACTIVE', 'DISABLED'));

      ALTER TABLE websites ADD CONSTRAINT websites_integration_status_check
        CHECK (integration_status IN ('CONNECTED', 'PENDING', 'DISCONNECTED', 'REVOKED'));
    `);

    // Ensure security_events table exists
    await client.query(`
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
      CREATE INDEX IF NOT EXISTS idx_sec_events_ip_address ON security_events(ip_address);
      CREATE INDEX IF NOT EXISTS idx_sec_events_result     ON security_events(result);
      CREATE INDEX IF NOT EXISTS idx_sec_events_severity   ON security_events(severity);
      CREATE INDEX IF NOT EXISTS idx_sec_events_status     ON security_events(status);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_sec_events_client_event_id ON security_events(client_id, event_id);
    `);

    // Backfill any past telemetry events from audit_logs where website_id was recorded
    try {
      const pastEvents = await client.query(`
        SELECT al.id, al.event_type, al.ip_address, al.metadata, al.created_at,
               w.client_id, w.website_id AS matched_website_id
        FROM audit_logs al
        JOIN websites w ON (
          w.website_id = (al.metadata->>'website_id') OR
          w.website_id = (al.metadata->>'websiteId')
        )
        WHERE (al.metadata->>'website_id' IS NOT NULL OR al.metadata->>'websiteId' IS NOT NULL)
          AND NOT EXISTS (
            SELECT 1 FROM security_events se 
            WHERE se.event_id = COALESCE(al.metadata->>'event_id', al.metadata->>'eventId', al.id::text)
          )
      `);

      for (const row of pastEvents.rows) {
        const meta = row.metadata || {};
        const eventId = meta.event_id || meta.eventId || `evt_${row.id}`;
        const websiteId = row.matched_website_id || meta.website_id || meta.websiteId;
        const eventType = meta.event_type || meta.eventType || row.event_type || 'SECURITY_EVENT';
        const userId = meta.user_id || meta.userId || meta.user || meta.username || meta.identifier || null;
        const role = meta.role || meta.userRole || null;
        const resourceType = meta.resource_type || meta.resourceType || 'AUTHENTICATION';
        const endpoint = meta.endpoint || meta.url || meta.path || '/api/auth/login';
        const method = (meta.method || meta.httpMethod || 'POST').toUpperCase();
        const result = (meta.result || (eventType.includes('FAIL') ? 'FAILURE' : 'SUCCESS')).toUpperCase();
        const severity = eventType === 'LOGIN_FAILURE' || result === 'FAILURE' ? 'MEDIUM' : 'LOW';
        const rawTime = meta.timestamp || row.created_at;
        const eventTimestamp = new Date(rawTime).toISOString();

        // Sanitize metadata to exclude any secrets
        const sanitizedMeta = { ...meta };
        delete sanitizedMeta.password;
        delete sanitizedMeta.token;
        delete sanitizedMeta.jwt;
        delete sanitizedMeta.secret;
        delete sanitizedMeta.authorization;
        delete sanitizedMeta.apiKey;

        await client.query(`
          INSERT INTO security_events (
            event_id, website_id, client_id, event_type, timestamp,
            user_id, role, resource_type, endpoint, method,
            result, severity, status, ip_address, user_agent, metadata, created_at
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'NEW', $13, $14, $15, $16)
          ON CONFLICT DO NOTHING
        `, [
          eventId,
          websiteId,
          row.client_id,
          eventType,
          eventTimestamp,
          userId,
          role,
          resourceType,
          endpoint,
          method,
          result,
          severity,
          row.ip_address || meta.ip || meta.ip_address || null,
          meta.user_agent || meta.userAgent || null,
          JSON.stringify(sanitizedMeta),
          row.created_at
        ]);
      }
    } catch (backfillErr) {
      console.warn('[Migrate] Notice during audit_logs backfill:', backfillErr.message);
    }

    console.log('[Migrate] ✅ All tables created / verified successfully.');
  } catch (err) {
    console.error('[Migrate] ❌ Migration failed:', err.message);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

migrate();
