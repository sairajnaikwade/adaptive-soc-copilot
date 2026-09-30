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
