'use strict';
/**
 * migrate_websites.js
 * Safely adds all integration and metadata columns to the `websites` table.
 * Idempotent: safe to run multiple times without data loss.
 *
 * Usage: node src/db/migrate_websites.js
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../../.env') });

const { pool } = require('./pool');

async function migrateWebsites() {
  const client = await pool.connect();
  try {
    console.log('[MigrateWebsites] Starting website table migration...');

    // 1. Add columns if not existing
    await client.query(`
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
    `);

    // 2. Synchronize name and website_name
    await client.query(`
      UPDATE websites
      SET name = website_name
      WHERE name IS NULL AND website_name IS NOT NULL;
    `);

    await client.query(`
      UPDATE websites
      SET website_name = name
      WHERE website_name IS NULL AND name IS NOT NULL;
    `);

    // 3. Backfill website_id for existing rows that lack one
    const rowsWithoutId = await client.query(`
      SELECT id FROM websites WHERE website_id IS NULL ORDER BY created_at ASC
    `);

    for (let i = 0; i < rowsWithoutId.rows.length; i++) {
      const rowId = rowsWithoutId.rows[i].id;
      // Find max existing number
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
      await client.query(`UPDATE websites SET website_id = $1 WHERE id = $2`, [newWebId, rowId]);
      console.log(`[MigrateWebsites] Assigned ${newWebId} to row ${rowId}`);
    }

    // 4. Ensure NOT NULL and UNIQUE on website_id
    await client.query(`
      ALTER TABLE websites ALTER COLUMN website_id SET NOT NULL;
    `);

    // 5. Create indexes
    await client.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS idx_websites_website_id ON websites(website_id);
    `);
    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_websites_api_key_hash ON websites(api_key_hash);
    `);
    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_websites_integration_status ON websites(integration_status);
    `);

    // 6. Drop old constraints before data migration so new canonical values can be written
    await client.query(`
      ALTER TABLE websites DROP CONSTRAINT IF EXISTS websites_status_check;
      ALTER TABLE websites DROP CONSTRAINT IF EXISTS websites_integration_status_check;
    `);

    // 7. Normalize status and integration_status values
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
    `);

    // 8. Add updated canonical CHECK constraints
    await client.query(`
      ALTER TABLE websites ADD CONSTRAINT websites_status_check
        CHECK (status IN ('ACTIVE', 'DISABLED'));

      ALTER TABLE websites ADD CONSTRAINT websites_integration_status_check
        CHECK (integration_status IN ('CONNECTED', 'PENDING', 'DISCONNECTED', 'REVOKED'));
    `);

    console.log('[MigrateWebsites] ✅ Websites table migration completed successfully.');
  } catch (err) {
    console.error('[MigrateWebsites] ❌ Migration error:', err.message);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

migrateWebsites();
