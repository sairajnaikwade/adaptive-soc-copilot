'use strict';
/**
 * migrate_purpose.js
 * Adds the `purpose` column to otp_verifications (if not already present).
 *
 * Safe to run multiple times (idempotent via ADD COLUMN IF NOT EXISTS).
 * Usage: node src/db/migrate_purpose.js
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../../.env') });

const { pool } = require('./pool');

async function migratePurpose() {
  const client = await pool.connect();
  try {
    console.log('[MigratePurpose] Adding purpose column to otp_verifications...');

    await client.query(`
      ALTER TABLE otp_verifications
        ADD COLUMN IF NOT EXISTS purpose VARCHAR(20) NOT NULL DEFAULT 'LOGIN'
          CHECK (purpose IN ('LOGIN', 'PASSWORD_RESET'))
    `);

    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_otp_purpose
        ON otp_verifications(purpose)
    `);

    console.log('[MigratePurpose] Done. Column and index are in place.');
  } catch (err) {
    console.error('[MigratePurpose] Failed:', err.message);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

migratePurpose();
