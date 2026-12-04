'use strict';
/**
 * seed.js — Idempotent, transactional development account seeder.
 *
 * Requirements:
 * 1. Strictly restricted to non-production environments (NODE_ENV !== 'production').
 * 2. Uses database transactions (BEGIN / COMMIT / ROLLBACK) so partial failures never corrupt data.
 * 3. Uses connection pool properly and releases clients in finally blocks.
 * 4. Idempotent: safe to run repeatedly without creating duplicate accounts, clients, or websites.
 * 5. Isolates demo website as WEB-DEMO, strictly preserving WEB-001, WEB-002, and WEB-003.
 * 6. Never starts an HTTP server or Express listener.
 *
 * Usage:
 *   npm run seed:dev
 *   node src/db/seed.js
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../../.env') });

const bcrypt = require('bcryptjs');
const { pool: defaultPool } = require('./pool');

const SALT_ROUNDS = 12;

/** Legacy placeholder emails used before the Gmail alias migration. */
const LEGACY_EMAILS = {
  SUPER_ADMIN: 'superadmin@example.com',
  ADMIN:       'admin@example.com',
  ANALYST:     'analyst@example.com',
};

async function hashPassword(plain) {
  return bcrypt.hash(plain, SALT_ROUNDS);
}

/**
 * Execute development seeding inside a transactional database client.
 *
 * @param {object} [options]
 * @param {boolean} [options.closePoolOnComplete=true] - Whether to close pool.end() on finish
 * @param {import('pg').Pool} [options.pool] - Optional custom pool for test harnesses
 * @returns {Promise<{ success: boolean, client_id: string, users_count: number }>}
 */
async function runSeed(options = {}) {
  const { closePoolOnComplete = true, pool = defaultPool } = options;

  // 1. Strict environment guard: never run development seeding in production
  if (process.env.NODE_ENV === 'production') {
    const envErr = 'CRITICAL SAFEGUARD: Development seed operations are strictly forbidden in PRODUCTION environment.';
    console.error(`[Seed] ❌ ${envErr}`);
    throw new Error(envErr);
  }

  console.log('[Seed] Starting transactional development seed...');
  let currentOperation = 'connect_database';
  const client = await pool.connect();

  try {
    currentOperation = 'begin_transaction';
    await client.query('BEGIN');

    // ─── 1. Ensure Demo Organization Exists ─────────────────────────────
    currentOperation = 'ensure_demo_client_organization';
    const existingClient = await client.query(
      'SELECT id FROM clients WHERE name = $1 LIMIT 1',
      ['Demo Client Org']
    );

    let clientId;
    if (existingClient.rows.length > 0) {
      clientId = existingClient.rows[0].id;
      console.log('[Seed] Demo client organization exists, reusing:', clientId);
    } else {
      const clientResult = await client.query(
        'INSERT INTO clients (name) VALUES ($1) RETURNING id',
        ['Demo Client Org']
      );
      clientId = clientResult.rows[0].id;
      console.log('[Seed] Created demo client organization:', clientId);
    }

    // ─── 2. Ensure Development Accounts Exist ───────────────────────────
    currentOperation = 'seed_development_accounts';
    const accounts = [
      {
        name:          'Super Admin',
        email:         'tradingolymp1231+superadmin@gmail.com',
        plainPassword: 'SuperAdmin@Dev2026!',
        role:          'SUPER_ADMIN',
        clientId:      null,
      },
      {
        name:          'Demo Admin',
        email:         'tradingolymp1231+admin@gmail.com',
        plainPassword: 'Admin@Dev2026!',
        role:          'ADMIN',
        clientId,
      },
      {
        name:          'Demo Analyst',
        email:         'tradingolymp1231+analyst@gmail.com',
        plainPassword: 'Analyst@Dev2026!',
        role:          'ANALYST',
        clientId,
      },
    ];

    let seededUsersCount = 0;

    for (const account of accounts) {
      currentOperation = `seed_user_${account.role.toLowerCase()}`;
      const passwordHash = await hashPassword(account.plainPassword);

      // Check scoped existence (by email, role, and organization)
      const byScope = await client.query(
        `SELECT id FROM users
         WHERE LOWER(email) = LOWER($1)
           AND role = $2
           AND (client_id = $3 OR (client_id IS NULL AND $3 IS NULL))
         LIMIT 1`,
        [account.email, account.role, account.clientId]
      );

      if (byScope.rows.length > 0) {
        // Idempotent update without touching unrelated user columns or profile data
        await client.query(
          'UPDATE users SET name = $1, password_hash = $2, is_active = true, updated_at = NOW() WHERE id = $3',
          [account.name, passwordHash, byScope.rows[0].id]
        );
        console.log(`[Seed] Idempotently updated existing user: ${account.role} (${account.email})`);
        seededUsersCount++;
        continue;
      }

      // Check legacy placeholder row if migrating
      const legacyEmail = LEGACY_EMAILS[account.role];
      const byLegacy = legacyEmail
        ? await client.query('SELECT id FROM users WHERE email = $1 LIMIT 1', [legacyEmail])
        : { rows: [] };

      if (byLegacy.rows.length > 0) {
        await client.query(
          'UPDATE users SET name = $1, email = $2, password_hash = $3, client_id = $4, role = $5, is_active = true, updated_at = NOW() WHERE email = $6',
          [account.name, account.email, passwordHash, account.clientId, account.role, legacyEmail]
        );
        console.log(`[Seed] Migrated legacy user to new email: ${account.role} (${account.email})`);
        seededUsersCount++;
        continue;
      }

      // Insert fresh user row with all required columns validated against PostgreSQL schema
      await client.query(
        `INSERT INTO users (client_id, name, email, password_hash, role, is_active)
         VALUES ($1, $2, $3, $4, $5, true)`,
        [account.clientId, account.name, account.email, passwordHash, account.role]
      );
      console.log(`[Seed] Created new development user: ${account.role} (${account.email})`);
      seededUsersCount++;
    }

    // ─── 3. Ensure Isolated Demo Website Exists (WEB-DEMO) ───────────────
    currentOperation = 'ensure_isolated_demo_website';
    const existingWebsite = await client.query(
      `SELECT id, website_id, name FROM websites
       WHERE website_id = 'WEB-DEMO' OR website_url = 'https://demo-client.example.com'
       LIMIT 1`
    );

    if (existingWebsite.rows.length === 0) {
      await client.query(
        `INSERT INTO websites (client_id, website_id, name, website_name, website_url, status, integration_status)
         VALUES ($1, 'WEB-DEMO', 'Demo Client Website', 'Demo Client Website', 'https://demo-client.example.com', 'ACTIVE', 'PENDING')`,
        [clientId]
      );
      console.log('[Seed] Created isolated demo website: WEB-DEMO.');
    } else {
      await client.query(
        `UPDATE websites
         SET website_id = 'WEB-DEMO',
             name = 'Demo Client Website',
             website_name = 'Demo Client Website',
             status = 'ACTIVE',
             updated_at = NOW()
         WHERE id = $1`,
        [existingWebsite.rows[0].id]
      );
      console.log('[Seed] Reused existing isolated demo website: WEB-DEMO.');
    }

    // ─── 4. Commit Transaction ──────────────────────────────────────────
    currentOperation = 'commit_transaction';
    await client.query('COMMIT');
    console.log('[Seed] ✅ Transaction successfully committed.');

    // ─── 5. Verify Invariants ───────────────────────────────────────────
    const targetEmails = accounts.map((a) => a.email);
    const verification = await client.query(
      `SELECT role, email, (client_id IS NOT NULL) AS has_client
       FROM users
       WHERE email = ANY($1::text[])
       ORDER BY role`,
      [targetEmails]
    );

    console.log('\n[Seed] Verification of development accounts in database:');
    for (const row of verification.rows) {
      console.log(
        `  ${row.role.padEnd(12)} | email verified | client_id: ${
          row.has_client ? 'set' : 'NULL (SUPER_ADMIN)'
        }`
      );
    }
    console.log('  WARNING: DEV-ONLY credentials. Never use outside local development.\n');

    return {
      success: true,
      client_id: clientId,
      users_count: verification.rows.length,
    };
  } catch (err) {
    console.error(`[Seed] ❌ Transaction rolled back during operation '${currentOperation}':`, err.message);
    try {
      await client.query('ROLLBACK');
    } catch (rbErr) {
      console.error('[Seed] Rollback failure notice:', rbErr.message);
    }
    throw err;
  } finally {
    client.release();
    if (closePoolOnComplete) {
      await pool.end();
    }
  }
}

// Standalone execution wrapper
if (require.main === module) {
  runSeed({ closePoolOnComplete: true })
    .then(() => {
      console.log('[Seed] Completed successfully.');
      process.exit(0);
    })
    .catch((err) => {
      console.error('[Seed] Aborted with error:', err.message);
      process.exit(1);
    });
}

module.exports = { runSeed, hashPassword, LEGACY_EMAILS };
