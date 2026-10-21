'use strict';
/**
 * seed.js — Create/update development-only test accounts.
 * Usage: node src/db/seed.js   (or: npm run seed)
 *
 * IMPORTANT: These are fake dev accounts. Do NOT use in production.
 * Passwords are hashed with bcrypt — never stored as plain text.
 *
 * Strategy (idempotent / upsert-safe):
 *   For each target account we:
 *     1. Check if a user with the target email already exists → if so, update it.
 *     2. Else check if a legacy dev user with the same role exists (old @example.com
 *        placeholder addresses) → if so, update email + password hash in-place,
 *        preserving the original UUID.
 *     3. Otherwise insert a new row.
 *
 * This means the script is safe to re-run at any time without creating duplicates.
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../../.env') });

const bcrypt = require('bcryptjs');
const { pool, query } = require('./pool');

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

async function seed() {
  console.log('[Seed] Starting development seed...');

  try {
    // ---- 1. Ensure demo client/organisation exists ----
    const existingClient = await query(
      'SELECT id FROM clients WHERE name = $1 LIMIT 1',
      ['Demo Client Org']
    );

    let clientId;
    if (existingClient.rows.length > 0) {
      clientId = existingClient.rows[0].id;
      console.log('[Seed] Demo client already exists, skipping creation.');
    } else {
      const clientResult = await query(
        'INSERT INTO clients (name) VALUES ($1) RETURNING id',
        ['Demo Client Org']
      );
      clientId = clientResult.rows[0].id;
      console.log('[Seed] Created demo client:', clientId);
    }

    // ---- 2. Seed / update accounts ----
    //
    // Passwords are intentionally NOT echoed to stdout.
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

    for (const account of accounts) {
      // Hash now; plaintext reference is discarded after this block
      const passwordHash = await hashPassword(account.plainPassword);

      // --- 2a. Does the target account already exist (by email + role + client_id)? ---
      const byScope = await query(
        `SELECT id FROM users 
         WHERE LOWER(email) = LOWER($1) 
           AND role = $2 
           AND (client_id = $3 OR (client_id IS NULL AND $3 IS NULL)) 
         LIMIT 1`,
        [account.email, account.role, account.clientId]
      );

      if (byScope.rows.length > 0) {
        await query(
          'UPDATE users SET name=$1, password_hash=$2, updated_at=NOW() WHERE id=$3',
          [account.name, passwordHash, byScope.rows[0].id]
        );
        console.log('[Seed] Updated existing user (by scope):', account.role);
        continue;
      }

      // --- 2b. Does a legacy placeholder row exist for this role? ---
      const legacyEmail = LEGACY_EMAILS[account.role];
      const byLegacy = legacyEmail
        ? await query('SELECT id FROM users WHERE email = $1 LIMIT 1', [legacyEmail])
        : { rows: [] };

      if (byLegacy.rows.length > 0) {
        await query(
          'UPDATE users SET name=$1, email=$2, password_hash=$3, client_id=$4, role=$5, updated_at=NOW() WHERE email=$6',
          [account.name, account.email, passwordHash, account.clientId, account.role, legacyEmail]
        );
        console.log('[Seed] Migrated legacy user to new email:', account.role);
        continue;
      }

      // --- 2c. No existing row — insert fresh ---
      await query(
        'INSERT INTO users (client_id, name, email, password_hash, role) VALUES ($1, $2, $3, $4, $5)',
        [account.clientId, account.name, account.email, passwordHash, account.role]
      );
      console.log('[Seed] Created:', account.role);
    }

    // ---- 3. Ensure a demo website exists for the demo client ----
    const existingWebsite = await query(
      'SELECT id FROM websites WHERE website_url = $1 LIMIT 1',
      ['https://demo-client.example.com']
    );

    if (existingWebsite.rows.length === 0) {
      await query(
        'INSERT INTO websites (client_id, website_name, website_url, status) VALUES ($1, $2, $3, $4)',
        [clientId, 'Demo Client Website', 'https://demo-client.example.com', 'ACTIVE']
      );
      console.log('[Seed] Created demo website.');
    } else {
      console.log('[Seed] Demo website already exists, skipping.');
    }

    // ---- 4. Verify seeded users are present in PostgreSQL ----
    const targetEmails = accounts.map(function(a) { return a.email; });
    const verification = await query(
      'SELECT role, email, (client_id IS NOT NULL) AS has_client FROM users WHERE email = ANY($1::text[]) ORDER BY role',
      [targetEmails]
    );

    console.log('\n[Seed] Seed complete. Verifying seeded users in PostgreSQL:');
    for (const row of verification.rows) {
      console.log(
        '  ' + row.role.padEnd(12) + ' | email found | client_id: ' +
        (row.has_client ? 'set' : 'NULL (expected for SUPER_ADMIN)')
      );
    }
    console.log('\n  Gmail aliases all deliver to: tradingolymp1231@gmail.com');
    console.log('  WARNING: These are DEV-ONLY credentials. Never use in production.\n');

  } catch (err) {
    console.error('[Seed] Seed failed:', err.message);
    process.exit(1);
  } finally {
    await pool.end();
  }
}

seed();
