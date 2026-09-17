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
