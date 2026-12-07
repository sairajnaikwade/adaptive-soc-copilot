'use strict';
/**
 * devLauncher.js — Preflight Development Launcher for SOC CoPilot Backend
 *
 * Workflow:
 * 1. Checks whether port 3001 is occupied before Nodemon starts.
 * 2. If occupied by an active healthy SOC CoPilot backend:
 *    - Prints its PID and health status.
 *    - Exits cleanly (code 0) WITHOUT starting Nodemon.
 * 3. If occupied by an unrelated/unresponsive process:
 *    - Reports the conflicting PID.
 *    - Exits with code 1 without starting Nodemon.
 * 4. If port 3001 is free:
 *    - Spawns Nodemon with stdio inherited.
 *    - Nodemon executes src/app.js according to nodemon.json rules.
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });
const { guardPort } = require('../src/utils/portGuard');
const { spawn } = require('child_process');

const PORT = parseInt(process.env.PORT || '3001', 10);

async function preflightAndLaunch() {
  const result = await guardPort(PORT);

  if (!result.available) {
    if (result.isSelfHealthy) {
      console.log('════════════════════════════════════════════════════════════════════════');
      console.log(`[DevLauncher] ✅ Active SOC CoPilot backend is already running on port ${PORT}.`);
      console.log(`[DevLauncher] Process PID : ${result.pid || 'Unknown'}`);
      console.log(`[DevLauncher] Health URL  : http://localhost:${PORT}/api/health`);
      console.log(`[DevLauncher] Status      : HEALTHY (200 OK)`);
      console.log('════════════════════════════════════════════════════════════════════════');
      console.log('[DevLauncher] Skipping Nodemon startup to prevent duplicate process instances.');
      process.exit(0);
    } else {
      console.error('════════════════════════════════════════════════════════════════════════');
      console.error(`[DevLauncher] ❌ Port ${PORT} is occupied by an external/unresponsive process.`);
      console.error(`[DevLauncher] Process PID : ${result.pid || 'Unknown'}`);
      console.error(`[DevLauncher] Aborting startup to avoid port collisions and process conflicts.`);
      console.error('════════════════════════════════════════════════════════════════════════');
      process.exit(1);
    }
  }

  // Port is free — launch nodemon development server
  console.log(`[DevLauncher] Port ${PORT} is free. Launching Nodemon development server...`);

  const isWin = process.platform === 'win32';
  const nodemonCmd = isWin ? 'npx.cmd' : 'npx';

  const child = spawn(nodemonCmd, ['nodemon'], {
    stdio: 'inherit',
    cwd: path.join(__dirname, '..'),
    shell: true,
  });

  child.on('exit', (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
    } else {
      process.exit(code || 0);
    }
  });

  child.on('error', (err) => {
    console.error('[DevLauncher] Failed to start Nodemon:', err.message);
    process.exit(1);
  });

  process.on('SIGINT', () => child.kill('SIGINT'));
  process.on('SIGTERM', () => child.kill('SIGTERM'));
}

preflightAndLaunch().catch((err) => {
  console.error('[DevLauncher] Fatal preflight error:', err);
  process.exit(1);
});
