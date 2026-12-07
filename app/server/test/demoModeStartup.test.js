'use strict';
/**
 * Startup tests for the DEMO_MODE fail-closed guard and the demo-aware global rate limit.
 *
 * Each case starts `node src/app.js` as a child process with explicit env overrides. dotenv never
 * overrides variables that are already set, so these values win over server/.env. The database and
 * SMTP point at a closed local port, so no real database is contacted and no email can be sent.
 * A truly *missing* NODE_ENV cannot be simulated here (dotenv would fill it from .env); that case is
 * covered by test/otpService.test.js.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');

const SERVER_DIR = path.join(__dirname, '..');
const UNREACHABLE = {
  DATABASE_URL: 'postgresql://soc_test:soc_test@127.0.0.1:1/soc_test_unreachable',
  SMTP_HOST: '127.0.0.1',
  SMTP_PORT: '1',
  SMTP_USER: 'test@example.invalid',
  SMTP_PASSWORD: 'not-a-real-password',
  JWT_SECRET: 'test-only-jwt-secret',
};

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

/** Start the server; resolve when it exits or when it reports it is listening. */
async function startServer(overrides) {
  const port = await freePort();
  const child = spawn(process.execPath, ['src/app.js'], {
    cwd: SERVER_DIR,
    env: { ...process.env, ...UNREACHABLE, PORT: String(port), ...overrides },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (d) => { stdout += d; });
  child.stderr.on('data', (d) => { stderr += d; });

  const outcome = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve({ kind: 'timeout' }), 15000);
    child.once('exit', (code) => { clearTimeout(timer); resolve({ kind: 'exit', code }); });
    child.stdout.on('data', () => {
      if (/Port\s*:/.test(stdout)) { clearTimeout(timer); resolve({ kind: 'listening' }); }
    });
  });
  return { child, port, outcome, output: () => ({ stdout, stderr }) };
}

function stop(child) {
  return new Promise((resolve) => {
    if (child.exitCode !== null) return resolve();
    child.once('exit', () => resolve());
    child.kill();
  });
}

const MUST_REFUSE = [
  { name: 'DEMO_MODE=true + NODE_ENV=production', env: { DEMO_MODE: 'true', NODE_ENV: 'production' } },
  { name: 'DEMO_MODE=true + NODE_ENV=staging', env: { DEMO_MODE: 'true', NODE_ENV: 'staging' } },
  { name: 'DEMO_MODE=true + NODE_ENV=Production (case)', env: { DEMO_MODE: 'true', NODE_ENV: 'Production' } },
  { name: 'DEMO_MODE=true + NODE_ENV=Development (case)', env: { DEMO_MODE: 'true', NODE_ENV: 'Development' } },
  { name: 'DEMO_MODE=true + NODE_ENV="" (empty)', env: { DEMO_MODE: 'true', NODE_ENV: '' } },
  { name: 'DEMO_MODE=TRUE (case) + NODE_ENV=development', env: { DEMO_MODE: 'TRUE', NODE_ENV: 'development' } },
];

for (const c of MUST_REFUSE) {
  test(`refuses to start: ${c.name}`, async () => {
    const { child, outcome, output } = await startServer(c.env);
    await stop(child);
    const { stdout, stderr } = output();
    assert.equal(outcome.kind, 'exit', `expected the process to exit, got ${outcome.kind}`);
    assert.equal(outcome.code, 1);
    assert.match(stderr, /Refusing to start/);
    assert.doesNotMatch(stdout, /Port\s*:/, 'must not reach app.listen');
  });
}

const MUST_START = [
  { name: 'DEMO_MODE=true + NODE_ENV=development (allowed demo)', env: { DEMO_MODE: 'true', NODE_ENV: 'development' }, limit: '2000', demoWarning: true },
  { name: 'DEMO_MODE=false + NODE_ENV=production', env: { DEMO_MODE: 'false', NODE_ENV: 'production' }, limit: '200', demoWarning: false },
  { name: 'DEMO_MODE=false + NODE_ENV=staging', env: { DEMO_MODE: 'false', NODE_ENV: 'staging' }, limit: '200', demoWarning: false },
  { name: 'DEMO_MODE=false + NODE_ENV=development', env: { DEMO_MODE: 'false', NODE_ENV: 'development' }, limit: '200', demoWarning: false },
];

for (const c of MUST_START) {
  test(`starts with global limit ${c.limit}: ${c.name}`, async () => {
    const { child, port, outcome, output } = await startServer(c.env);
    try {
      assert.equal(outcome.kind, 'listening', `expected the server to listen; stderr: ${output().stderr.slice(0, 300)}`);
      // /api/health returns 503 (database unreachable by design); the global limiter still sets its headers
      const res = await fetch(`http://127.0.0.1:${port}/api/health`);
      assert.equal(res.headers.get('ratelimit-limit'), c.limit);
      const warned = /DEMO_MODE is ON/.test(output().stdout + output().stderr);
      assert.equal(warned, c.demoWarning, 'demo warning shown only in the allowed configuration');
    } finally {
      await stop(child);
    }
  });
}
