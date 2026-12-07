'use strict';
/**
 * Route-level tests: the demo OTP applies to LOGIN only, never to password reset, and the existing
 * expiry / attempt-limit protections still hold.
 *
 * The database pool, email service and audit service are replaced in-process with fakes BEFORE the
 * routes are loaded, so pool.js (and dotenv) never load: no real database, no email, no .env values.
 * The fake database models only the SQL statements routes/auth.js issues; anything else throws.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const bcrypt = require('bcryptjs');

// ---- Environment for the code under test (set before modules load) ----
process.env.JWT_SECRET = 'test-only-jwt-secret';
process.env.RATE_LIMIT_MAX_LOGIN = '1000';
process.env.RATE_LIMIT_MAX_OTP = '1000';
process.env.OTP_MAX_ATTEMPTS = '5';
process.env.OTP_RESEND_COOLDOWN_SECONDS = '60';

// ---- Fakes ----
const src = path.join(__dirname, '..', 'src');
const sent = [];
const db = { users: [], otps: [], seq: 0 };

function resetDb(password = 'Correct-Horse-9') {
  sent.length = 0;
  db.otps = [];
  db.users = [{
    id: 'user-1', client_id: 'client-1', client_is_active: true, name: 'Test Admin',
    email: 'admin@example.invalid', role: 'ADMIN', is_active: true,
    password_hash: bcrypt.hashSync(password, 4),
  }];
}

function fakeQuery(text, params = []) {
  const sql = text.replace(/\s+/g, ' ').trim();
  const rows = (r) => Promise.resolve({ rows: r, rowCount: r.length });
  const byEmail = (email) => db.users.find((u) => u.email.toLowerCase() === (email || '').toLowerCase());
  const literalPurpose = (sql.match(/purpose = '(\w+)'/) || [])[1];
  const now = new Date();

  if (/FROM users u (?:JOIN otp_verifications ov ON ov\.user_id = u\.id )?LEFT JOIN clients c ON (?:c\.id = u\.client_id|u\.client_id = c\.id)/i.test(sql)) {
    const emailParam = params.find((p) => typeof p === 'string' && p.includes('@'));
    const u = emailParam ? byEmail(emailParam) : db.users[0];
    return rows(u ? [u] : []);
  }
  if (/refresh_tokens/i.test(sql)) {
    return rows([]);
  }
  if (/SELECT (?:u\.)?id, (?:u\.)?name, (?:u\.)?email, (?:u\.)?role, (?:u\.)?is_active FROM users/i.test(sql)) {
    const emailParam = params.find((p) => typeof p === 'string' && p.includes('@'));
    const u = emailParam ? byEmail(emailParam) : db.users[0];
    return rows(u ? [u] : []);
  }
  if (/SELECT (?:u\.)?id FROM users/i.test(sql)) {
    const emailParam = params.find((p) => typeof p === 'string' && p.includes('@'));
    const u = emailParam ? byEmail(emailParam) : db.users[0];
    return rows(u && u.is_active ? [{ id: u.id }] : []);
  }
  if (/^UPDATE otp_verifications SET verified = TRUE WHERE user_id = \$1 AND purpose = \$2 AND verified = FALSE/.test(sql)) {
    db.otps.filter((o) => o.user_id === params[0] && o.purpose === params[1] && !o.verified).forEach((o) => { o.verified = true; });
    return rows([]);
  }
  if (/^UPDATE otp_verifications SET verified = TRUE WHERE user_id = \$1 AND purpose = '\w+' AND verified = FALSE/.test(sql)) {
    db.otps.filter((o) => o.user_id === params[0] && o.purpose === literalPurpose && !o.verified).forEach((o) => { o.verified = true; });
    return rows([]);
  }
  if (/^INSERT INTO otp_verifications \(user_id, otp_hash, expires_at, purpose\)/.test(sql)) {
    db.otps.push({ id: `otp-${++db.seq}`, user_id: params[0], otp_hash: params[1], expires_at: params[2], purpose: params[3], attempt_count: 0, verified: false, created_at: new Date() });
    return rows([]);
  }
  if (/^SELECT id, otp_hash(, expires_at)?, attempt_count FROM otp_verifications WHERE user_id = \$1 AND purpose = '\w+' AND verified = FALSE AND expires_at > NOW\(\)/.test(sql)) {
    const r = db.otps.filter((o) => o.user_id === params[0] && o.purpose === literalPurpose && !o.verified && o.expires_at > now)
      .sort((a, b) => b.created_at - a.created_at).slice(0, 1);
    return rows(r);
  }
  if (/^SELECT id FROM otp_verifications WHERE user_id = \$1 AND purpose = '\w+' AND verified = FALSE AND expires_at <= NOW\(\)/.test(sql)) {
    return rows(db.otps.filter((o) => o.user_id === params[0] && o.purpose === literalPurpose && !o.verified && o.expires_at <= now).slice(0, 1));
  }
  if (/^SELECT created_at FROM otp_verifications WHERE user_id = \$1 AND purpose = (\$2|'\w+') ORDER BY created_at DESC/.test(sql)) {
    const purpose = literalPurpose || params[1];
    return rows(db.otps.filter((o) => o.user_id === params[0] && o.purpose === purpose).sort((a, b) => b.created_at - a.created_at).slice(0, 1));
  }
  if (/^UPDATE otp_verifications SET attempt_count = attempt_count \+ 1 WHERE id = \$1/.test(sql)) {
    const o = db.otps.find((x) => x.id === params[0]); if (o) o.attempt_count += 1; return rows([]);
  }
  if (/^UPDATE otp_verifications SET verified = TRUE WHERE id = \$1/.test(sql)) {
    const o = db.otps.find((x) => x.id === params[0]); if (o) o.verified = true; return rows([]);
  }
  if (/^UPDATE users SET last_login_at = NOW\(\)/.test(sql)) return rows([]);
  if (/UPDATE users SET password_hash/.test(sql)) {
    const u = db.users.find((x) => x.id === params[1] || x.email.toLowerCase() === (params[1] || '').toLowerCase());
    if (u) u.password_hash = params[0]; return rows([]);
  }
  return Promise.reject(new Error(`Unhandled SQL in fake db: ${sql.slice(0, 120)}`));
}

function stubModule(relPath, exportsObj) {
  const file = require.resolve(path.join(src, relPath));
  require.cache[file] = { id: file, filename: file, loaded: true, exports: exportsObj };
}
stubModule('db/pool', { query: fakeQuery, pool: { query: fakeQuery } });
stubModule('services/emailService', {
  sendOtpEmail: async (opts) => { sent.push({ to: opts.to, otp: opts.otp, purpose: opts.purpose }); return { success: true, messageId: 'test' }; },
  verifySmtpConnection: async () => true,
});
stubModule('services/auditService', { logEvent: async () => {} });

const express = require('express');
const authRouter = require(path.join(src, 'routes/auth'));

// ---- Test server ----
let server;
let base;
test.before(async () => {
  const app = express();
  app.use(express.json());
  app.use('/api/auth', authRouter);
  await new Promise((resolve) => { server = app.listen(0, '127.0.0.1', resolve); });
  base = `http://127.0.0.1:${server.address().port}/api/auth`;
});
test.after(() => new Promise((resolve) => server.close(resolve)));

async function post(route, body) {
  const res = await fetch(base + route, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

function setMode(demo, nodeEnv) {
  if (demo === undefined) delete process.env.DEMO_MODE; else process.env.DEMO_MODE = demo;
  if (nodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = nodeEnv;
}

const EMAIL = 'admin@example.invalid';
const PASSWORD = 'Correct-Horse-9';

// ---- Tests ----
test('allowed demo config: LOGIN code is the demo code and signs in', async () => {
  setMode('true', 'development'); resetDb(PASSWORD);
  const login = await post('/login', { email: EMAIL, password: PASSWORD });
  assert.equal(login.status, 200);
  assert.equal(sent.at(-1).purpose, 'LOGIN');
  assert.equal(sent.at(-1).otp, '1234');
  const verify = await post('/verify-otp', { email: EMAIL, otp: '1234' });
  assert.equal(verify.status, 200);
  assert.ok(verify.body.accessToken, 'token issued');
});

test('allowed demo config: password reset never uses the demo code; 1234 cannot reset the password', async () => {
  setMode('true', 'development');
  // A random code is 1234 one time in 10,000; three in a row (1e-12) means the demo code is being used.
  let resetCode;
  for (let attempt = 0; attempt < 3; attempt++) {
    resetDb(PASSWORD);
    const forgot = await post('/forgot-password', { email: EMAIL });
    assert.equal(forgot.status, 200);
    resetCode = sent.at(-1);
    assert.equal(resetCode.purpose, 'PASSWORD_RESET');
    assert.match(resetCode.otp, /^\d{4}$/);
    if (resetCode.otp !== '1234') break;
  }
  assert.notEqual(resetCode.otp, '1234', 'password-reset codes must not be the fixed demo code');

  const verify1234 = await post('/verify-reset-otp', { email: EMAIL, otp: '1234' });
  assert.equal(verify1234.status, 401, 'verify-reset-otp rejects the demo code');
  const reset1234 = await post('/reset-password', { email: EMAIL, otp: '1234', newPassword: 'Attacker-Pass-1', confirmPassword: 'Attacker-Pass-1' });
  assert.equal(reset1234.status, 400, 'reset-password rejects the demo code');
  assert.equal(bcrypt.compareSync(PASSWORD, db.users[0].password_hash), true, 'password unchanged');

  const resetReal = await post('/reset-password', { email: EMAIL, otp: resetCode.otp, newPassword: 'New-Valid-Pass-2', confirmPassword: 'New-Valid-Pass-2' });
  assert.equal(resetReal.status, 200, 'the emailed random code still works');
  assert.equal(bcrypt.compareSync('New-Valid-Pass-2', db.users[0].password_hash), true);
});

test('allowed demo config: resend-otp keeps LOGIN on the demo code and PASSWORD_RESET random', async () => {
  setMode('true', 'development');
  const resetCodes = [];
  for (let i = 0; i < 15; i++) {
    resetDb(PASSWORD); // fresh state each time so the resend cooldown does not apply
    const r = await post('/resend-otp', { email: EMAIL, purpose: 'PASSWORD_RESET' });
    assert.equal(r.status, 200);
    assert.equal(sent.at(-1).purpose, 'PASSWORD_RESET');
    resetCodes.push(sent.at(-1).otp);
  }
  assert.ok(new Set(resetCodes).size > 1, `reset codes must be random, got ${resetCodes.join(',')}`);

  resetDb(PASSWORD);
  const login = await post('/resend-otp', { email: EMAIL, purpose: 'LOGIN' });
  assert.equal(login.status, 200);
  assert.equal(sent.at(-1).otp, '1234');
});

test('demo disabled: LOGIN codes are random and 1234 is rejected; the real code works', async (t) => {
  setMode('false', 'development'); resetDb(PASSWORD);
  await post('/login', { email: EMAIL, password: PASSWORD });
  const code = sent.at(-1).otp;
  assert.match(code, /^\d{4}$/);
  if (code === '1234') { t.skip('random login code happened to be 1234 — rerun'); return; }
  assert.equal((await post('/verify-otp', { email: EMAIL, otp: '1234' })).status, 401);
  assert.equal((await post('/verify-otp', { email: EMAIL, otp: code })).status, 200);
});

for (const [demo, nodeEnv] of [['true', 'production'], ['true', 'staging'], ['true', undefined], ['TRUE', 'development']]) {
  test(`not the allowed config (DEMO_MODE=${demo}, NODE_ENV=${nodeEnv}): LOGIN codes stay random`, async () => {
    setMode(demo, nodeEnv);
    const codes = [];
    for (let i = 0; i < 10; i++) {
      resetDb(PASSWORD);
      await post('/login', { email: EMAIL, password: PASSWORD });
      codes.push(sent.at(-1).otp);
    }
    assert.ok(new Set(codes).size > 1, `codes must be random, got ${codes.join(',')}`);
  });
}

test('attempt limit still applies to the demo code: after 5 failures even 1234 is refused', async () => {
  setMode('true', 'development'); resetDb(PASSWORD);
  await post('/login', { email: EMAIL, password: PASSWORD });
  for (let i = 0; i < 5; i++) assert.equal((await post('/verify-otp', { email: EMAIL, otp: '0000' })).status, 401);
  const blocked = await post('/verify-otp', { email: EMAIL, otp: '1234' });
  assert.equal(blocked.status, 429);
  assert.equal(blocked.body.maxAttemptsExceeded, true);
});

test('expiry still applies to the demo code: an expired code is refused', async () => {
  setMode('true', 'development'); resetDb(PASSWORD);
  await post('/login', { email: EMAIL, password: PASSWORD });
  db.otps.at(-1).expires_at = new Date(Date.now() - 1000);
  const expired = await post('/verify-otp', { email: EMAIL, otp: '1234' });
  assert.equal(expired.status, 401);
  assert.equal(expired.body.expired, true);
});

test('login still requires the correct password in demo mode', async () => {
  setMode('true', 'development'); resetDb(PASSWORD);
  const wrong = await post('/login', { email: EMAIL, password: 'wrong-password' });
  assert.equal(wrong.status, 401);
  assert.equal(sent.length, 0, 'no code is issued without the password');
});
