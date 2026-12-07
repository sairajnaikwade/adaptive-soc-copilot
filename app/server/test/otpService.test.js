'use strict';
/**
 * Unit tests for the DEMO_MODE allowlist in otpService.
 * Env objects are passed explicitly, so the real .env never influences these tests.
 * Run: npm test
 */
const test = require('node:test');
const assert = require('node:assert/strict');

const {
  generateOtp,
  hashOtp,
  verifyOtp,
  isDemoOtpEnabled,
  isDemoModeRequested,
  assertDemoModeSafe,
  DEMO_OTP_CODE,
} = require('../src/services/otpService');

const DEMO_VALUES = ['true', 'TRUE', 'True', ' true', 'false', 'FALSE', '1', 'yes', '', undefined];
const NODE_ENVS = ['development', 'Development', 'DEVELOPMENT', 'production', 'Production', 'staging', 'test', '', undefined];

function envOf(demo, nodeEnv) {
  const env = {};
  if (demo !== undefined) env.DEMO_MODE = demo;
  if (nodeEnv !== undefined) env.NODE_ENV = nodeEnv;
  return env;
}

/** Run fn with process.env temporarily set (generateOtp reads process.env). */
function withProcessEnv(demo, nodeEnv, fn) {
  const saved = { DEMO_MODE: process.env.DEMO_MODE, NODE_ENV: process.env.NODE_ENV };
  for (const [k, v] of Object.entries({ DEMO_MODE: demo, NODE_ENV: nodeEnv })) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
  try { return fn(); } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
}

test('isDemoOtpEnabled: only DEMO_MODE="true" with NODE_ENV="development" (exact) enables demo OTP', () => {
  for (const demo of DEMO_VALUES) {
    for (const nodeEnv of NODE_ENVS) {
      const expected = demo === 'true' && nodeEnv === 'development';
      assert.equal(isDemoOtpEnabled(envOf(demo, nodeEnv)), expected, `DEMO_MODE=${JSON.stringify(demo)} NODE_ENV=${JSON.stringify(nodeEnv)}`);
    }
  }
});

test('isDemoOtpEnabled: missing NODE_ENV never enables demo OTP', () => {
  assert.equal(isDemoOtpEnabled({ DEMO_MODE: 'true' }), false);
});

test('isDemoModeRequested: anything other than empty/"false" (any case) counts as a request', () => {
  for (const v of ['true', 'TRUE', 'True', ' true', '1', 'yes', 'on']) assert.equal(isDemoModeRequested({ DEMO_MODE: v }), true, v);
  for (const v of ['false', 'FALSE', ' False ', '', undefined]) assert.equal(isDemoModeRequested(v === undefined ? {} : { DEMO_MODE: v }), false, String(v));
});

test('assertDemoModeSafe: fails closed for every requested-but-not-allowed configuration', () => {
  for (const demo of DEMO_VALUES) {
    for (const nodeEnv of NODE_ENVS) {
      const env = envOf(demo, nodeEnv);
      const allowed = demo === 'true' && nodeEnv === 'development';
      const requested = isDemoModeRequested(env);
      const label = `DEMO_MODE=${JSON.stringify(demo)} NODE_ENV=${JSON.stringify(nodeEnv)}`;
      if (requested && !allowed) assert.throws(() => assertDemoModeSafe(env), /only allowed with DEMO_MODE=true and NODE_ENV=development/, label);
      else assert.doesNotThrow(() => assertDemoModeSafe(env), label);
    }
  }
});

test('assertDemoModeSafe: explicit fail-closed cases', () => {
  assert.throws(() => assertDemoModeSafe({ DEMO_MODE: 'true', NODE_ENV: 'production' }));
  assert.throws(() => assertDemoModeSafe({ DEMO_MODE: 'true', NODE_ENV: 'staging' }));
  assert.throws(() => assertDemoModeSafe({ DEMO_MODE: 'true' }));                          // missing NODE_ENV
  assert.throws(() => assertDemoModeSafe({ DEMO_MODE: 'true', NODE_ENV: 'Development' })); // case variation
  assert.throws(() => assertDemoModeSafe({ DEMO_MODE: 'TRUE', NODE_ENV: 'development' })); // case variation
  assert.doesNotThrow(() => assertDemoModeSafe({ DEMO_MODE: 'true', NODE_ENV: 'development' }));
  assert.doesNotThrow(() => assertDemoModeSafe({ DEMO_MODE: 'false', NODE_ENV: 'production' }));
  assert.doesNotThrow(() => assertDemoModeSafe({ NODE_ENV: 'production' }));
});

test('generateOtp: LOGIN returns the demo code only in the allowed configuration', () => {
  withProcessEnv('true', 'development', () => assert.equal(generateOtp('LOGIN'), DEMO_OTP_CODE));
  for (const [demo, nodeEnv] of [['true', 'production'], ['true', 'staging'], ['true', undefined], ['TRUE', 'development'], ['false', 'development']]) {
    withProcessEnv(demo, nodeEnv, () => {
      const codes = new Set(Array.from({ length: 200 }, () => generateOtp('LOGIN')));
      assert.ok(codes.size > 1, `LOGIN codes must be random for DEMO_MODE=${demo} NODE_ENV=${nodeEnv}`);
    });
  }
});

test('generateOtp: password reset / missing / unexpected purposes never use the demo code', () => {
  withProcessEnv('true', 'development', () => {
    for (const purpose of ['PASSWORD_RESET', undefined, 'login', 'RECOVERY']) {
      const codes = Array.from({ length: 200 }, () => generateOtp(purpose));
      assert.ok(new Set(codes).size > 1, `purpose=${purpose} must be random`);
      assert.ok(codes.every((c) => /^\d{4}$/.test(c)), `purpose=${purpose} must be 4 digits`);
    }
  });
});

test('generateOtp: random codes are 4-digit strings when demo mode is off', () => {
  withProcessEnv(undefined, 'production', () => {
    const codes = Array.from({ length: 500 }, () => generateOtp('LOGIN'));
    assert.ok(codes.every((c) => /^\d{4}$/.test(c)));
    assert.ok(new Set(codes).size > 100, 'codes should be well distributed');
  });
});

test('hashOtp / verifyOtp behaviour is unchanged', async () => {
  const hash = await hashOtp('0427');
  assert.equal(await verifyOtp('0427', hash), true);
  assert.equal(await verifyOtp('1234', hash), false);
});
