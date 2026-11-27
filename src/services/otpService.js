'use strict';
/**
 * otpService.js
 * Generates, hashes, and verifies 4-digit OTPs.
 * Uses Node.js built-in crypto for generation and bcryptjs for hashing.
 */
const crypto = require('crypto');
const bcrypt = require('bcryptjs');

const SALT_ROUNDS = 10; // Lower than passwords — OTPs are short-lived

/**
 * Demo mode: LOGIN codes are the fixed code below so local demos can sign in
 * without reading an inbox. Hashing, expiry and attempt limits still apply —
 * only the generated value changes.
 *
 * SECURITY: allowlist, not denylist. Enabled only when DEMO_MODE is exactly
 * 'true' AND NODE_ENV is exactly 'development' (both case-sensitive). Unset,
 * 'staging', 'Production', etc. are all off; app.js refuses to start if demo
 * mode is requested in any other configuration (assertDemoModeSafe).
 */
const DEMO_OTP_CODE = '1234';

function isDemoOtpEnabled(env = process.env) {
  return env.DEMO_MODE === 'true' && env.NODE_ENV === 'development';
}

/** True when DEMO_MODE is set to anything other than empty / "false" (any case) — demo mode was requested. */
function isDemoModeRequested(env = process.env) {
  const value = String(env.DEMO_MODE ?? '').trim().toLowerCase();
  return value !== '' && value !== 'false';
}

/** Fail closed: demo mode requested outside the single allowed configuration is a startup error. */
function assertDemoModeSafe(env = process.env) {
  if (isDemoModeRequested(env) && !isDemoOtpEnabled(env)) {
    throw new Error('DEMO_MODE is only allowed with DEMO_MODE=true and NODE_ENV=development. Refusing to start.');
  }
}

/**
 * Generate a cryptographically secure random 4-digit OTP.
 * Returns a zero-padded string, e.g. "0427"
 * @param {string} purpose  'LOGIN' or 'PASSWORD_RESET'
 */
function generateOtp(purpose) {
  // The fixed demo code is for sign-in only. Password reset / account recovery — and any
  // missing or unexpected purpose — always gets a random code.
  if (purpose === 'LOGIN' && isDemoOtpEnabled()) return DEMO_OTP_CODE;

  // Generate a random number 0-9999, zero-pad to 4 digits
  const buf = crypto.randomBytes(4);
  const num = buf.readUInt32BE(0) % 10000;
  return String(num).padStart(4, '0');
}

/**
 * Hash an OTP string using bcrypt.
 * @param {string} otp  Plain 4-digit OTP
 * @returns {Promise<string>} bcrypt hash
 */
async function hashOtp(otp) {
  return bcrypt.hash(otp, SALT_ROUNDS);
}

/**
 * Compare a plain OTP with a bcrypt hash.
 * @param {string} otp      Plain 4-digit OTP entered by user
 * @param {string} hash     Stored bcrypt hash
 * @returns {Promise<boolean>}
 */
async function verifyOtp(otp, hash) {
  return bcrypt.compare(otp, hash);
}

module.exports = {
  generateOtp,
  hashOtp,
  verifyOtp,
  isDemoOtpEnabled,
  isDemoModeRequested,
  assertDemoModeSafe,
  DEMO_OTP_CODE,
};
