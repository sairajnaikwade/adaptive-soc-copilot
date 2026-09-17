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
 * Generate a cryptographically secure random 4-digit OTP.
 * Returns a zero-padded string, e.g. "0427"
 */
function generateOtp() {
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

module.exports = { generateOtp, hashOtp, verifyOtp };
