'use strict';
/**
 * auth.js — Authentication routes
 *
 * POST /api/auth/login              — Verify email + password, generate + email LOGIN OTP
 * POST /api/auth/verify-otp         — Verify LOGIN OTP, issue JWT access token
 * POST /api/auth/resend-otp         — Resend OTP (rate-limited, purpose-aware)
 * POST /api/auth/logout             — Invalidate session (client-side token discard)
 * POST /api/auth/forgot-password    — Generate + email PASSWORD_RESET OTP
 * POST /api/auth/verify-reset-otp   — Verify PASSWORD_RESET OTP, return verified flag
 * POST /api/auth/reset-password     — Apply new password (requires verified reset OTP)
 */
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');

const { query } = require('../db/pool');
const { generateOtp, hashOtp, verifyOtp } = require('../services/otpService');
const { sendOtpEmail } = require('../services/emailService');
const { logEvent } = require('../services/auditService');
const { authenticateToken } = require('../middleware/auth');

const router = express.Router();

// ---------------------------------------------------------------------------
// Rate limiters
// ---------------------------------------------------------------------------
const loginLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000'),
  max: parseInt(process.env.RATE_LIMIT_MAX_LOGIN || '10'),
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, error: 'Too many login attempts. Please try again in 15 minutes.' },
});

const otpLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000'),
  max: parseInt(process.env.RATE_LIMIT_MAX_OTP || '15'),
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, error: 'Too many OTP requests. Please wait before trying again.' },
});

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const OTP_EXPIRES_MINUTES        = parseInt(process.env.OTP_EXPIRES_MINUTES        || '5');
const OTP_MAX_ATTEMPTS           = parseInt(process.env.OTP_MAX_ATTEMPTS           || '5');
const OTP_RESEND_COOLDOWN_SECONDS = parseInt(process.env.OTP_RESEND_COOLDOWN_SECONDS || '60');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function getClientIp(req) {
  return req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip || 'unknown';
}

function signAccessToken(user) {
  const envExp = (process.env.JWT_ACCESS_EXPIRES || '').trim();
  const expiresIn = (!envExp || envExp === '0m' || envExp === '0s' || envExp === '0') ? '15m' : envExp;
  return jwt.sign(
    {
      userId:   user.id,
      email:    user.email,
      role:     user.role,
      clientId: user.client_id || null,
    },
    process.env.JWT_SECRET,
    { expiresIn }
  );
}

/**
 * Invalidate all active OTPs for a user+purpose, then insert a new one.
 * Returns the plain OTP (for emailing).
 */
async function issueOtp(userId, purpose) {
  // Invalidate existing active OTPs for this user+purpose
  await query(
    `UPDATE otp_verifications
        SET verified = TRUE
      WHERE user_id = $1 AND purpose = $2 AND verified = FALSE`,
    [userId, purpose]
  );

  const otp       = generateOtp();
  const otpHash   = await hashOtp(otp);
  const expiresAt = new Date(Date.now() + OTP_EXPIRES_MINUTES * 60 * 1000);

  await query(
    `INSERT INTO otp_verifications (user_id, otp_hash, expires_at, purpose)
     VALUES ($1, $2, $3, $4)`,
    [userId, otpHash, expiresAt, purpose]
  );

  return otp;
}

// ---------------------------------------------------------------------------
// POST /api/auth/login
// Body: { email, password, loginType? }
//   loginType = 'super-admin' enforces that only SUPER_ADMIN can proceed
// ---------------------------------------------------------------------------
router.post('/login', loginLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, password, loginType } = req.body;

  if (!email || typeof email !== 'string') {
    return res.status(400).json({ success: false, error: 'Email is required.' });
  }
  if (!password || typeof password !== 'string') {
    return res.status(400).json({ success: false, error: 'Password is required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const INVALID_MSG = 'Invalid email or password.';

  try {
    const result = await query(
      `SELECT id, client_id, name, email, password_hash, role, is_active
         FROM users WHERE email = $1 LIMIT 1`,
      [normalizedEmail]
    );

    if (result.rows.length === 0) {
      await logEvent(null, 'login_attempt', ip, { reason: 'user_not_found' });
      return res.status(401).json({ success: false, error: INVALID_MSG });
    }

    const user = result.rows[0];

    if (!user.is_active) {
      await logEvent(user.id, 'login_attempt', ip, { reason: 'account_inactive' });
      return res.status(403).json({
        success: false,
        error: 'Your account has been disabled. Please contact your administrator.',
      });
    }

    // Portal guards — backend enforces, never trusts frontend
    if (loginType === 'super-admin' && user.role !== 'SUPER_ADMIN') {
      await logEvent(user.id, 'login_attempt', ip, { reason: 'wrong_login_portal' });
      return res.status(401).json({ success: false, error: INVALID_MSG });
    }
    if (loginType === 'client' && user.role === 'SUPER_ADMIN') {
      await logEvent(user.id, 'login_attempt', ip, { reason: 'super_admin_on_client_portal' });
      return res.status(401).json({ success: false, error: INVALID_MSG });
    }

    const passwordMatch = await bcrypt.compare(password, user.password_hash);
    if (!passwordMatch) {
      await logEvent(user.id, 'password_failed', ip, {});
      return res.status(401).json({ success: false, error: INVALID_MSG });
    }

    // Issue a LOGIN OTP
    const otp = await issueOtp(user.id, 'LOGIN');
    await sendOtpEmail({ to: user.email, otp, userName: user.name, role: user.role, purpose: 'LOGIN' });
    await logEvent(user.id, 'otp_sent', ip, { purpose: 'LOGIN' });

    return res.json({
      success:     true,
      requiresOtp: true,
      message:     `A 4-digit verification code has been sent to ${user.email}.`,
    });
  } catch (err) {
    console.error('[Auth] /login error:', err.message);
    return res.status(500).json({ success: false, error: 'An internal error occurred. Please try again.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/verify-otp
// Body: { email, otp }
// Verifies a LOGIN-purpose OTP and issues a JWT.
// ---------------------------------------------------------------------------
router.post('/verify-otp', otpLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, otp } = req.body;

  if (!email || !otp) {
    return res.status(400).json({ success: false, error: 'Email and OTP are required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const cleanOtp = String(otp).trim();

  if (!/^\d{4}$/.test(cleanOtp)) {
    return res.status(400).json({ success: false, error: 'OTP must be exactly 4 digits.' });
  }

  try {
    const userResult = await query(
      `SELECT id, client_id, name, email, role, is_active
         FROM users WHERE email = $1 LIMIT 1`,
      [normalizedEmail]
    );

    if (userResult.rows.length === 0) {
      return res.status(401).json({ success: false, error: 'Invalid OTP.' });
    }

    const user = userResult.rows[0];

    if (!user.is_active) {
      return res.status(403).json({ success: false, error: 'Your account has been disabled.' });
    }

    // Find latest unverified, unexpired LOGIN OTP
    const otpResult = await query(
      `SELECT id, otp_hash, expires_at, attempt_count
         FROM otp_verifications
        WHERE user_id = $1
          AND purpose  = 'LOGIN'
          AND verified = FALSE
          AND expires_at > NOW()
        ORDER BY created_at DESC
        LIMIT 1`,
      [user.id]
    );

    if (otpResult.rows.length === 0) {
      const expiredResult = await query(
        `SELECT id FROM otp_verifications
          WHERE user_id = $1 AND purpose = 'LOGIN'
            AND verified = FALSE AND expires_at <= NOW()
          LIMIT 1`,
        [user.id]
      );
      if (expiredResult.rows.length > 0) {
        await logEvent(user.id, 'otp_expired', ip, {});
        return res.status(401).json({
          success: false,
          error:   'OTP expired. Please request a new verification code.',
          expired: true,
        });
      }
      return res.status(401).json({ success: false, error: 'Invalid OTP. Please request a new code.' });
    }

    const otpRecord = otpResult.rows[0];

    if (otpRecord.attempt_count >= OTP_MAX_ATTEMPTS) {
      await query(`UPDATE otp_verifications SET verified = TRUE WHERE id = $1`, [otpRecord.id]);
      await logEvent(user.id, 'otp_max_attempts', ip, {});
      return res.status(429).json({
        success:             false,
        error:               'Maximum OTP attempts exceeded. Please request a new verification code.',
        maxAttemptsExceeded: true,
      });
    }

    // Increment attempt count before comparing (prevents timing attacks)
    await query(
      `UPDATE otp_verifications SET attempt_count = attempt_count + 1 WHERE id = $1`,
      [otpRecord.id]
    );

    const isValid = await verifyOtp(cleanOtp, otpRecord.otp_hash);

    if (!isValid) {
      const remainingAttempts = OTP_MAX_ATTEMPTS - (otpRecord.attempt_count + 1);
      await logEvent(user.id, 'otp_failed', ip, { remaining: remainingAttempts });
      return res.status(401).json({
        success: false,
        error: remainingAttempts > 0
          ? `Invalid OTP. ${remainingAttempts} attempt${remainingAttempts === 1 ? '' : 's'} remaining.`
          : 'Invalid OTP. No attempts remaining — please request a new code.',
      });
    }

    // Mark OTP as used
    await query(`UPDATE otp_verifications SET verified = TRUE WHERE id = $1`, [otpRecord.id]);

    // Update last login timestamp
    await query(
      `UPDATE users SET last_login_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [user.id]
    );

    const accessToken = signAccessToken(user);
    await logEvent(user.id, 'login_success', ip, { role: user.role });

    return res.json({
      success:       true,
      authenticated: true,
      accessToken,
      user: {
        id:       user.id,
        name:     user.name,
        email:    user.email,
        role:     user.role,
        clientId: user.client_id || null,
      },
    });
  } catch (err) {
    console.error('[Auth] /verify-otp error:', err.message);
    return res.status(500).json({ success: false, error: 'An internal error occurred. Please try again.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/resend-otp
// Body: { email, purpose? }  (purpose defaults to 'LOGIN')
// ---------------------------------------------------------------------------
router.post('/resend-otp', otpLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email } = req.body;
  const purpose = req.body.purpose === 'PASSWORD_RESET' ? 'PASSWORD_RESET' : 'LOGIN';

  if (!email) {
    return res.status(400).json({ success: false, error: 'Email is required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();

  try {
    const userResult = await query(
      `SELECT id, name, email, role, is_active FROM users WHERE email = $1 LIMIT 1`,
      [normalizedEmail]
    );

    if (userResult.rows.length === 0) {
      return res.json({ success: true, message: 'If the account exists, a new OTP has been sent.' });
    }

    const user = userResult.rows[0];

    if (!user.is_active) {
      return res.status(403).json({ success: false, error: 'Account is disabled.' });
    }

    // Enforce resend cooldown (check most recent OTP for this purpose)
    const recentResult = await query(
      `SELECT created_at FROM otp_verifications
        WHERE user_id = $1 AND purpose = $2
        ORDER BY created_at DESC
        LIMIT 1`,
      [user.id, purpose]
    );

    if (recentResult.rows.length > 0) {
      const lastSentAt     = new Date(recentResult.rows[0].created_at);
      const secondsElapsed = (Date.now() - lastSentAt.getTime()) / 1000;

      if (secondsElapsed < OTP_RESEND_COOLDOWN_SECONDS) {
        const waitSeconds = Math.ceil(OTP_RESEND_COOLDOWN_SECONDS - secondsElapsed);
        return res.status(429).json({
          success: false,
          error: `Please wait ${waitSeconds} second${waitSeconds === 1 ? '' : 's'} before requesting a new OTP.`,
          retryAfterSeconds: waitSeconds,
        });
      }
    }

    const otp = await issueOtp(user.id, purpose);
    await sendOtpEmail({ to: user.email, otp, userName: user.name, role: user.role, purpose });
    await logEvent(user.id, 'resend_otp', ip, { purpose });

    return res.json({
      success: true,
      message: 'A new verification code has been sent to your email.',
    });
  } catch (err) {
    console.error('[Auth] /resend-otp error:', err.message);
    return res.status(500).json({ success: false, error: 'Failed to resend verification code. Please try again.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/logout   (requires valid JWT)
// ---------------------------------------------------------------------------
router.post('/logout', authenticateToken, async (req, res) => {
  const ip = getClientIp(req);
  try {
    await logEvent(req.user.id, 'logout', ip, {});
    return res.json({ success: true, message: 'Signed out successfully.' });
  } catch (err) {
    console.error('[Auth] /logout error:', err.message);
    return res.status(500).json({ success: false, error: 'Logout failed.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/forgot-password
// Body: { email }
// Generates a 4-digit PASSWORD_RESET OTP and emails it.
// Always returns a generic message to prevent account enumeration.
// ---------------------------------------------------------------------------
router.post('/forgot-password', loginLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email } = req.body;

  if (!email) {
    return res.status(400).json({ success: false, error: 'Email is required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const SUCCESS_MSG = 'If an account exists for this email, a verification code has been sent.';

  try {
    const userResult = await query(
      `SELECT id, name, email, role, is_active FROM users WHERE email = $1 LIMIT 1`,
      [normalizedEmail]
    );

    if (userResult.rows.length === 0 || !userResult.rows[0].is_active) {
      return res.json({ success: true, message: SUCCESS_MSG });
    }

    const user = userResult.rows[0];

    // Enforce resend cooldown for PASSWORD_RESET
    const recentResult = await query(
      `SELECT created_at FROM otp_verifications
        WHERE user_id = $1 AND purpose = 'PASSWORD_RESET'
        ORDER BY created_at DESC
        LIMIT 1`,
      [user.id]
    );

    if (recentResult.rows.length > 0) {
      const lastSentAt     = new Date(recentResult.rows[0].created_at);
      const secondsElapsed = (Date.now() - lastSentAt.getTime()) / 1000;
      if (secondsElapsed < OTP_RESEND_COOLDOWN_SECONDS) {
        // Return success message (don't reveal cooldown to unauthenticated caller)
        return res.json({ success: true, message: SUCCESS_MSG });
      }
    }

    const otp = await issueOtp(user.id, 'PASSWORD_RESET');
    await sendOtpEmail({ to: user.email, otp, userName: user.name, role: user.role, purpose: 'PASSWORD_RESET' });
    await logEvent(user.id, 'password_reset_requested', ip, {});

    return res.json({ success: true, message: SUCCESS_MSG });
  } catch (err) {
    console.error('[Auth] /forgot-password error:', err.message);
    return res.json({ success: true, message: SUCCESS_MSG }); // still return success
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/verify-reset-otp
// Body: { email, otp }
// Verifies a PASSWORD_RESET OTP.
// Does NOT issue a JWT — just confirms the OTP is correct so the frontend
// can advance to the new-password form. The OTP stays active (verified=FALSE)
// until /reset-password consumes it.
// ---------------------------------------------------------------------------
router.post('/verify-reset-otp', otpLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, otp } = req.body;

  if (!email || !otp) {
    return res.status(400).json({ success: false, error: 'Email and OTP are required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const cleanOtp = String(otp).trim();

  if (!/^\d{4}$/.test(cleanOtp)) {
    return res.status(400).json({ success: false, error: 'OTP must be exactly 4 digits.' });
  }

  try {
    const userResult = await query(
      `SELECT id FROM users WHERE email = $1 AND is_active = TRUE LIMIT 1`,
      [normalizedEmail]
    );

    if (userResult.rows.length === 0) {
      return res.status(401).json({ success: false, error: 'Invalid OTP.' });
    }

    const user = userResult.rows[0];

    const otpResult = await query(
      `SELECT id, otp_hash, expires_at, attempt_count
         FROM otp_verifications
        WHERE user_id = $1
          AND purpose  = 'PASSWORD_RESET'
          AND verified = FALSE
          AND expires_at > NOW()
        ORDER BY created_at DESC
        LIMIT 1`,
      [user.id]
    );

    if (otpResult.rows.length === 0) {
      const expiredResult = await query(
        `SELECT id FROM otp_verifications
          WHERE user_id = $1 AND purpose = 'PASSWORD_RESET'
            AND verified = FALSE AND expires_at <= NOW()
          LIMIT 1`,
        [user.id]
      );
      if (expiredResult.rows.length > 0) {
        await logEvent(user.id, 'otp_expired', ip, { purpose: 'PASSWORD_RESET' });
        return res.status(401).json({
          success: false,
          error:   'OTP expired. Please request a new password reset code.',
          expired: true,
        });
      }
      return res.status(401).json({ success: false, error: 'Invalid OTP. Please request a new code.' });
    }

    const otpRecord = otpResult.rows[0];

    if (otpRecord.attempt_count >= OTP_MAX_ATTEMPTS) {
      await query(`UPDATE otp_verifications SET verified = TRUE WHERE id = $1`, [otpRecord.id]);
      await logEvent(user.id, 'otp_max_attempts', ip, { purpose: 'PASSWORD_RESET' });
      return res.status(429).json({
        success:             false,
        error:               'Maximum OTP attempts exceeded. Please request a new reset code.',
        maxAttemptsExceeded: true,
      });
    }

    await query(
      `UPDATE otp_verifications SET attempt_count = attempt_count + 1 WHERE id = $1`,
      [otpRecord.id]
    );

    const isValid = await verifyOtp(cleanOtp, otpRecord.otp_hash);

    if (!isValid) {
      const remainingAttempts = OTP_MAX_ATTEMPTS - (otpRecord.attempt_count + 1);
      await logEvent(user.id, 'otp_failed', ip, { purpose: 'PASSWORD_RESET', remaining: remainingAttempts });
      return res.status(401).json({
        success: false,
        error: remainingAttempts > 0
          ? `Invalid OTP. ${remainingAttempts} attempt${remainingAttempts === 1 ? '' : 's'} remaining.`
          : 'Invalid OTP. No attempts remaining — please request a new code.',
      });
    }

    // OTP verified — leave it active; /reset-password will consume it
    await logEvent(user.id, 'otp_verified', ip, { purpose: 'PASSWORD_RESET' });

    return res.json({
      success:  true,
      otpValid: true,
      message:  'OTP verified. Please enter your new password.',
    });
  } catch (err) {
    console.error('[Auth] /verify-reset-otp error:', err.message);
    return res.status(500).json({ success: false, error: 'An internal error occurred. Please try again.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/reset-password
// Body: { email, otp, newPassword, confirmPassword }
// Verifies the PASSWORD_RESET OTP one final time, then applies the new password.
// ---------------------------------------------------------------------------
router.post('/reset-password', otpLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, otp, newPassword, confirmPassword } = req.body;

  if (!email || !otp || !newPassword) {
    return res.status(400).json({
      success: false,
      error:   'Email, OTP, and new password are required.',
    });
  }

  if (newPassword.length < 8) {
    return res.status(400).json({
      success: false,
      error:   'Password must be at least 8 characters.',
    });
  }

  if (confirmPassword !== undefined && newPassword !== confirmPassword) {
    return res.status(400).json({
      success: false,
      error:   'Passwords do not match.',
    });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const cleanOtp = String(otp).trim();

  if (!/^\d{4}$/.test(cleanOtp)) {
    return res.status(400).json({ success: false, error: 'OTP must be exactly 4 digits.' });
  }

  try {
    const userResult = await query(
      `SELECT id FROM users WHERE email = $1 AND is_active = TRUE LIMIT 1`,
      [normalizedEmail]
    );

    if (userResult.rows.length === 0) {
      return res.status(400).json({ success: false, error: 'Invalid or expired OTP.' });
    }

    const user = userResult.rows[0];

    // Find a verified-flagged=false, unexpired PASSWORD_RESET OTP
    const otpResult = await query(
      `SELECT id, otp_hash, attempt_count
         FROM otp_verifications
        WHERE user_id = $1
          AND purpose  = 'PASSWORD_RESET'
          AND verified = FALSE
          AND expires_at > NOW()
        ORDER BY created_at DESC
        LIMIT 1`,
      [user.id]
    );

    if (otpResult.rows.length === 0) {
      return res.status(400).json({ success: false, error: 'Invalid or expired OTP.' });
    }

    const otpRecord = otpResult.rows[0];

    if (otpRecord.attempt_count >= OTP_MAX_ATTEMPTS) {
      await query(`UPDATE otp_verifications SET verified = TRUE WHERE id = $1`, [otpRecord.id]);
      return res.status(429).json({
        success: false,
        error:   'Maximum OTP attempts exceeded. Please request a new reset code.',
      });
    }

    await query(
      `UPDATE otp_verifications SET attempt_count = attempt_count + 1 WHERE id = $1`,
      [otpRecord.id]
    );

    const isValid = await verifyOtp(cleanOtp, otpRecord.otp_hash);

    if (!isValid) {
      return res.status(400).json({ success: false, error: 'Invalid or expired OTP.' });
    }

    // Hash and apply new password
    const newHash = await bcrypt.hash(newPassword, 12);

    await query(
      `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`,
      [newHash, user.id]
    );

    // Consume the OTP
    await query(
      `UPDATE otp_verifications SET verified = TRUE WHERE id = $1`,
      [otpRecord.id]
    );

    // Invalidate any remaining PASSWORD_RESET OTPs for this user
    await query(
      `UPDATE otp_verifications SET verified = TRUE
        WHERE user_id = $1 AND purpose = 'PASSWORD_RESET' AND verified = FALSE`,
      [user.id]
    );

    await logEvent(user.id, 'password_reset_completed', ip, {});

    return res.json({
      success: true,
      message: 'Password reset successfully. Please sign in with your new password.',
    });
  } catch (err) {
    console.error('[Auth] /reset-password error:', err.message);
    return res.status(500).json({ success: false, error: 'Password reset failed. Please try again.' });
  }
});

module.exports = router;
