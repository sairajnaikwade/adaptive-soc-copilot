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
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const { query } = require('../db/pool');
const { generateOtp, hashOtp, verifyOtp } = require('../services/otpService');
const { sendOtpEmail } = require('../services/emailService');
const { logEvent } = require('../services/auditService');
const { authenticateToken } = require('../middleware/auth');
const { loginLimiter, otpLimiter } = require('../middleware/rateLimiter');

const router = express.Router();

// ---------------------------------------------------------------------------
// Constants & Refresh Token Settings
// ---------------------------------------------------------------------------
const REFRESH_COOKIE_NAME        = 'soc_refresh_token';
const REFRESH_TOKEN_EXPIRY_MS    = 7 * 24 * 60 * 60 * 1000; // 7 days

function getRefreshCookieOptions(rememberMe = true) {
  const isProd = process.env.NODE_ENV === 'production';
  const opts = {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    path: '/',
  };
  if (rememberMe) {
    opts.maxAge = REFRESH_TOKEN_EXPIRY_MS;
  }
  return opts;
}

function parseCookies(req) {
  const header = req.headers?.cookie;
  if (!header || typeof header !== 'string') return {};
  const cookies = {};
  header.split(';').forEach((cookie) => {
    const parts = cookie.split('=');
    const name = parts[0]?.trim();
    if (name) {
      cookies[name] = decodeURIComponent(parts.slice(1).join('=').trim());
    }
  });
  return cookies;
}

let rtTableInitialized = false;
async function ensureRefreshTokensTable() {
  if (rtTableInitialized) return;
  try {
    await query(`
      CREATE TABLE IF NOT EXISTS refresh_tokens (
        id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash  TEXT        NOT NULL,
        expires_at  TIMESTAMPTZ NOT NULL,
        created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS idx_rt_user_id ON refresh_tokens(user_id);
      CREATE INDEX IF NOT EXISTS idx_rt_token_hash ON refresh_tokens(token_hash);
    `);
    rtTableInitialized = true;
  } catch (err) {
    console.error('[Auth] Failed to ensure refresh_tokens table:', err.message);
  }
}

async function createAndStoreRefreshToken(userId, res, rememberMe = true) {
  await ensureRefreshTokensTable();
  const rawToken = crypto.randomBytes(40).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_EXPIRY_MS);

  await query(
    `INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
     VALUES ($1, $2, $3)`,
    [userId, tokenHash, expiresAt]
  );

  res.cookie(REFRESH_COOKIE_NAME, rawToken, getRefreshCookieOptions(rememberMe));
  return rawToken;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const OTP_EXPIRES_MINUTES        = parseInt(process.env.OTP_EXPIRES_MINUTES        || '5');
const OTP_MAX_ATTEMPTS           = parseInt(process.env.OTP_MAX_ATTEMPTS           || '5');
const OTP_RESEND_COOLDOWN_SECONDS = parseInt(process.env.OTP_RESEND_COOLDOWN_SECONDS || '60');
const CLIENT_INACTIVE_MSG = 'Your organization has been deactivated. Please contact the platform administrator.';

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

  const otp       = generateOtp(purpose);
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
// Body: { email, password, loginType?, role?, accountId? }
//   loginType = 'super-admin' enforces that only SUPER_ADMIN can proceed
//   loginType = 'client' enforces that SUPER_ADMIN accounts are excluded
//   accountId: optional explicit account ID when disambiguating multi-role accounts
// ---------------------------------------------------------------------------
router.post('/login', loginLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, password, loginType, role: requestedRole, accountId } = req.body;

  if (!email || typeof email !== 'string') {
    return res.status(400).json({ success: false, error: 'Email is required.' });
  }
  if (!password || typeof password !== 'string') {
    return res.status(400).json({ success: false, error: 'Password is required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const INVALID_MSG = 'Invalid email or password.';

  try {
    // 1. Fetch all accounts associated with this email
    const result = await query(
      `SELECT u.id, u.client_id, u.name, u.email, u.password_hash, u.role, u.is_active,
              c.name AS client_name, c.is_active AS client_is_active
         FROM users u
         LEFT JOIN clients c ON u.client_id = c.id
        WHERE LOWER(u.email) = $1`,
      [normalizedEmail]
    );

    if (result.rows.length === 0) {
      await logEvent(null, 'login_attempt', ip, { reason: 'user_not_found' });
      return res.status(401).json({ success: false, error: INVALID_MSG });
    }

    // 2. Filter candidates by portal type
    let candidateAccounts = result.rows;

    if (loginType === 'super-admin') {
      candidateAccounts = candidateAccounts.filter((u) => u.role === 'SUPER_ADMIN');
      if (candidateAccounts.length === 0) {
        await logEvent(null, 'login_attempt', ip, { reason: 'wrong_login_portal' });
        return res.status(401).json({ success: false, error: INVALID_MSG });
      }
    } else if (loginType === 'client') {
      candidateAccounts = candidateAccounts.filter((u) => u.role !== 'SUPER_ADMIN');
      if (candidateAccounts.length === 0) {
        await logEvent(null, 'login_attempt', ip, { reason: 'super_admin_on_client_portal' });
        return res.status(401).json({ success: false, error: INVALID_MSG });
      }
    }

    // 3. Filter active accounts
    const activeCandidates = candidateAccounts.filter((u) => {
      if (!u.is_active) return false;
      // If client account, organization must also be active
      if (u.client_id && u.client_is_active === false) return false;
      return true;
    });

    if (activeCandidates.length === 0) {
      await logEvent(candidateAccounts[0]?.id || null, 'login_attempt', ip, { reason: 'account_inactive' });
      return res.status(403).json({
        success: false,
        error: 'Your account or organization has been disabled. Please contact your administrator.',
      });
    }

    // 4. Verify password for active candidate accounts
    const verifiedAccounts = [];
    for (const candidate of activeCandidates) {
      const isMatch = await bcrypt.compare(password, candidate.password_hash);
      if (isMatch) {
        verifiedAccounts.push(candidate);
      }
    }

    if (verifiedAccounts.length === 0) {
      await logEvent(activeCandidates[0]?.id || null, 'password_failed', ip, {});
      return res.status(401).json({ success: false, error: INVALID_MSG });
    }

    // 5. Account resolution
    let selectedUser = null;

    if (accountId) {
      // Browser supplied an explicit accountId — verify it is strictly within the verified accounts
      selectedUser = verifiedAccounts.find((a) => a.id === accountId);
      if (!selectedUser) {
        await logEvent(null, 'login_attempt', ip, { reason: 'unauthorized_account_id' });
        return res.status(401).json({ success: false, error: INVALID_MSG });
      }
    } else if (verifiedAccounts.length === 1) {
      // Exactly one matching account
      selectedUser = verifiedAccounts[0];
    } else {
      // Multiple verified accounts exist for this email
      // Check if requestedRole uniquely disambiguates
      if (requestedRole) {
        const normRequestedRole = requestedRole.trim().toUpperCase().replace('-', '_');
        const roleMatches = verifiedAccounts.filter((a) => a.role === normRequestedRole);
        if (roleMatches.length === 1) {
          selectedUser = roleMatches[0];
        }
      }

      // If still ambiguous or no unique selection, return safe account selection choices
      if (!selectedUser) {
        return res.json({
          success: true,
          requiresAccountSelection: true,
          accounts: verifiedAccounts.map((a) => ({
            id: a.id,
            role: a.role,
            name: a.name,
            clientId: a.client_id,
            clientName: a.client_name || (a.role === 'SUPER_ADMIN' ? 'Platform Administration' : 'Client Organization'),
          })),
          message: 'Multiple accounts found for this email. Please select an account to continue.',
        });
      }
    }

    // Checked after the password so organization state is not revealed to unauthenticated callers
    if (selectedUser.client_id && selectedUser.client_is_active === false) {
      await logEvent(selectedUser.id, 'login_attempt', ip, { reason: 'client_inactive' });
      return res.status(403).json({ success: false, error: CLIENT_INACTIVE_MSG });
    }

    // 6. Issue a LOGIN OTP for the securely verified and selected account
    const otp = await issueOtp(selectedUser.id, 'LOGIN');
    await sendOtpEmail({
      to: selectedUser.email,
      otp,
      userName: selectedUser.name,
      role: selectedUser.role,
      purpose: 'LOGIN',
    });
    await logEvent(selectedUser.id, 'otp_sent', ip, { purpose: 'LOGIN', role: selectedUser.role });

    return res.json({
      success:     true,
      requiresOtp: true,
      accountId:   selectedUser.id,
      role:        selectedUser.role,
      clientName:  selectedUser.client_name || null,
      message:     `A 4-digit verification code has been sent to ${selectedUser.email}.`,
    });
  } catch (err) {
    console.error('[Auth] /login error:', err.message);
    return res.status(500).json({ success: false, error: 'An internal error occurred. Please try again.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/verify-otp
// Body: { email, otp, accountId? }
// Verifies a LOGIN-purpose OTP and issues a JWT for the verified account.
// ---------------------------------------------------------------------------
router.post('/verify-otp', otpLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, otp, accountId, rememberMe = true } = req.body;

  if (!email || !otp) {
    return res.status(400).json({ success: false, error: 'Email and OTP are required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const cleanOtp = String(otp).trim();

  if (!/^\d{4}$/.test(cleanOtp)) {
    return res.status(400).json({ success: false, error: 'OTP must be exactly 4 digits.' });
  }

  try {
    let userResult;

    if (accountId) {
      // Look up specific account by id and normalized email
      userResult = await query(
        `SELECT u.id, u.client_id, u.name, u.email, u.role, u.is_active,
                c.is_active AS client_is_active
           FROM users u
           LEFT JOIN clients c ON u.client_id = c.id
          WHERE u.id = $1 AND LOWER(u.email) = $2
          LIMIT 1`,
        [accountId, normalizedEmail]
      );
    } else {
      // Fallback: look up by active LOGIN OTP
      userResult = await query(
        `SELECT u.id, u.client_id, u.name, u.email, u.role, u.is_active,
                c.is_active AS client_is_active
           FROM users u
           JOIN otp_verifications ov ON ov.user_id = u.id
           LEFT JOIN clients c ON u.client_id = c.id
          WHERE LOWER(u.email) = $1
            AND ov.purpose = 'LOGIN'
            AND ov.verified = FALSE
            AND ov.expires_at > NOW()
          ORDER BY ov.created_at DESC
          LIMIT 1`,
        [normalizedEmail]
      );

      // If no active OTP was found via join, check if there's only 1 matching user
      if (userResult.rows.length === 0) {
        userResult = await query(
          `SELECT u.id, u.client_id, u.name, u.email, u.role, u.is_active,
                  c.is_active AS client_is_active
             FROM users u
             LEFT JOIN clients c ON u.client_id = c.id
            WHERE LOWER(u.email) = $1
            LIMIT 2`,
          [normalizedEmail]
        );
        // Only safe if exactly 1 user exists
        if (userResult.rows.length !== 1) {
          userResult = { rows: [] };
        }
      }
    }

    if (userResult.rows.length === 0) {
      return res.status(401).json({ success: false, error: 'Invalid OTP.' });
    }

    const user = userResult.rows[0];

    if (!user.is_active || (user.client_id && user.client_is_active === false)) {
      return res.status(403).json({ success: false, error: 'Your account has been disabled.' });
    }

    if (user.client_id && user.client_is_active === false) {
      return res.status(403).json({ success: false, error: CLIENT_INACTIVE_MSG });
    }

    // Find latest unverified, unexpired LOGIN OTP for this specific user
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

    // Update last login timestamp for this specific account
    await query(
      `UPDATE users SET last_login_at = NOW(), updated_at = NOW() WHERE id = $1`,
      [user.id]
    );

    const accessToken = signAccessToken(user);
    await createAndStoreRefreshToken(user.id, res, Boolean(rememberMe));
    await logEvent(user.id, 'login_success', ip, { role: user.role, client_id: user.client_id });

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
// ---------------------------------------------------------------------------
// POST /api/auth/resend-otp
// Body: { email, purpose?, accountId? }  (purpose defaults to 'LOGIN')
// ---------------------------------------------------------------------------
router.post('/resend-otp', otpLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, accountId } = req.body;
  const purpose = req.body.purpose === 'PASSWORD_RESET' ? 'PASSWORD_RESET' : 'LOGIN';

  if (!email) {
    return res.status(400).json({ success: false, error: 'Email is required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();

  try {
    let userResult;

    if (accountId) {
      userResult = await query(
        `SELECT id, name, email, role, is_active FROM users WHERE id = $1 AND LOWER(email) = $2 LIMIT 1`,
        [accountId, normalizedEmail]
      );
    } else {
      // Find account with most recent OTP for this purpose, or unique active user
      userResult = await query(
        `SELECT u.id, u.name, u.email, u.role, u.is_active
           FROM users u
           JOIN otp_verifications ov ON ov.user_id = u.id
          WHERE LOWER(u.email) = $1 AND ov.purpose = $2
          ORDER BY ov.created_at DESC
          LIMIT 1`,
        [normalizedEmail, purpose]
      );

      if (userResult.rows.length === 0) {
        userResult = await query(
          `SELECT id, name, email, role, is_active FROM users WHERE LOWER(email) = $1 LIMIT 2`,
          [normalizedEmail]
        );
        if (userResult.rows.length !== 1) {
          userResult = { rows: [] };
        }
      }
    }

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
// POST /api/auth/refresh
// Issues a fresh short-lived JWT access token using the HttpOnly refresh token cookie.
// Rotates the refresh token (single-use semantics).
// ---------------------------------------------------------------------------
router.post('/refresh', async (req, res) => {
  const ip = getClientIp(req);
  await ensureRefreshTokensTable();

  const cookies = parseCookies(req);
  const rawToken = cookies[REFRESH_COOKIE_NAME] || req.body?.refreshToken;

  if (!rawToken || typeof rawToken !== 'string') {
    return res.status(401).json({
      success: false,
      error: 'Authentication required. No refresh token provided.',
    });
  }

  const tokenHash = crypto.createHash('sha256').update(rawToken.trim()).digest('hex');

  try {
    const result = await query(
      `SELECT rt.id AS token_id, rt.expires_at,
              u.id, u.client_id, u.name, u.email, u.role, u.is_active,
              c.is_active AS client_is_active
         FROM refresh_tokens rt
         JOIN users u ON rt.user_id = u.id
         LEFT JOIN clients c ON u.client_id = c.id
        WHERE rt.token_hash = $1
        LIMIT 1`,
      [tokenHash]
    );

    if (result.rows.length === 0) {
      res.clearCookie(REFRESH_COOKIE_NAME, getRefreshCookieOptions(true));
      return res.status(401).json({
        success: false,
        error: 'Invalid or revoked refresh session. Please sign in again.',
      });
    }

    const session = result.rows[0];

    // Check expiration
    if (new Date(session.expires_at) <= new Date()) {
      await query(`DELETE FROM refresh_tokens WHERE id = $1`, [session.token_id]);
      res.clearCookie(REFRESH_COOKIE_NAME, getRefreshCookieOptions(true));
      return res.status(401).json({
        success: false,
        error: 'Refresh session expired. Please sign in again.',
      });
    }

    // Check user and client status
    if (!session.is_active || (session.client_id && session.client_is_active === false)) {
      // Invalidate all sessions for disabled user
      await query(`DELETE FROM refresh_tokens WHERE user_id = $1`, [session.id]);
      res.clearCookie(REFRESH_COOKIE_NAME, getRefreshCookieOptions(true));
      await logEvent(session.id, 'session_revoked_inactive', ip, {});
      return res.status(403).json({
        success: false,
        error: 'Your account or organization has been disabled.',
      });
    }

    // Rotate refresh token (revoke current token, issue fresh one)
    await query(`DELETE FROM refresh_tokens WHERE id = $1`, [session.token_id]);
    await createAndStoreRefreshToken(session.id, res, true);

    // Issue fresh access token
    const accessToken = signAccessToken({
      id: session.id,
      email: session.email,
      role: session.role,
      client_id: session.client_id,
    });

    return res.json({
      success: true,
      accessToken,
      user: {
        id: session.id,
        name: session.name,
        email: session.email,
        role: session.role,
        clientId: session.client_id || null,
      },
    });
  } catch (err) {
    console.error('[Auth] /refresh error:', err.message);
    return res.status(500).json({ success: false, error: 'Failed to refresh authentication session.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/logout
// Revokes the refresh session in DB, clears the HttpOnly cookie, and invalidates auth.
// Does NOT require a valid access token so expired sessions can always clean up cleanly.
// ---------------------------------------------------------------------------
router.post('/logout', async (req, res) => {
  const ip = getClientIp(req);
  await ensureRefreshTokensTable();

  // Try extracting user from Authorization header if present
  let userId = null;
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    try {
      const payload = jwt.verify(authHeader.slice(7).trim(), process.env.JWT_SECRET);
      userId = payload.userId;
    } catch {
      // Token might be expired, which is normal on logout
      try {
        const decoded = jwt.decode(authHeader.slice(7).trim());
        if (decoded?.userId) userId = decoded.userId;
      } catch {}
    }
  }

  // Extract refresh token from cookie or body
  const cookies = parseCookies(req);
  const rawToken = cookies[REFRESH_COOKIE_NAME] || req.body?.refreshToken;

  try {
    if (rawToken && typeof rawToken === 'string') {
      const tokenHash = crypto.createHash('sha256').update(rawToken.trim()).digest('hex');
      const rtRes = await query(`DELETE FROM refresh_tokens WHERE token_hash = $1 RETURNING user_id`, [tokenHash]);
      if (!userId && rtRes.rows.length > 0) {
        userId = rtRes.rows[0].user_id;
      }
    } else if (userId) {
      await query(`DELETE FROM refresh_tokens WHERE user_id = $1`, [userId]);
    }

    res.clearCookie(REFRESH_COOKIE_NAME, getRefreshCookieOptions(true));

    if (userId) {
      await logEvent(userId, 'logout', ip, {});
    }

    return res.json({ success: true, message: 'Signed out successfully.' });
  } catch (err) {
    console.error('[Auth] /logout error:', err.message);
    res.clearCookie(REFRESH_COOKIE_NAME, getRefreshCookieOptions(true));
    return res.status(500).json({ success: false, error: 'Logout failed.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/forgot-password
// Body: { email, accountId? }
// Generates a 4-digit PASSWORD_RESET OTP and emails it.
// Always returns a generic message to prevent account enumeration.
// ---------------------------------------------------------------------------
router.post('/forgot-password', loginLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, accountId } = req.body;

  if (!email) {
    return res.status(400).json({ success: false, error: 'Email is required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const SUCCESS_MSG = 'If an account exists for this email, a verification code has been sent.';

  try {
    let userResult;
    if (accountId) {
      userResult = await query(
        `SELECT id, name, email, role, is_active FROM users WHERE id = $1 AND LOWER(email) = $2 AND is_active = TRUE LIMIT 1`,
        [accountId, normalizedEmail]
      );
    } else {
      userResult = await query(
        `SELECT id, name, email, role, is_active FROM users WHERE LOWER(email) = $1 AND is_active = TRUE`,
        [normalizedEmail]
      );
    }

    if (userResult.rows.length === 0) {
      return res.json({ success: true, message: SUCCESS_MSG });
    }

    // Pick target user (if multiple and no accountId, use the first active row for OTP generation)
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
// Body: { email, otp, accountId? }
// Verifies a PASSWORD_RESET OTP.
// Does NOT issue a JWT - just confirms the OTP is correct so the frontend
// can advance to the new-password form. The OTP stays active (verified=FALSE)
// until /reset-password consumes it.
// ---------------------------------------------------------------------------
router.post('/verify-reset-otp', otpLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, otp, accountId } = req.body;

  if (!email || !otp) {
    return res.status(400).json({ success: false, error: 'Email and OTP are required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  const cleanOtp = String(otp).trim();

  if (!/^\d{4}$/.test(cleanOtp)) {
    return res.status(400).json({ success: false, error: 'OTP must be exactly 4 digits.' });
  }

  try {
    let userResult;
    if (accountId) {
      userResult = await query(
        `SELECT id FROM users WHERE id = $1 AND LOWER(email) = $2 AND is_active = TRUE LIMIT 1`,
        [accountId, normalizedEmail]
      );
    } else {
      userResult = await query(
        `SELECT u.id
           FROM users u
           JOIN otp_verifications ov ON ov.user_id = u.id
          WHERE LOWER(u.email) = $1
            AND ov.purpose = 'PASSWORD_RESET'
            AND ov.verified = FALSE
            AND ov.expires_at > NOW()
          ORDER BY ov.created_at DESC
          LIMIT 1`,
        [normalizedEmail]
      );
      if (userResult.rows.length === 0) {
        userResult = await query(
          `SELECT id FROM users WHERE LOWER(email) = $1 AND is_active = TRUE LIMIT 2`,
          [normalizedEmail]
        );
        if (userResult.rows.length !== 1) {
          userResult = { rows: [] };
        }
      }
    }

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
// Body: { email, otp, newPassword, confirmPassword, accountId? }
// Verifies the PASSWORD_RESET OTP one final time, then applies the new password.
// ---------------------------------------------------------------------------
router.post('/reset-password', otpLimiter, async (req, res) => {
  const ip = getClientIp(req);
  const { email, otp, newPassword, confirmPassword, accountId } = req.body;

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
    let userResult;
    if (accountId) {
      userResult = await query(
        `SELECT id FROM users WHERE id = $1 AND LOWER(email) = $2 AND is_active = TRUE LIMIT 1`,
        [accountId, normalizedEmail]
      );
    } else {
      userResult = await query(
        `SELECT u.id
           FROM users u
           JOIN otp_verifications ov ON ov.user_id = u.id
          WHERE LOWER(u.email) = $1
            AND ov.purpose = 'PASSWORD_RESET'
            AND ov.verified = FALSE
            AND ov.expires_at > NOW()
          ORDER BY ov.created_at DESC
          LIMIT 1`,
        [normalizedEmail]
      );
      if (userResult.rows.length === 0) {
        userResult = await query(
          `SELECT id FROM users WHERE LOWER(email) = $1 AND is_active = TRUE LIMIT 2`,
          [normalizedEmail]
        );
        if (userResult.rows.length !== 1) {
          userResult = { rows: [] };
        }
      }
    }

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

    if (accountId) {
      // Update specific account
      await query(
        `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`,
        [newHash, accountId]
      );
    } else {
      // Update all active accounts for this email so user doesn't get locked out
      await query(
        `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE LOWER(email) = $2 AND is_active = TRUE`,
        [newHash, normalizedEmail]
      );
    }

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
