'use strict';
/**
 * rateLimiter.js — SOC CoPilot Modular Rate Limiting Architecture
 *
 * Provides isolated, domain-specific rate limiters with standardized JSON 429 responses.
 *
 * Rate Limiters:
 *   1. healthLimiter       — High-capacity limiter for health checks & ping monitors
 *   2. globalLimiter       — Fallback limiter for unauthenticated/unmatched requests
 *   3. loginLimiter        — Strict brute-force protection for login & password reset
 *   4. otpLimiter          — Strict protection against OTP brute-forcing & spamming
 *   5. superAdminLimiter   — Authenticated user/session-aware limiter for Super Admin operations
 *   6. securityLimiter     — Authenticated user/tenant-aware limiter for Client Admin & Analyst telemetry
 *   7. ingestionLimiter    — Multi-tenant, API-key hash-aware limiter for telemetry ingestion
 */
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const { isDemoOtpEnabled } = require('../services/otpService');

/**
 * Standardized JSON 429 response handler
 */
const createLimiterHandler = (defaultMessage) => (req, res, _next, options) => {
  res.status(options.statusCode || 429).json({
    success: false,
    error: defaultMessage || 'Too many requests. Please try again later.',
  });
};

// ---------------------------------------------------------------------------
// 1. Health Limiter — High capacity for local pings, load balancers, monitoring
// ---------------------------------------------------------------------------
const healthLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute window
  max: parseInt(process.env.RATE_LIMIT_MAX_HEALTH || '300', 10),
  standardHeaders: true,
  legacyHeaders: false,
  handler: createLimiterHandler('Health check rate limit exceeded. Please wait a moment.'),
});

// ---------------------------------------------------------------------------
// 2. Global / Fallback Limiter for general endpoints
// ---------------------------------------------------------------------------
const globalLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000', 10), // 15 min default
  // Raised only in the single allowed demo configuration (DEMO_MODE=true, NODE_ENV=development).
  max: isDemoOtpEnabled() ? 2000 : parseInt(process.env.RATE_LIMIT_MAX_GLOBAL || '200', 10),
  standardHeaders: true,
  legacyHeaders: false,
  // Telemetry arrives in bursts from a single sender IP; ingestion has its own limiter
  skip: (req) => req.path.startsWith('/api/ingestion/'),
  handler: createLimiterHandler('Too many requests. Please try again later.'),
});

// ---------------------------------------------------------------------------
// 3. Login Limiter — Strict brute-force defense
// ---------------------------------------------------------------------------
const loginLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000', 10), // 15 min default
  max: parseInt(process.env.RATE_LIMIT_MAX_LOGIN || '10', 10),
  standardHeaders: true,
  legacyHeaders: false,
  handler: createLimiterHandler('Too many login attempts. Please try again in 15 minutes.'),
});

// ---------------------------------------------------------------------------
// 4. OTP Limiter — Verification & Resend protection
// ---------------------------------------------------------------------------
const otpLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000', 10), // 15 min default
  max: parseInt(process.env.RATE_LIMIT_MAX_OTP || '15', 10),
  standardHeaders: true,
  legacyHeaders: false,
  handler: createLimiterHandler('Too many OTP requests. Please wait before trying again.'),
});

// ---------------------------------------------------------------------------
// 5. Super Admin API Limiter — Authenticated user / session aware
// ---------------------------------------------------------------------------
const superAdminLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000', 10), // 15 min default
  max: parseInt(process.env.RATE_LIMIT_MAX_SUPER_ADMIN || '1000', 10),
  keyGenerator: (req) => {
    if (req.user && req.user.id) {
      return `sa_user_${req.user.id}`;
    }
    return req.ip || 'unknown';
  },
  standardHeaders: true,
  legacyHeaders: false,
  handler: createLimiterHandler('Super Admin rate limit exceeded. Please wait a moment and try again.'),
});

// ---------------------------------------------------------------------------
// 6. Security API Limiter — Authenticated user / tenant aware
// ---------------------------------------------------------------------------
const securityLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000', 10), // 15 min default
  max: parseInt(process.env.RATE_LIMIT_MAX_SECURITY || '1000', 10),
  keyGenerator: (req) => {
    if (req.user && req.user.id) {
      return `sec_user_${req.user.id}_${req.user.clientId || 'tenant'}`;
    }
    return req.ip || 'unknown';
  },
  standardHeaders: true,
  legacyHeaders: false,
  handler: createLimiterHandler('Security telemetry query limit exceeded. Please wait a moment and try again.'),
});

// ---------------------------------------------------------------------------
// 7. Telemetry Ingestion Limiter — Multi-tenant / API-Key Hash aware
// ---------------------------------------------------------------------------
const ingestionLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute window
  max: parseInt(process.env.RATE_LIMIT_MAX_INGESTION || '1200', 10), // ~20 events/sec per website
  keyGenerator: (req) => {
    const apiKey = req.headers['x-soc-api-key'];
    if (apiKey && typeof apiKey === 'string') {
      return 'ingest_key_' + crypto.createHash('sha256').update(apiKey.trim()).digest('hex');
    }
    return 'ingest_ip_' + (req.ip || 'unknown');
  },
  standardHeaders: true,
  legacyHeaders: false,
  handler: createLimiterHandler('Ingestion rate limit exceeded for this integration key. Please throttle telemetry.'),
});

module.exports = {
  healthLimiter,
  globalLimiter,
  loginLimiter,
  otpLimiter,
  superAdminLimiter,
  securityLimiter,
  ingestionLimiter,
};
