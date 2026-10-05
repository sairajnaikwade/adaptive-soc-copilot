'use strict';
/**
 * securityEventService.js
 * Service for ingesting, sanitizing, persisting, and querying security telemetry events.
 *
 * Rules:
 * - Telemetry is sanitized before storage (no passwords, tokens, auth headers, cookies, API keys).
 * - Multi-tenant isolation: every security event is strictly bound to client_id.
 * - Deterministic severity classification (no fake AI scores).
 */
const crypto = require('crypto');
const { query } = require('../db/pool');

let schemaEnsured = false;

/**
 * Ensure security_events table and indexes exist in PostgreSQL.
 * Safe and idempotent.
 */
async function ensureSecurityEventsSchema() {
  if (schemaEnsured) return;
  try {
    await query(`
      CREATE TABLE IF NOT EXISTS security_events (
        id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
        event_id        VARCHAR(100) NOT NULL,
        website_id      VARCHAR(50)  NOT NULL,
        client_id       UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        event_type      VARCHAR(100) NOT NULL,
        timestamp       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
        user_id         VARCHAR(255),
        role            VARCHAR(100),
        resource_type   VARCHAR(100),
        endpoint        VARCHAR(500),
        method          VARCHAR(20),
        result          VARCHAR(50)  NOT NULL DEFAULT 'UNKNOWN',
        severity        VARCHAR(20)  NOT NULL DEFAULT 'LOW'
                          CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        status          VARCHAR(30)  NOT NULL DEFAULT 'NEW'
                          CHECK (status IN ('NEW', 'INVESTIGATING', 'FLAGGED', 'RESOLVED')),
        ip_address      VARCHAR(45),
        user_agent      TEXT,
        metadata        JSONB        NOT NULL DEFAULT '{}'::jsonb,
        flag_reason     TEXT,
        flagged_by      UUID         REFERENCES users(id) ON DELETE SET NULL,
        flagged_at      TIMESTAMPTZ,
        created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_sec_events_client_id  ON security_events(client_id);
      CREATE INDEX IF NOT EXISTS idx_sec_events_website_id ON security_events(website_id);
      CREATE INDEX IF NOT EXISTS idx_sec_events_event_type ON security_events(event_type);
      CREATE INDEX IF NOT EXISTS idx_sec_events_timestamp  ON security_events(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_sec_events_user_id    ON security_events(user_id);
      CREATE INDEX IF NOT EXISTS idx_sec_events_result     ON security_events(result);
      CREATE INDEX IF NOT EXISTS idx_sec_events_severity   ON security_events(severity);
      CREATE INDEX IF NOT EXISTS idx_sec_events_status     ON security_events(status);
    `);

    // Analyst Flags — escalation workflow between ANALYST → ADMIN
    await query(`
      CREATE TABLE IF NOT EXISTS analyst_flags (
        id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
        client_id         UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        event_id          UUID         NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
        incident_ref      VARCHAR(50),
        raised_by         UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        severity          VARCHAR(20)  NOT NULL DEFAULT 'HIGH'
                            CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        reason            TEXT         NOT NULL,
        recommendation    VARCHAR(50)  NOT NULL DEFAULT 'CONTINUE_MONITORING'
                            CHECK (recommendation IN ('BLOCK_USER', 'LOCK_ACCOUNT', 'RESTRICT_ACCESS', 'REDIRECT_HONEYPOT', 'CONTINUE_MONITORING')),
        evidence          TEXT,
        status            VARCHAR(30)  NOT NULL DEFAULT 'PENDING'
                            CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'ACTIONED')),
        reviewed_by       UUID         REFERENCES users(id) ON DELETE SET NULL,
        reviewed_at       TIMESTAMPTZ,
        admin_notes       TEXT,
        created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
        updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_analyst_flags_client  ON analyst_flags(client_id);
      CREATE INDEX IF NOT EXISTS idx_analyst_flags_event   ON analyst_flags(event_id);
      CREATE INDEX IF NOT EXISTS idx_analyst_flags_status  ON analyst_flags(status);
      CREATE INDEX IF NOT EXISTS idx_analyst_flags_raised  ON analyst_flags(raised_by);
    `);

    // Investigation Notes — both ADMIN and ANALYST can contribute
    await query(`
      CREATE TABLE IF NOT EXISTS investigation_notes (
        id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
        client_id       UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        event_id        UUID         NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
        author_id       UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        content         TEXT         NOT NULL,
        created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_inv_notes_event  ON investigation_notes(event_id);
      CREATE INDEX IF NOT EXISTS idx_inv_notes_client ON investigation_notes(client_id);
    `);

    schemaEnsured = true;
  } catch (err) {
    console.error('[SecurityEventService] Schema check failed:', err.message);
  }
}

/**
 * Sanitize incoming telemetry metadata to strictly prevent credential leakage.
 */
function sanitizeMetadata(meta) {
  if (!meta || typeof meta !== 'object') return {};
  const sanitized = { ...meta };

  const forbiddenKeys = [
    'password', 'pass', 'passwd', 'password_hash', 'passwordHash',
    'secret', 'secretKey', 'secret_key', 'secret_key_hash',
    'token', 'accessToken', 'refreshToken', 'jwt', 'auth', 'authorization',
    'cookie', 'cookies', 'otp', 'otp_hash', 'otpHash',
    'apiKey', 'api_key', 'apiKeyHash', 'api_key_hash',
    'bearer', 'credential', 'credentials'
  ];

  for (const key of Object.keys(sanitized)) {
    const lowerKey = key.toLowerCase();
    if (forbiddenKeys.some(f => lowerKey.includes(f))) {
      delete sanitized[key];
    }
  }

  return sanitized;
}

/**
 * Deterministic rule-based initial risk/severity classification.
 */
async function classifyEventSeverity(clientId, eventType, result, userId, ipAddress) {
  const normalizedType = (eventType || '').toUpperCase();
  const normalizedResult = (result || '').toUpperCase();

  if (normalizedType === 'LOGIN_SUCCESS' || normalizedResult === 'SUCCESS') {
    return 'LOW';
  }

  if (normalizedType === 'LOGOUT') {
    return 'LOW';
  }

  if (normalizedType === 'LOGIN_FAILURE' || normalizedResult === 'FAILURE') {
    // Check if repeated failures from the same user/IP in the last 15 minutes
    try {
      if (clientId && (userId || ipAddress)) {
        const repeatRes = await query(
          `SELECT COUNT(*) AS fail_count
           FROM security_events
           WHERE client_id = $1
             AND (event_type = 'LOGIN_FAILURE' OR result = 'FAILURE')
             AND timestamp >= NOW() - INTERVAL '15 minutes'
             AND ($2::text IS NOT NULL AND user_id = $2 OR $3::text IS NOT NULL AND ip_address = $3)`,
          [clientId, userId || null, ipAddress || null]
        );
        const count = parseInt(repeatRes.rows[0]?.fail_count || '0', 10);
        if (count >= 4) {
          return 'HIGH';
        } else if (count >= 2) {
          return 'MEDIUM';
        }
      }
    } catch {
      // Fallback
    }
    return 'MEDIUM';
  }

  return 'LOW';
}

/**
 * Persist an ingested security event.
 */
async function recordSecurityEvent({
  website,
  payload,
  clientIp,
}) {
  await ensureSecurityEventsSchema();

  const eventId = payload.event_id || payload.eventId || `evt_${crypto.randomBytes(8).toString('hex')}`;
  const eventType = (payload.event_type || payload.eventType || 'SECURITY_EVENT').toUpperCase();
  const userId = payload.user_id || payload.userId || payload.user || payload.username || payload.identifier || null;
  const role = payload.role || payload.userRole || null;
  const resourceType = payload.resource_type || payload.resourceType || 'AUTHENTICATION';
  const endpoint = payload.endpoint || payload.url || payload.path || '/api/auth/login';
  const method = (payload.method || payload.httpMethod || 'POST').toUpperCase();
  const result = (payload.result || (eventType.includes('FAIL') ? 'FAILURE' : 'SUCCESS')).toUpperCase();
  const userAgent = payload.user_agent || payload.userAgent || null;
  const ipAddress = clientIp || payload.ip_address || payload.ip || null;

  // Extract raw timestamp if present
  let eventTimestamp = new Date();
  if (payload.timestamp) {
    const parsedNum = Number(payload.timestamp);
    const parsed = !isNaN(parsedNum) && parsedNum > 0
      ? new Date(parsedNum < 1e11 ? parsedNum * 1000 : parsedNum)
      : new Date(payload.timestamp);
    if (!isNaN(parsed.getTime())) {
      eventTimestamp = parsed;
    }
  }

  // Sanitize extra metadata
  const metadata = sanitizeMetadata({
    ...payload.metadata,
    ...(payload.details || {}),
    reason: payload.reason || payload.details?.reason || payload.metadata?.reason || (result === 'FAILURE' ? 'INVALID_CREDENTIALS' : undefined),
  });

  const severity = await classifyEventSeverity(website.client_id, eventType, result, userId, ipAddress);

  const insertRes = await query(
    `INSERT INTO security_events (
      event_id, website_id, client_id, event_type, timestamp,
      user_id, role, resource_type, endpoint, method,
      result, severity, status, ip_address, user_agent, metadata
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'NEW', $13, $14, $15)
    RETURNING id, event_id, website_id, client_id, event_type, timestamp, result, severity, status`,
    [
      eventId,
      website.website_id,
      website.client_id,
      eventType,
      eventTimestamp.toISOString(),
      userId,
      role,
      resourceType,
      endpoint,
      method,
      result,
      severity,
      ipAddress,
      userAgent,
      JSON.stringify(metadata),
    ]
  );

  return insertRes.rows[0];
}

module.exports = {
  ensureSecurityEventsSchema,
  sanitizeMetadata,
  classifyEventSeverity,
  recordSecurityEvent,
};
