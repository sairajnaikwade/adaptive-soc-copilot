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
const net = require('net');
const { query } = require('../db/pool');

let schemaEnsured = false;

/**
 * Validate and sanitize an IP address (IPv4 or IPv6).
 * Handles forwarded comma-lists, IPv4-mapped IPv6, and returns clean IP or null.
 */


let schemaInFlight = null;


function sanitizeClientIp(rawIp) {
  if (!rawIp || typeof rawIp !== 'string') return null;
  let ip = rawIp.trim();

  // If a comma-separated list of IPs was passed (e.g. raw X-Forwarded-For), take the first IP
  if (ip.includes(',')) {
    ip = ip.split(',')[0].trim();
  }

  // Strip IPv6-mapped IPv4 prefix if present (::ffff:192.0.2.1 -> 192.0.2.1)
  if (ip.startsWith('::ffff:')) {
    const stripped = ip.slice(7);
    if (net.isIP(stripped) === 4) {
      return stripped;
    }
  }

  // Validate that it is a valid IPv4 or IPv6 address
  if (net.isIP(ip)) {
    return ip;
  }

  return null;
}

/**
 * Ensure security_events table and indexes exist in PostgreSQL.
 * Safe and idempotent.
 */

function ensureSecurityEventsSchema() {
  if (schemaEnsured) return Promise.resolve();
  if (schemaInFlight) return schemaInFlight;
  schemaInFlight = createSecurityEventsSchema().finally(() => {
    schemaInFlight = null;
  });
  return schemaInFlight;
}

async function createSecurityEventsSchema() {
  try {
    // 1. Security events table & indexes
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
        trust_score     INTEGER      DEFAULT 85,
        threat_confidence INTEGER    DEFAULT 10,
        risk_score      INTEGER      DEFAULT 10,
        created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      );

      ALTER TABLE security_events ADD COLUMN IF NOT EXISTS trust_score INTEGER DEFAULT 85;
      ALTER TABLE security_events ADD COLUMN IF NOT EXISTS threat_confidence INTEGER DEFAULT 10;
      ALTER TABLE security_events ADD COLUMN IF NOT EXISTS risk_score INTEGER DEFAULT 10;
      ALTER TABLE security_events DROP CONSTRAINT IF EXISTS security_events_status_check;
      ALTER TABLE security_events ADD CONSTRAINT security_events_status_check CHECK (status IN ('NEW', 'INVESTIGATING', 'FLAGGED', 'ESCALATED', 'RESOLVED', 'FALSE_POSITIVE'));

      CREATE INDEX IF NOT EXISTS idx_sec_events_client_id  ON security_events(client_id);
      CREATE INDEX IF NOT EXISTS idx_sec_events_website_id ON security_events(website_id);
      CREATE INDEX IF NOT EXISTS idx_sec_events_event_type ON security_events(event_type);
      CREATE INDEX IF NOT EXISTS idx_sec_events_timestamp  ON security_events(timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_sec_events_user_id    ON security_events(user_id);
      CREATE INDEX IF NOT EXISTS idx_sec_events_ip_address ON security_events(ip_address);
      CREATE INDEX IF NOT EXISTS idx_sec_events_result     ON security_events(result);
      CREATE INDEX IF NOT EXISTS idx_sec_events_severity   ON security_events(severity);
      CREATE INDEX IF NOT EXISTS idx_sec_events_status     ON security_events(status);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_sec_events_client_event_id ON security_events(client_id, event_id);
    
      CREATE INDEX IF NOT EXISTS idx_sec_events_client_time ON security_events(client_id, timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_sec_events_client_status ON security_events(client_id, status);
      CREATE INDEX IF NOT EXISTS idx_sec_events_client_severity ON security_events(client_id, severity);
    `);

    // 2. Analyst flags table & review workflows
    await query(`
CREATE TABLE IF NOT EXISTS analyst_flags (
        id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
        client_id         UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        event_id          UUID         NOT NULL REFERENCES security_events(id) ON DELETE CASCADE,
        incident_ref      VARCHAR(50),
        raised_by         UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        severity          VARCHAR(20)  NOT NULL DEFAULT 'HIGH',
        reason            TEXT         NOT NULL,
        recommendation    VARCHAR(50)  NOT NULL DEFAULT 'CONTINUE_MONITORING',
        evidence          TEXT,
        status            VARCHAR(30)  NOT NULL DEFAULT 'SUBMITTED',
        reviewed_by       UUID         REFERENCES users(id) ON DELETE SET NULL,
        reviewed_at       TIMESTAMPTZ,
        admin_notes       TEXT,
        action_taken      VARCHAR(100),
        action_result     TEXT,
        resolved_by       UUID         REFERENCES users(id) ON DELETE SET NULL,
        resolved_at       TIMESTAMPTZ,
        resolution_notes  TEXT,
        created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
        updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      );

      ALTER TABLE analyst_flags ADD COLUMN IF NOT EXISTS action_taken VARCHAR(100);
      ALTER TABLE analyst_flags ADD COLUMN IF NOT EXISTS action_result TEXT;
      ALTER TABLE analyst_flags ADD COLUMN IF NOT EXISTS resolved_by UUID REFERENCES users(id) ON DELETE SET NULL;
      ALTER TABLE analyst_flags ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;
      ALTER TABLE analyst_flags ADD COLUMN IF NOT EXISTS resolution_notes TEXT;
      ALTER TABLE analyst_flags DROP CONSTRAINT IF EXISTS analyst_flags_status_check;
      ALTER TABLE analyst_flags DROP CONSTRAINT IF EXISTS analyst_flags_recommendation_check;
      ALTER TABLE analyst_flags DROP CONSTRAINT IF EXISTS analyst_flags_severity_check;

      CREATE INDEX IF NOT EXISTS idx_analyst_flags_client  ON analyst_flags(client_id);
      CREATE INDEX IF NOT EXISTS idx_analyst_flags_event   ON analyst_flags(event_id);
      CREATE INDEX IF NOT EXISTS idx_analyst_flags_status  ON analyst_flags(status);
      CREATE INDEX IF NOT EXISTS idx_analyst_flags_raised  ON analyst_flags(raised_by);
      CREATE INDEX IF NOT EXISTS idx_analyst_flags_created ON analyst_flags(created_at DESC);
    `);

    // 3. Investigation notes table & timeline links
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

    // 4. Blocked entities & Incidents tables for Active Response
    await query(`
CREATE TABLE IF NOT EXISTS blocked_entities (
        id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
        client_id         UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        website_id        VARCHAR(50)  DEFAULT 'ALL',
        target_type       VARCHAR(20)  NOT NULL CHECK (target_type IN ('IP', 'ACCOUNT')),
        target_value      VARCHAR(255) NOT NULL,
        reason            TEXT         NOT NULL,
        incident_ref      VARCHAR(50),
        blocked_by        UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        expires_at        TIMESTAMPTZ,
        is_active         BOOLEAN      NOT NULL DEFAULT TRUE,
        sync_status       VARCHAR(30)  NOT NULL DEFAULT 'PENDING_SYNC',
        sync_response     TEXT,
        last_synced_at    TIMESTAMPTZ,
        unblocked_by      UUID         REFERENCES users(id) ON DELETE SET NULL,
        unblocked_at      TIMESTAMPTZ,
        unblock_reason    TEXT,
        created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
        updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      );

      ALTER TABLE blocked_entities ADD COLUMN IF NOT EXISTS website_id VARCHAR(50) DEFAULT 'ALL';
      ALTER TABLE blocked_entities ADD COLUMN IF NOT EXISTS last_synced_at TIMESTAMPTZ;
      ALTER TABLE blocked_entities DROP CONSTRAINT IF EXISTS blocked_entities_sync_status_check;

      CREATE INDEX IF NOT EXISTS idx_blocked_entities_client  ON blocked_entities(client_id);
      CREATE INDEX IF NOT EXISTS idx_blocked_entities_website ON blocked_entities(website_id);
      CREATE INDEX IF NOT EXISTS idx_blocked_entities_target  ON blocked_entities(target_type, target_value);
      CREATE INDEX IF NOT EXISTS idx_blocked_entities_active  ON blocked_entities(is_active);
      CREATE INDEX IF NOT EXISTS idx_blocked_entities_expires ON blocked_entities(expires_at);

      -- Incidents — Formal investigation cases grouping correlated events, alerts, and flags
      CREATE TABLE IF NOT EXISTS incidents (
        id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
        incident_id       VARCHAR(50)  NOT NULL,
        client_id         UUID         NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        website_id        VARCHAR(50)  NOT NULL,
        title             VARCHAR(255) NOT NULL,
        description       TEXT,
        severity          VARCHAR(20)  NOT NULL DEFAULT 'HIGH' CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        status            VARCHAR(30)  NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE')),
        risk_score        INTEGER      DEFAULT 75,
        threat_confidence INTEGER      DEFAULT 80,
        target_user       VARCHAR(255),
        source_ip         VARCHAR(45),
        event_ids         TEXT[]       DEFAULT '{}',
        alert_refs        TEXT[]       DEFAULT '{}',
        flag_ids          UUID[]       DEFAULT '{}',
        assigned_to       UUID         REFERENCES users(id) ON DELETE SET NULL,
        resolved_by       UUID         REFERENCES users(id) ON DELETE SET NULL,
        resolved_at       TIMESTAMPTZ,
        resolution_notes  TEXT,
        admin_decision    VARCHAR(100),
        created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
        updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_incidents_client_id  ON incidents(client_id);
      CREATE INDEX IF NOT EXISTS idx_incidents_website_id ON incidents(website_id);
      CREATE INDEX IF NOT EXISTS idx_incidents_status     ON incidents(status);
      CREATE INDEX IF NOT EXISTS idx_incidents_severity   ON incidents(severity);
      CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents(created_at DESC);

      -- Legacy compatibility: populate blocked_entities from blocked_ips if any exist
      DO $$
      BEGIN
        IF EXISTS (SELECT FROM information_schema.tables WHERE table_name = 'blocked_ips') THEN
          INSERT INTO blocked_entities (id, client_id, website_id, target_type, target_value, reason, blocked_by, expires_at, is_active, created_at, updated_at)
          SELECT id, client_id, 'ALL', 'IP', ip_address, reason, blocked_by, expires_at, is_active, created_at, updated_at
          FROM blocked_ips
          ON CONFLICT (id) DO NOTHING;
        END IF;
      EXCEPTION WHEN OTHERS THEN
        NULL;
      END $$;
    `);

    schemaEnsured = true;
  } catch (err) {
    console.error('[SecurityEventService] Schema check failed:', err.message);
  }
}

async function dispatchErpEnforcementSync({
  clientId,
  websiteId = 'ALL',
  action, // 'BLOCK' | 'UNBLOCK'
  targetType, // 'IP' | 'ACCOUNT'
  targetValue,
  reason,
  incidentRef = null,
  expiresAt = null,
  isPermanent = false,
  initiator = 'Client Administrator',
}) {
  const timestampIso = new Date().toISOString();

  // Calculate duration in seconds for ERP
  let durationSeconds = null;
  if (!isPermanent && expiresAt) {
    const diffMs = new Date(expiresAt).getTime() - Date.now();
    durationSeconds = Math.max(1, Math.round(diffMs / 1000));
  }

  try {
    // Find active registered websites for this tenant matching scope
    let webQuery = `SELECT id, website_id, name, website_url, api_key_prefix, secret_key_hash, integration_status
                    FROM websites
                    WHERE client_id = $1 AND status = 'ACTIVE'`;
    const params = [clientId];

    if (websiteId && websiteId !== 'ALL') {
      webQuery += ` AND (website_id = $2 OR id::text = $2)`;
      params.push(websiteId);
    }
    webQuery += ` LIMIT 10`;

    const webRes = await query(webQuery, params);

    if (webRes.rows.length === 0) {
      return {
        success: true,
        status: action === 'UNBLOCK' ? 'REVOKED' : 'SYNCED',
        message: 'No external ERP webhook configured; block status authoritative in SOC engine.',
        last_synced_at: new Date().toISOString(),
      };
    }

    const results = [];
    let allSucceeded = true;
    let anyUnreachable = false;
    let anyUnsupported = false;

    for (const site of webRes.rows) {
      if (site.website_url && site.website_url.startsWith('http')) {
        const baseUrl = site.website_url.replace(/\/+$/, '');

        // Determine specific ERP endpoint path according to confirmed ERP specification
        let endpointPath = '';
        let requestBody = {};

        if (targetType === 'IP') {
          if (action === 'BLOCK') {
            endpointPath = '/api/soc/enforce/ip-block';
            requestBody = {
              website_id: site.website_id,
              ip_address: targetValue,
              duration_seconds: durationSeconds,
              reason,
              incident_id: incidentRef || null,
              initiator,
            };
          } else {
            endpointPath = '/api/soc/enforce/ip-unblock';
            requestBody = {
              website_id: site.website_id,
              ip_address: targetValue,
              reason,
              initiator,
            };
          }
        } else {
          // ACCOUNT
          if (action === 'BLOCK') {
            endpointPath = '/api/soc/enforce/account-block';
            requestBody = {
              website_id: site.website_id,
              user_id: targetValue,
              account_id: targetValue,
              username: targetValue,
              duration_seconds: durationSeconds,
              reason,
              incident_id: incidentRef || null,
              initiator,
            };
          } else {
            endpointPath = '/api/soc/enforce/account-unblock';
            requestBody = {
              website_id: site.website_id,
              user_id: targetValue,
              account_id: targetValue,
              username: targetValue,
              reason,
              initiator,
            };
          }
        }

        const bodyString = JSON.stringify(requestBody);
        const canonicalMsg = `${timestampIso}.${bodyString}`;
        const hmacKey = site.secret_key_hash || 'soc-default-hmac-key';
        const signature = crypto
          .createHmac('sha256', hmacKey)
          .update(canonicalMsg)
          .digest('hex');

        const fullUrl = `${baseUrl}${endpointPath}`;

        try {
          const controller = new AbortController();
          const timeoutId = setTimeout(() => controller.abort(), 4500);

          const response = await fetch(fullUrl, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-SOC-API-Key': process.env.SOC_ERP_API_KEY || site.api_key_prefix || site.website_id,
              'X-SOC-Timestamp': timestampIso,
              'X-SOC-Signature': signature,
              'X-SOC-Website-ID': site.website_id,
            },
            body: bodyString,
            signal: controller.signal,
          });
          clearTimeout(timeoutId);

          let respData = null;
          try {
            respData = await response.json();
          } catch {
            respData = null;
          }

          if (response.ok && (respData?.success !== false)) {
            results.push({
              website_id: site.website_id,
              endpoint: endpointPath,
              success: true,
              statusCode: response.status,
              erpResponse: respData,
              message: `ERP ${site.website_id} confirmed ${action.toLowerCase()} enforcement.`,
            });
          } else if (response.status === 404 || response.status === 501) {
            allSucceeded = false;
            anyUnsupported = true;
            results.push({
              website_id: site.website_id,
              endpoint: endpointPath,
              success: false,
              statusCode: response.status,
              error: `Enforcement endpoint ${endpointPath} not found (404) or unsupported on ERP.`,
            });
          } else {
            allSucceeded = false;
            results.push({
              website_id: site.website_id,
              endpoint: endpointPath,
              success: false,
              statusCode: response.status,
              erpResponse: respData,
              error: respData?.error || `ERP returned status ${response.status}`,
            });
          }
        } catch (fetchErr) {
          allSucceeded = false;
          anyUnreachable = true;
          results.push({
            website_id: site.website_id,
            endpoint: endpointPath,
            success: false,
            error: `Connection to ${fullUrl} failed: ${fetchErr.name === 'AbortError' ? 'Timeout (4.5s)' : fetchErr.message}`,
          });
        }
      } else {
        // App has no valid URL configured
        results.push({
          website_id: site.website_id,
          success: true,
          note: 'Polling-only application registered.',
        });
      }
    }

    let finalStatus = action === 'UNBLOCK' ? 'REVOKED' : 'SYNCED';
    if (!allSucceeded) {
      if (anyUnsupported) {
        finalStatus = 'UNSUPPORTED';
      } else if (action === 'UNBLOCK') {
        finalStatus = 'REVOKE_PENDING';
      } else {
        finalStatus = 'SYNC_FAILED';
      }
    }

    return {
      success: allSucceeded,
      status: finalStatus,
      last_synced_at: new Date().toISOString(),
      details: results,
    };
  } catch (err) {
    console.warn('[SecurityEventService] ERP sync exception:', err.message);
    return {
      success: false,
      status: action === 'UNBLOCK' ? 'REVOKE_PENDING' : 'SYNC_FAILED',
      error: err.message,
      last_synced_at: new Date().toISOString(),
    };
  }
}

/**
 * Sanitize incoming telemetry metadata to strictly prevent credential and secret leakage.
 * Recursively removes sensitive fields from nested objects and arrays.
 */

function sanitizeMetadata(meta, depth = 0) {
  if (!meta || typeof meta !== 'object' || depth > 6) return meta;
  if (Array.isArray(meta)) {
    return meta.map(item => (typeof item === 'object' ? sanitizeMetadata(item, depth + 1) : item));
  }

  const forbiddenKeys = [
    'password', 'pass', 'passwd', 'password_hash', 'passwordhash',
    'secret', 'secretkey', 'secret_key', 'secret_key_hash',
    'token', 'accesstoken', 'refreshtoken', 'jwt', 'auth', 'authorization',
    'cookie', 'cookies', 'otp', 'otp_hash', 'otphash',
    'apikey', 'api_key', 'apikeyhash', 'api_key_hash',
    'bearer', 'credential', 'credentials', 'sessionid', 'session_id'
  ];

  const sanitized = {};
  for (const [key, value] of Object.entries(meta)) {
    const lowerKey = key.toLowerCase();
    if (forbiddenKeys.some(f => lowerKey.includes(f))) {
      continue; // Skip sensitive key
    }
    if (value && typeof value === 'object') {
      sanitized[key] = sanitizeMetadata(value, depth + 1);
    } else {
      sanitized[key] = value;
    }
  }

  return sanitized;
}

/**
 * Deterministic rule-based initial risk/severity classification for telemetry events.
 */
async function classifyEventSeverity(clientId, eventType, result, userId, ipAddress) {
  const normalizedType = (eventType || '').toUpperCase();
  const normalizedResult = (result || '').toUpperCase();

  if (['LOGIN_SUCCESS', 'LOGOUT', 'SESSION_CREATED', 'SESSION_TERMINATED'].includes(normalizedType)) {
    return 'LOW';
  }

  if (['ACCOUNT_LOCKED', 'ACCOUNT_LOCK', 'ACCESS_DENIED', 'AUTHORIZATION_FAILURE', 'PRIVILEGE_ESCALATION'].includes(normalizedType)) {
    return 'HIGH';
  }

  if (['STEP_UP_MFA', 'MFA_CHALLENGE', 'PASSWORD_RESET_REQUEST'].includes(normalizedType)) {
    return 'MEDIUM';
  }

  if (normalizedType === 'LOGIN_FAILURE' || normalizedResult === 'FAILURE' || normalizedType.includes('FAIL') || normalizedResult.includes('FAIL')) {
    // Check if repeated failures from the same user/IP in the last 15 minutes
    try {
      if (clientId && (userId || ipAddress)) {
        const repeatRes = await query(
          `SELECT COUNT(*) AS fail_count
           FROM security_events
           WHERE client_id = $1
             AND (event_type ILIKE '%FAIL%' OR result ILIKE '%FAIL%' OR event_type ILIKE '%DENI%' OR result ILIKE '%DENI%')
             AND (timestamp >= NOW() - INTERVAL '15 minutes' OR created_at >= NOW() - INTERVAL '15 minutes')
             AND (
               ($2::text IS NOT NULL AND LOWER(TRIM(user_id)) = LOWER(TRIM($2)))
               OR
               ($3::text IS NOT NULL AND ip_address = $3)
             )`,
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
 * Persist an ingested security event with deduplication & multi-tenant isolation.
 */

function normalizeIp(value) {
  if (typeof value !== 'string') return null;
  const ip = value.trim().replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
  return net.isIP(ip) ? ip : null;
}

// Max lengths mirror the security_events column definitions.
const EVENT_FIELD_LIMITS = {
  eventId: 100,
  eventType: 100,
  userId: 255,
  role: 100,
  resourceType: 100,
  endpoint: 500,
  method: 20,
  result: 50,
  userAgent: 1000,
};

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Resolve field aliases and validate an ingestion payload.
 * Returns { event } on success or { error } describing the first invalid field.
 */
function normalizeEventPayload(payload, clientIp) {
  if (!isPlainObject(payload)) {
    return { error: 'Event payload must be a JSON object.' };
  }

  const raw = {
    eventId: payload.event_id ?? payload.eventId,
    eventType: payload.event_type ?? payload.eventType,
    userId: payload.user_id ?? payload.userId ?? payload.user ?? payload.username ?? payload.identifier,
    role: payload.role ?? payload.userRole,
    resourceType: payload.resource_type ?? payload.resourceType,
    endpoint: payload.endpoint ?? payload.url ?? payload.path,
    method: payload.method ?? payload.httpMethod,
    result: payload.result,
    userAgent: payload.user_agent ?? payload.userAgent,
  };

  for (const [field, limit] of Object.entries(EVENT_FIELD_LIMITS)) {
    const value = raw[field];
    if (value === undefined || value === null || value === '') {
      raw[field] = null;
      continue;
    }
    if (typeof value !== 'string' && typeof value !== 'number') {
      return { error: `Field '${field}' must be a string.` };
    }
    raw[field] = String(value).trim();
    if (raw[field].length > limit) {
      return { error: `Field '${field}' exceeds the maximum length of ${limit} characters.` };
    }
  }

  const eventType = (raw.eventType || 'SECURITY_EVENT').toUpperCase();
  const result = (raw.result || (eventType.includes('FAIL') ? 'FAILURE' : 'SUCCESS')).toUpperCase();

  // Extract raw timestamp if present
  let timestamp = new Date();
  if (payload.timestamp) {
    const parsedNum = Number(payload.timestamp);
    const parsed = !isNaN(parsedNum) && parsedNum > 0
      ? new Date(parsedNum < 1e11 ? parsedNum * 1000 : parsedNum)
      : new Date(payload.timestamp);
    if (!isNaN(parsed.getTime())) {
      timestamp = parsed;
    }
  }

  const details = isPlainObject(payload.details) ? payload.details : {};
  const extra = isPlainObject(payload.metadata) ? payload.metadata : {};

  return {
    event: {
      eventId: raw.eventId || `evt_${crypto.randomBytes(8).toString('hex')}`,
      eventType,
      userId: raw.userId,
      role: raw.role,
      resourceType: raw.resourceType || 'AUTHENTICATION',
      endpoint: raw.endpoint || '/api/auth/login',
      method: (raw.method || 'POST').toUpperCase(),
      result,
      userAgent: raw.userAgent,
      // The authenticated sender reports the end-user IP in the payload; the TCP peer
      // (clientIp) is the protected app's server or tunnel, so it is only a fallback.
      ipAddress: normalizeIp(payload.ip_address || payload.ip) || normalizeIp(clientIp),
      timestamp,
      metadata: sanitizeMetadata({
        ...extra,
        ...details,
        reason: payload.reason || details.reason || extra.reason || (result === 'FAILURE' ? 'INVALID_CREDENTIALS' : undefined),
      }),
    },
  };
}

/**
 * Persist a security event produced by normalizeEventPayload().
 */

async function recordSecurityEvent({ website, event }) {
  await ensureSecurityEventsSchema();

  const {
    eventId, eventType, userId, role, resourceType, endpoint, method,
    result, userAgent, ipAddress, timestamp: eventTimestamp, metadata,
  } = event;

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
  sanitizeClientIp,
  sanitizeMetadata,
  classifyEventSeverity,
  normalizeEventPayload,
  recordSecurityEvent,
  dispatchErpEnforcementSync,
};
