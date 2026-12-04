'use strict';
/**
 * criticalIncidentService.js
 *
 * Core engine for Critical Incident Response:
 * 1. Critical incident detection and persistent case creation.
 * 2. 60-second server-side countdown timer with crash-resilient persistent scheduling.
 * 3. Email notifications to assigned Client Admin and Client Analyst.
 * 4. Dual-role acknowledgement (Client Admin OR Client Analyst cancels automatic Honeypot diversion).
 * 5. Automatic Honeypot diversion for unacknowledged critical tampering incidents (with active session verification).
 * 6. Authorized manual account blocking and unblocking (retained manual controls).
 * 7. Authorized manual Honeypot diversion controls.
 * 8. End-to-end audit history, SSE event broadcasting, and crash-recovery worker.
 */
const { query } = require('../db/pool');
let dbQuery = query;
function setQueryFn(fn) {
  dbQuery = fn;
}

const honeypotService = require('./honeypotService');
const erpResponseService = require('./erpResponseService');
const emailService = require('./emailService');
const {
  broadcastCriticalIncident,
  broadcastCriticalIncidentAcknowledged,
  broadcastCriticalIncidentBlocked,
  broadcastResponseAction,
} = require('./realtimeService');
const { logEvent } = require('./auditService');
const {
  isAcademicIntegrityEventType,
  isFinancialSecurityEventType,
  isDocumentSecurityEventType,
} = require('./securityEventService');

// Map of in-memory active timeout handles: incidentId -> NodeJS.Timeout
const activeTimers = new Map();

// Minimum risk score required to qualify for auto-diversion critical incident
const CRITICAL_MIN_RISK_SCORE = parseInt(process.env.CRITICAL_INCIDENT_MIN_RISK_SCORE || '75', 10);
// Response policy acknowledgement window: 60 seconds (replaces old 5-minute auto-block window)
const ACKNOWLEDGEMENT_WINDOW_MS = 60 * 1000; // 60 seconds

// Phase 2: Eligible Academic and Financial Tampering Events that trigger 60-second Honeypot policy
const ELIGIBLE_TAMPERING_EVENT_TYPES = new Set([
  'UNAUTHORIZED_MARKS_MODIFICATION',
  'BULK_MARKS_MODIFICATION',
  'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
  'BULK_ATTENDANCE_MODIFICATION',
  'UNAUTHORIZED_EXAM_RESULT_MODIFICATION',
  'FEE_STATUS_TAMPERING',
  'PAYMENT_TAMPERING',
  'UNAUTHORIZED_FEE_MODIFICATION',
  'UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION',
]);

function isEligibleTamperingEvent(eventType) {
  return ELIGIBLE_TAMPERING_EVENT_TYPES.has(eventType);
}

// Phase 3: Detection-Only Events — NEVER trigger automatic Honeypot diversion
const DETECTION_ONLY_EVENT_TYPES = new Set([
  'UNAUTHORIZED_ADMIN_ACCESS',
  'UNAUTHORIZED_STAFF_ACCESS',
  'PRIVILEGE_ESCALATION',
  'SUSPICIOUS_API_ACCESS',
  'UNAUTHORIZED_ACCESS_ATTEMPT',
  'UNAUTHORIZED_DOCUMENT_ACCESS',
  'UNAUTHORIZED_STUDENT_DELETION',
  'UNAUTHORIZED_STUDENT_RECORD_ACCESS',
]);

function isDetectionOnlyEvent(eventType, role = '', endpoint = '') {
  if (DETECTION_ONLY_EVENT_TYPES.has(eventType)) return true;
  if (eventType === 'UNAUTHORIZED_ACCESS_ATTEMPT') return true;
  return false;
}

// Phase 4: Conditional Events — require confirmed evidence and active session correlation
const CONDITIONAL_EVENT_TYPES = new Set([
  'BRUTE_FORCE_ATTACK_DETECTED',
  'SUSPICIOUS_LOGIN',
  'UNAUTHORIZED_LOGIN',
  'CONFIDENTIAL_DOCUMENT_ACCESS',
  'QUESTION_PAPER_ACCESS',
  'SUSPICIOUS_BULK_DOWNLOAD',
]);

function isConditionalEvent(eventType) {
  return CONDITIONAL_EVENT_TYPES.has(eventType);
}

let schemaChecked = false;

/**
 * Idempotently ensure database schema has all columns and tables required
 * for Critical Incident Response.
 */
async function ensureCriticalIncidentSchema() {
  if (schemaChecked) return;
  try {
    await dbQuery(`
      ALTER TABLE websites
        ADD COLUMN IF NOT EXISTS response_url VARCHAR(2048),
        ADD COLUMN IF NOT EXISTS response_secret TEXT;

      ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_status_check;
      ALTER TABLE incidents ADD CONSTRAINT incidents_status_check
        CHECK (status IN (
          'OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE',
          'PENDING_ACKNOWLEDGEMENT', 'ACKNOWLEDGED', 'AUTO_BLOCKED', 'MANUALLY_BLOCKED', 'BLOCK_FAILED', 'BLOCKED',
          'DIVERTED_TO_HONEYPOT', 'DIVERSION_FAILED'
        ));

      ALTER TABLE incidents
        ADD COLUMN IF NOT EXISTS detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        ADD COLUMN IF NOT EXISTS acknowledgement_deadline TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS acknowledged_by UUID REFERENCES users(id) ON DELETE SET NULL,
        ADD COLUMN IF NOT EXISTS assigned_admin_id UUID REFERENCES users(id) ON DELETE SET NULL,
        ADD COLUMN IF NOT EXISTS assigned_analyst_id UUID REFERENCES users(id) ON DELETE SET NULL,
        ADD COLUMN IF NOT EXISTS external_user_id VARCHAR(255),
        ADD COLUMN IF NOT EXISTS auto_block_triggered BOOLEAN NOT NULL DEFAULT FALSE,
        ADD COLUMN IF NOT EXISTS response_type VARCHAR(50) DEFAULT 'NONE',
        ADD COLUMN IF NOT EXISTS response_status VARCHAR(50) DEFAULT 'NONE',
        ADD COLUMN IF NOT EXISTS erp_response JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS notification_state JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS evidence JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS honeypot_session_id VARCHAR(100),
        ADD COLUMN IF NOT EXISTS diversion_status VARCHAR(50) DEFAULT 'NONE',
        ADD COLUMN IF NOT EXISTS diversion_details JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS erp_confirmation_status VARCHAR(50) DEFAULT 'PENDING',
        ADD COLUMN IF NOT EXISTS diverted_at TIMESTAMPTZ;

      CREATE INDEX IF NOT EXISTS idx_incidents_deadline ON incidents(acknowledgement_deadline) WHERE status = 'PENDING_ACKNOWLEDGEMENT';
      CREATE INDEX IF NOT EXISTS idx_incidents_ext_user ON incidents(external_user_id);

      CREATE TABLE IF NOT EXISTS incident_responses (
        id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        response_id         VARCHAR(100) UNIQUE NOT NULL,
        incident_id         UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        client_id           UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        website_id          VARCHAR(50) NOT NULL,
        external_user_id    VARCHAR(255) NOT NULL,
        action              VARCHAR(50) NOT NULL,
        response_type       VARCHAR(50) NOT NULL,
        initiated_by        UUID REFERENCES users(id) ON DELETE SET NULL,
        reason              TEXT NOT NULL,
        severity            VARCHAR(20) NOT NULL DEFAULT 'CRITICAL',
        issued_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        expires_at          TIMESTAMPTZ,
        status              VARCHAR(50) NOT NULL DEFAULT 'PENDING',
        attempt_count       INTEGER NOT NULL DEFAULT 0,
        last_attempt_at     TIMESTAMPTZ,
        erp_status_code     INTEGER,
        erp_acknowledgement JSONB,
        error_details       TEXT,
        created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_inc_resp_incident_id ON incident_responses(incident_id);
      CREATE INDEX IF NOT EXISTS idx_inc_resp_client_id   ON incident_responses(client_id);
      CREATE INDEX IF NOT EXISTS idx_inc_resp_status      ON incident_responses(status);
      CREATE INDEX IF NOT EXISTS idx_inc_resp_user        ON incident_responses(external_user_id);
    `);
    schemaChecked = true;
    console.log('[CriticalIncidentService] ✅ Critical incident schema verified.');
  } catch (err) {
    console.warn('[CriticalIncidentService] Notice during schema verification:', err.message);
  }
}

/**
 * Reusable, transaction-safe resolver for incidents.
 *
 * Checks:
 * 1. An existing persisted incident record matching UUID or incident_id (strictly scoped to clientId).
 * 2. If missing, resolves through the originating security_events record (strictly scoped to clientId).
 * 3. Validates client_id, website_id, and external user ID.
 * 4. Idempotently persists a formal `incidents` record with a valid UUID primary key,
 *    preserving original event_ids, incident reference, and foreign key integrity.
 * 5. Handles concurrent resolution via ON CONFLICT or unique transaction checks.
 *
 * @param {object} params
 * @param {string} params.incidentIdOrRef - Incident UUID, incident_id, or security_events UUID
 * @param {string} params.clientId - Authenticated client UUID
 * @returns {Promise<object|null>} Resolved incident DB row or null if not found
 */
async function resolveAndPersistIncident({ incidentIdOrRef, clientId }) {
  await ensureCriticalIncidentSchema();
  if (!incidentIdOrRef || !clientId) return null;

  const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(incidentIdOrRef);

  // 1. First, search for an existing persisted incident
  const existingRes = await dbQuery(
    isUuid
      ? `SELECT * FROM incidents WHERE (id = $1::uuid OR incident_id = $2) AND client_id = $3 LIMIT 1`
      : `SELECT * FROM incidents WHERE incident_id = $1 AND client_id = $2 LIMIT 1`,
    isUuid ? [incidentIdOrRef, incidentIdOrRef, clientId] : [incidentIdOrRef, clientId]
  );

  if (existingRes.rows.length > 0) {
    return existingRes.rows[0];
  }

  // 2. If missing from incidents, resolve through originating security_events
  // Note: se.id is UUID, se.event_id is VARCHAR(100)
  const evRes = await dbQuery(
    isUuid
      ? `SELECT se.*, w.name AS website_name, w.website_url
         FROM security_events se
         LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
         WHERE (se.id = $1::uuid OR se.event_id = $2) AND se.client_id = $3
         LIMIT 1`
      : `SELECT se.*, w.name AS website_name, w.website_url
         FROM security_events se
         LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
         WHERE se.event_id = $1 AND se.client_id = $2
         LIMIT 1`,
    isUuid ? [incidentIdOrRef, incidentIdOrRef, clientId] : [incidentIdOrRef, clientId]
  );

  if (evRes.rows.length === 0) {
    return null;
  }

  const ev = evRes.rows[0];
  const externalUserId = (
    ev.metadata?.actor?.email ||
    ev.metadata?.account_identifier ||
    ev.user_id ||
    ''
  ).trim();
  const websiteId = ev.website_id;

  // Validate presence of required external user ID and website
  if (!externalUserId || externalUserId === 'anonymous' || !websiteId) {
    return null;
  }

  // Generate or preserve clean business incident_id
  const syntheticRef = `INC-${String(ev.event_id || ev.id).slice(-5).toUpperCase()}`;
  const detRules = ev.metadata?.detectionRules || [];
  const ruleTitle = detRules[0]?.ruleName || (ev.event_type === 'LOGIN_FAILURE' ? 'Authentication Anomaly Case' : `${ev.severity || 'HIGH'} Security Telemetry Incident`);
  const title = `${ruleTitle} — ${externalUserId}`;
  const description = detRules[0]?.description || ev.metadata?.reason || `Formal incident investigation case for ${ev.event_type} on ${externalUserId}.`;
  const severity = ev.severity || 'HIGH';
  const riskScore = ev.risk_score || 80;
  const threatConfidence = ev.threat_confidence || 85;

  // 3. Persist into formal incidents table safely (using an independent UUID if needed)
  // Check if an incident already exists with this event_id in event_ids or with this syntheticRef
  const existingDup = await dbQuery(
    `SELECT * FROM incidents WHERE client_id = $1 AND (incident_id = $2 OR $3 = ANY(event_ids)) LIMIT 1`,
    [clientId, syntheticRef, ev.id]
  );
  if (existingDup.rows.length > 0) {
    return existingDup.rows[0];
  }

  // Insert formal incident record
  try {
    const insertRes = await dbQuery(
      `INSERT INTO incidents (
         incident_id, client_id, website_id, title, description, severity, status,
         risk_score, threat_confidence, target_user, external_user_id, source_ip,
         event_ids, detected_at, created_at, updated_at
       ) VALUES ($1, $2, $3, $4, $5, $6, 'OPEN', $7, $8, $9, $10, $11, $12, $13, NOW(), NOW())
       RETURNING *`,
      [
        syntheticRef,
        clientId,
        websiteId,
        title,
        description,
        severity,
        riskScore,
        threatConfidence,
        externalUserId,
        externalUserId,
        ev.ip_address || null,
        [ev.event_id || ev.id],
        ev.timestamp || new Date(),
      ]
    );

    console.log(`[CriticalIncidentService] 🔄 Successfully resolved & persisted synthetic incident ${syntheticRef} (UUID: ${insertRes.rows[0].id}) from security_event ${ev.id}`);
    return insertRes.rows[0];
  } catch (insertErr) {
    // If a concurrent insertion occurred, re-query safely
    console.warn('[CriticalIncidentService] Notice during incident persistence (checking concurrent insert):', insertErr.message);
    const recheck = await dbQuery(
      `SELECT * FROM incidents WHERE client_id = $1 AND (incident_id = $2 OR $3 = ANY(event_ids)) LIMIT 1`,
      [clientId, syntheticRef, ev.id]
    );
    if (recheck.rows.length > 0) {
      return recheck.rows[0];
    }
    throw insertErr;
  }
}

/**
 * Handle critical incident detection: evaluates if event qualifies,
 * creates persistent incident, sets 60-second deadline for eligible tampering,
 * assigns admin/analyst, schedules the timeout, and dispatches email notifications.
 *
 * @param {object} params
 * @param {object} params.website - Website DB record
 * @param {object} params.recordedEvent - Security event
 * @param {string} params.detectionReason - Threat explanation
 * @param {number} params.riskScore - Calculated risk score
 * @param {number} params.threatConfidence - Threat confidence score
 * @param {object} params.evidence - Structured evidence
 * @returns {Promise<object|null>} The created or correlated incident
 */
async function processCriticalIncidentCreation({
  website,
  recordedEvent,
  detectionReason,
  riskScore = 85,
  threatConfidence = 90,
  evidence = {},
}) {
  await ensureCriticalIncidentSchema();

  const clientId = website.client_id;
  const websiteId = website.website_id;
  const websiteName = website.name || website.website_name || websiteId;
  const actorObj =
    evidence?.actor ||
    recordedEvent?.actor ||
    recordedEvent?.metadata?.actor ||
    null;
  const targetObj =
    evidence?.target ||
    recordedEvent?.target ||
    recordedEvent?.metadata?.target ||
    null;

  const externalUserId = (
    actorObj?.email ||
    actorObj?.user_id ||
    recordedEvent.user_id ||
    ''
  ).trim();

  const targetStudent =
    evidence?.targetStudent ||
    evidence?.target_student ||
    targetObj?.student_id ||
    targetObj?.email ||
    targetObj?.user_id ||
    recordedEvent?.metadata?.target_student ||
    null;

  const sourceIp = recordedEvent.ip_address || 'unknown';
  const eventId = recordedEvent.event_id || recordedEvent.id;
  const eventType = recordedEvent.event_type || 'CRITICAL_SECURITY_EVENT';
  const role = actorObj?.role || recordedEvent.role || evidence?.role || '';
  const endpoint = recordedEvent.endpoint || evidence?.endpoint || '';

  // 1. Qualifying Criteria Check: Must have a valid targeted account
  if (!externalUserId || externalUserId === 'anonymous' || externalUserId === 'null' || externalUserId === '--') {
    console.log(`[CriticalIncidentService] Event ${eventId} is CRITICAL but has no targeted account identifier.`);
    return null;
  }

  if (riskScore < CRITICAL_MIN_RISK_SCORE) {
    console.log(`[CriticalIncidentService] Risk score ${riskScore} below qualifying threshold ${CRITICAL_MIN_RISK_SCORE}.`);
    return null;
  }

  try {
    // 2. Classify event against response policy rules
    const isAcademic = isAcademicIntegrityEventType(eventType);
    const isFinancial = isFinancialSecurityEventType(eventType);
    const isDocBreach = isDocumentSecurityEventType(eventType) && (eventType === 'QUESTION_PAPER_ACCESS' || eventType === 'CONFIDENTIAL_DOCUMENT_ACCESS');

    // Phase 2: Eligible Academic and Financial Tampering events
    const isEligibleTampering = isEligibleTamperingEvent(eventType);

    // Phase 3: Detection-Only events (NEVER trigger automatic Honeypot diversion)
    const isDetectionOnly = isDetectionOnlyEvent(eventType, role, endpoint);

    // Phase 4: Conditional events
    const isConditional = isConditionalEvent(eventType);

    // Extract correlated active session from actor, evidence, or event metadata (Never guess)
    const activeSessionId =
      actorObj?.session_id ||
      evidence?.active_session_id ||
      evidence?.session_id ||
      evidence?.session_identifier ||
      evidence?.correlated_session_id ||
      recordedEvent?.metadata?.session_id ||
      recordedEvent?.metadata?.active_session_id ||
      recordedEvent?.session_id ||
      null;

    if (activeSessionId && actorObj && !actorObj.session_id) {
      actorObj.session_id = activeSessionId;
    }

    let isConditionalQualifies = false;
    if (isConditional) {
      if (eventType === 'QUESTION_PAPER_ACCESS') {
        // QUESTION_PAPER_ACCESS is conditional-investigation only and must NOT automatically trigger Honeypot diversion
        isConditionalQualifies = false;
      } else {
        const isConfirmedMalicious = (riskScore >= 75 || threatConfidence >= 80);
        const hasActiveSession = Boolean(activeSessionId);
        let isPolicyEnabled = true;
        try {
          const hpConfig = await honeypotService.getHoneypotConfig(clientId);
          isPolicyEnabled = hpConfig && hpConfig.enabled !== false;
        } catch (cfgErr) {
          isPolicyEnabled = true;
        }
        isConditionalQualifies = isConfirmedMalicious && isPolicyEnabled && hasActiveSession;
      }
    }

    // Determine if event qualifies for 60-second Honeypot response countdown
    const qualifiesFor60sCountdown = !isDetectionOnly && (isEligibleTampering || isConditionalQualifies);

    // 3. Correlation & Idempotency: Check if an active incident already exists for this exact user/website
    const existingRes = await dbQuery(
      qualifiesFor60sCountdown
        ? `SELECT id, incident_id, status, acknowledgement_deadline, event_ids
           FROM incidents
           WHERE client_id = $1
             AND website_id = $2
             AND LOWER(external_user_id) = LOWER($3)
             AND status = 'PENDING_ACKNOWLEDGEMENT'
             AND detected_at >= NOW() - INTERVAL '15 minutes'
           LIMIT 1`
        : `SELECT id, incident_id, status, acknowledgement_deadline, event_ids
           FROM incidents
           WHERE client_id = $1
             AND website_id = $2
             AND LOWER(external_user_id) = LOWER($3)
             AND status IN ('OPEN', 'INVESTIGATING')
             AND detected_at >= NOW() - INTERVAL '15 minutes'
           LIMIT 1`,
      [clientId, websiteId, externalUserId]
    );

    if (existingRes.rows.length > 0) {
      const activeInc = existingRes.rows[0];
      console.log(`[CriticalIncidentService] Correlating event ${eventId} with ongoing incident ${activeInc.incident_id}. (${qualifiesFor60sCountdown ? 'Countdown preserved' : 'Investigation updated'}).`);
      await dbQuery(
        `UPDATE incidents
         SET event_ids = ARRAY_APPEND(event_ids, $1),
             updated_at = NOW()
         WHERE id = $2`,
        [eventId, activeInc.id]
      );
      return activeInc;
    }

    // 4. Assign Client Admin and Client Analyst
    const usersRes = await dbQuery(
      `SELECT id, name, email, role
       FROM users
       WHERE client_id = $1
         AND role IN ('ADMIN', 'ANALYST')
         AND is_active = TRUE
       ORDER BY created_at ASC`,
      [clientId]
    );

    const clientAdmin = usersRes.rows.find((u) => u.role === 'ADMIN') || null;
    const clientAnalyst = usersRes.rows.find((u) => u.role === 'ANALYST') || null;

    // 5. Calculate Timestamps & Status (60-second window for eligible tampering)
    const detectedAt = new Date();
    const acknowledgementDeadline = qualifiesFor60sCountdown
      ? new Date(detectedAt.getTime() + ACKNOWLEDGEMENT_WINDOW_MS)
      : null;
    const incidentStatus = qualifiesFor60sCountdown ? 'PENDING_ACKNOWLEDGEMENT' : 'INVESTIGATING';
    const incidentRef = `INC-${Date.now().toString().slice(-6)}`;

    // 6. Build Title & Description
    let title = `Critical Threat: Unauthorized Burst on Account [${externalUserId}]`;
    if (isAcademic) {
      title = `Academic Integrity Violation: ${eventType.replace(/_/g, ' ')} on Account [${externalUserId}]`;
    } else if (isFinancial) {
      title = `Financial Security Violation: ${eventType.replace(/_/g, ' ')} on Account [${externalUserId}]`;
    } else if (eventType === 'BRUTE_FORCE_ATTACK_DETECTED') {
      title = `Brute-Force Authentication Attack Detected on Account [${externalUserId}]`;
    } else if (isDocBreach) {
      title = `Confidential Document Security Violation on Account [${externalUserId}]`;
    }

    let description = detectionReason;
    if (!description) {
      if (isAcademic) {
        description = `Confirmed Academic Integrity violation (${eventType}) detected on account ${externalUserId} at ${websiteName}. Immediate review required.`;
      } else if (isFinancial) {
        description = `Confirmed Financial & Fee Security violation (${eventType}) detected on account ${externalUserId} at ${websiteName}. Immediate review required.`;
      } else if (eventType === 'BRUTE_FORCE_ATTACK_DETECTED') {
        description = `High-frequency brute force attack (>10 attempts/30s) detected on account ${externalUserId} at ${websiteName}.`;
      } else if (isDocBreach) {
        description = `Unauthorized or confidential document access attempt (${eventType}) detected on account ${externalUserId} at ${websiteName}.`;
      } else {
        description = `Critical risk score (${riskScore}/100) detected on account ${externalUserId} at ${websiteName}. Immediate acknowledgement required.`;
      }
    }

    let category = 'AUTHENTICATION';
    if (isAcademic) category = 'ACADEMIC_INTEGRITY';
    else if (isFinancial) category = 'FINANCIAL_INTEGRITY';
    else if (isDocumentSecurityEventType(eventType)) category = 'DOCUMENT_SECURITY';
    else if (eventType === 'BRUTE_FORCE_ATTACK_DETECTED') category = 'BRUTE_FORCE';

    const evidencePayload = {
      ...evidence,
      actor: actorObj || evidence?.actor || { user_id: externalUserId, role },
      target: targetObj || evidence?.target || (targetStudent ? { email: targetStudent, student_id: targetStudent } : undefined),
      targetStudent,
      target_student: targetStudent,
      category,
      eventType,
      role,
      endpoint,
      active_session_id: activeSessionId,
      auto_diversion_eligible: qualifiesFor60sCountdown,
      detection_only: isDetectionOnly,
      auto_block_exempt: true,
    };

    // 7. Persist Incident Record
    const incidentSeverity = eventType === 'QUESTION_PAPER_ACCESS' ? 'HIGH' : (recordedEvent?.severity || 'CRITICAL');
    const insertRes = await dbQuery(
      `INSERT INTO incidents (
         incident_id, client_id, website_id, title, description,
         severity, status, risk_score, threat_confidence,
         target_user, external_user_id, source_ip, event_ids,
         assigned_to, assigned_admin_id, assigned_analyst_id,
         detected_at, acknowledgement_deadline, evidence,
         diversion_status,
         created_at, updated_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, NOW(), NOW())
       RETURNING *`,
      [
        incidentRef,
        clientId,
        websiteId,
        title,
        description,
        incidentSeverity,
        incidentStatus,
        riskScore,
        threatConfidence,
        externalUserId,
        externalUserId,
        sourceIp,
        [eventId],
        clientAdmin?.id || clientAnalyst?.id || null,
        clientAdmin?.id || null,
        clientAnalyst?.id || null,
        detectedAt,
        acknowledgementDeadline,
        JSON.stringify(evidencePayload),
        qualifiesFor60sCountdown ? 'PENDING' : 'NONE',
      ]
    );

    const incident = insertRes.rows[0];

    // 8. Start Server-Side 60-Second Timer ONLY for auto-diversion qualifying incidents
    if (qualifiesFor60sCountdown && acknowledgementDeadline) {
      console.log(`[CriticalIncidentService] 🚨 CRITICAL Incident created: ${incidentRef} for User: ${externalUserId} on ${websiteName}. 60-second Honeypot countdown started.`);
      scheduleAcknowledgementTimeout(incident.id, acknowledgementDeadline);
    } else {
      console.log(`[CriticalIncidentService] 🔍 Incident created: ${incidentRef} for User: ${externalUserId} on ${websiteName}. Automatic diversion countdown is DISABLED (${isDetectionOnly ? 'Detection-Only' : 'Manual Triage'}).`);
    }

    // 9. Dispatch Notification Emails to assigned Admin and Analyst
    dispatchImmediateNotificationEmails({
      incident,
      clientAdmin,
      clientAnalyst,
      websiteName,
      eventType,
      detectionReason: description,
      riskScore,
      detectedAt,
      deadline: acknowledgementDeadline,
    });

    // 10. Realtime SSE Broadcast to Tenant
    const broadcastPayload = {
      ...incident,
      website_name: websiteName,
      assigned_admin_name: clientAdmin?.name,
      assigned_analyst_name: clientAnalyst?.name,
    };
    broadcastCriticalIncident(clientId, broadcastPayload);

    // 11. Immutable Audit Log
    await logEvent(null, 'CRITICAL_INCIDENT_CREATED', sourceIp, {
      incident_id: incident.id,
      incident_ref: incident.incident_id,
      client_id: clientId,
      website_id: websiteId,
      external_user_id: externalUserId,
      deadline: acknowledgementDeadline ? acknowledgementDeadline.toISOString() : null,
      auto_diversion_eligible: qualifiesFor60sCountdown,
      assigned_admin: clientAdmin?.email,
      assigned_analyst: clientAnalyst?.email,
    });

    return incident;
  } catch (err) {
    console.error('[CriticalIncidentService] Error creating critical incident:', err.message);
    return null;
  }
}

/**
 * Schedule in-memory timeout for an incident deadline.
 * If server restarts, recoverOverduePendingIncidents() will catch any missed deadlines.
 */
function scheduleAcknowledgementTimeout(incidentId, deadline) {
  if (activeTimers.has(incidentId)) {
    clearTimeout(activeTimers.get(incidentId));
    activeTimers.delete(incidentId);
  }

  const delayMs = Math.max(0, new Date(deadline).getTime() - Date.now());

  const timer = setTimeout(async () => {
    activeTimers.delete(incidentId);
    await handleAcknowledgementTimeout(incidentId);
  }, delayMs);
  if (timer.unref) timer.unref();

  activeTimers.set(incidentId, timer);
}

/**
 * Asynchronously dispatch immediate notification emails to Admin and Analyst.
 * Email delivery status is saved into the incident's notification_state.
 */
async function dispatchImmediateNotificationEmails({
  incident,
  clientAdmin,
  clientAnalyst,
  websiteName,
  eventType,
  detectionReason,
  riskScore,
  detectedAt,
  deadline,
}) {
  const incidentUrl = `${process.env.FRONTEND_URL || 'http://localhost:5173'}/security/incidents/${incident.id}`;
  const notificationState = {
    sent_at: new Date().toISOString(),
    recipients: [],
  };

  // Notify Client Admin
  if (clientAdmin?.email) {
    try {
      const res = await emailService.sendCriticalIncidentImmediateEmail({
        to: clientAdmin.email,
        userName: clientAdmin.name,
        role: 'Client Administrator',
        incidentId: incident.incident_id,
        websiteName,
        externalUserId: incident.external_user_id,
        eventType,
        severity: 'CRITICAL',
        riskScore,
        detectionReason,
        detectedAt,
        deadline,
        incidentUrl,
      });
      notificationState.recipients.push({
        email: clientAdmin.email,
        role: 'ADMIN',
        success: res.success,
        messageId: res.messageId || null,
        error: res.error || null,
      });
    } catch (adminErr) {
      console.warn('[CriticalIncidentService] Admin email delivery failed:', adminErr.message);
      notificationState.recipients.push({
        email: clientAdmin.email,
        role: 'ADMIN',
        success: false,
        error: adminErr.message,
      });
    }
  }

  // Notify Client Analyst
  if (clientAnalyst?.email && clientAnalyst.email !== clientAdmin?.email) {
    try {
      const res = await emailService.sendCriticalIncidentImmediateEmail({
        to: clientAnalyst.email,
        userName: clientAnalyst.name,
        role: 'Security Analyst',
        incidentId: incident.incident_id,
        websiteName,
        externalUserId: incident.external_user_id,
        eventType,
        severity: 'CRITICAL',
        riskScore,
        detectionReason,
        detectedAt,
        deadline,
        incidentUrl,
      });
      notificationState.recipients.push({
        email: clientAnalyst.email,
        role: 'ANALYST',
        success: res.success,
        messageId: res.messageId || null,
        error: res.error || null,
      });
    } catch (analystErr) {
      console.warn('[CriticalIncidentService] Analyst email delivery failed:', analystErr.message);
      notificationState.recipients.push({
        email: clientAnalyst.email,
        role: 'ANALYST',
        success: false,
        error: analystErr.message,
      });
    }
  }

  // Persist delivery state to database
  try {
    await dbQuery(
      `UPDATE incidents
       SET notification_state = $1,
           updated_at = NOW()
       WHERE id = $2`,
      [JSON.stringify(notificationState), incident.id]
    );
  } catch (dbErr) {
    console.warn('[CriticalIncidentService] Failed to record notification state:', dbErr.message);
  }
}

/**
 * Authenticated acknowledgement of a critical incident by Client Admin OR Client Analyst.
 * Stops the 60-second automatic countdown immediately.
 * Cancels automatic Honeypot diversion.
 * Keeps the incident open for investigation.
 *
 * @param {object} params
 * @param {string} params.incidentId - Incident UUID or ref
 * @param {string} params.userId - Authenticated user UUID
 * @param {string} params.userRole - 'ADMIN' | 'ANALYST'
 * @param {string} params.clientId - Authenticated client UUID
 * @returns {Promise<object>} Result
 */
async function acknowledgeCriticalIncident({ incidentId, userId, userRole, clientId }) {
  await ensureCriticalIncidentSchema();

  if (userRole !== 'ADMIN' && userRole !== 'ANALYST') {
    return {
      success: false,
      statusCode: 403,
      error: 'Only assigned Client Administrators or Client Analysts may acknowledge critical incidents.',
    };
  }

  try {
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(incidentId);

    // Atomic state transition: only succeeds if current status is PENDING_ACKNOWLEDGEMENT
    const updateRes = await dbQuery(
      isUuid
        ? `UPDATE incidents
           SET status = 'ACKNOWLEDGED',
               acknowledged_by = $1,
               acknowledged_at = NOW(),
               diversion_status = 'CANCELLED',
               updated_at = NOW()
           WHERE (id = $2::uuid OR incident_id = $3)
             AND client_id = $4
             AND status = 'PENDING_ACKNOWLEDGEMENT'
           RETURNING *`
        : `UPDATE incidents
           SET status = 'ACKNOWLEDGED',
               acknowledged_by = $1,
               acknowledged_at = NOW(),
               diversion_status = 'CANCELLED',
               updated_at = NOW()
           WHERE incident_id = $2
             AND client_id = $3
             AND status = 'PENDING_ACKNOWLEDGEMENT'
           RETURNING *`,
      isUuid ? [userId, incidentId, incidentId, clientId] : [userId, incidentId, clientId]
    );

    if (updateRes.rows.length === 0) {
      // Check why it couldn't be updated
      const checkRes = await dbQuery(
        isUuid
          ? `SELECT id, incident_id, status, acknowledged_by, acknowledged_at, acknowledgement_deadline
             FROM incidents
             WHERE (id = $1::uuid OR incident_id = $2) AND client_id = $3`
          : `SELECT id, incident_id, status, acknowledged_by, acknowledged_at, acknowledgement_deadline
             FROM incidents
             WHERE incident_id = $1 AND client_id = $2`,
        isUuid ? [incidentId, incidentId, clientId] : [incidentId, clientId]
      );

      if (!checkRes.rows || checkRes.rows.length === 0) {
        return { success: false, statusCode: 404, error: 'Incident not found or unauthorized.' };
      }

      const existing = checkRes.rows[0];
      if (existing.status === 'ACKNOWLEDGED') {
        return {
          success: true,
          statusCode: 200,
          alreadyAcknowledged: true,
          message: 'Incident was already acknowledged.',
          incident: existing,
        };
      }

      return {
        success: false,
        statusCode: 409,
        error: `Cannot acknowledge incident. Current status is ${existing.status}. The 60-second countdown may have already expired.`,
      };
    }

    const updatedIncident = updateRes.rows[0];

    // Invalidate in-memory timer
    if (activeTimers.has(incidentId)) {
      clearTimeout(activeTimers.get(incidentId));
      activeTimers.delete(incidentId);
    }
    if (activeTimers.has(updatedIncident.id)) {
      clearTimeout(activeTimers.get(updatedIncident.id));
      activeTimers.delete(updatedIncident.id);
    }

    console.log(`[CriticalIncidentService] ✅ Incident ${updatedIncident.incident_id} ACKNOWLEDGED by ${userRole} (${userId}). Automatic Honeypot diversion cancelled.`);

    // Fetch acknowledging user details for broadcast
    const userRes = await dbQuery(`SELECT name, email FROM users WHERE id = $1`, [userId]);
    const ackUser = userRes.rows ? userRes.rows[0] || {} : {};

    const broadcastData = {
      ...updatedIncident,
      acknowledged_by_name: ackUser.name,
      acknowledged_by_email: ackUser.email,
    };

    // Broadcast SSE
    broadcastCriticalIncidentAcknowledged(clientId, broadcastData);

    // Audit log
    await logEvent(userId, 'CRITICAL_INCIDENT_ACKNOWLEDGED', null, {
      incident_id: updatedIncident.id,
      incident_ref: updatedIncident.incident_id,
      acknowledged_by: userId,
      role: userRole,
      acknowledged_at: updatedIncident.acknowledged_at,
    });

    return {
      success: true,
      statusCode: 200,
      message: 'Critical incident acknowledged successfully. Automatic Honeypot diversion cancelled. Incident remains open for investigation.',
      incident: broadcastData,
    };
  } catch (err) {
    console.error('[CriticalIncidentService] Acknowledgement error:', err.message);
    return { success: false, statusCode: 500, error: 'Internal error acknowledging incident.' };
  }
}

/**
 * Executes automatic Honeypot diversion when the 60-second countdown deadline passes.
 * Uses atomic DB locking to prevent double execution across workers/restarts.
 * Redirects only the exact correlated active suspicious session.
 * If no valid active session exists, records failed diversion outcome and alerts analyst.
 *
 * @param {string} incidentId - Incident UUID
 */
async function handleAcknowledgementTimeout(incidentId) {
  try {
    // 1. Atomic DB transition: Claim the incident strictly if still PENDING_ACKNOWLEDGEMENT,
    // deadline has passed, and unacknowledged.
    const claimRes = await dbQuery(
      `UPDATE incidents
       SET diversion_status = 'PROCESSING',
           response_type = 'HONEYPOT_DIVERSION',
           response_status = 'PENDING',
           updated_at = NOW()
       WHERE id = $1
         AND acknowledged_at IS NULL
         AND status = 'PENDING_ACKNOWLEDGEMENT'
         AND acknowledgement_deadline <= NOW() + INTERVAL '2 seconds'
       RETURNING *`,
      [incidentId]
    );

    if (claimRes.rows.length === 0) {
      // Either already acknowledged, already claimed, or deadline not reached
      return;
    }

    const incident = claimRes.rows[0];
    console.log(`[CriticalIncidentService] ⏰ 60-second deadline EXPIRED for incident ${incident.incident_id} without acknowledgement. Executing Honeypot diversion for account: ${incident.external_user_id}...`);

    // 2. Identify exact correlated active suspicious session (Strictly from telemetry/evidence; NEVER guess)
    const evidence = typeof incident.evidence === 'string'
      ? JSON.parse(incident.evidence || '{}')
      : (incident.evidence || {});

    let activeSessionId = evidence.active_session_id ||
                          evidence.session_id ||
                          evidence.session_identifier ||
                          evidence.correlated_session_id ||
                          evidence.actor?.session_id ||
                          null;

    // 3. Diversion execution branch: If no active session correlated, diversion cannot proceed
    if (activeSessionId) {
      // Valid active session exists -> Create Honeypot diversion session
      const hpSession = await honeypotService.createHoneypotSession(incident.client_id, {
        website_id: incident.website_id,
        user_id: incident.external_user_id,
        user_identifier: incident.external_user_id,
        source_ip: incident.source_ip,
        incident_id: incident.incident_id,
        metadata: {
          original_incident_id: incident.id,
          incident_ref: incident.incident_id,
          auto_diverted: true,
          trigger_event_type: evidence.eventType,
          correlated_session_id: activeSessionId,
          reason: '60-second unacknowledged critical tampering timeout',
          diversion_requested_at: new Date().toISOString(),
        },
      });

      // Record diversion activity in Honeypot timeline
      await honeypotService.recordHoneypotActivity(incident.client_id, {
        session_id: hpSession.session_id,
        activity_type: 'SESSION_DIVERTED',
        target_module: evidence.category || 'ERP_SECURITY',
        action_attempted: 'AUTOMATIC_HONEYPOT_DIVERSION',
        endpoint: '/honeypot/divert',
        http_method: 'REDIRECT',
        severity: 'CRITICAL',
        payload_captured: {
          incident_id: incident.incident_id,
          target_account: incident.external_user_id,
          trigger_event: evidence.eventType,
          source_ip: incident.source_ip,
          correlated_session_id: activeSessionId,
        },
        forensic_details: {
          auto_diversion_policy: '60_SECOND_UNACKNOWLEDGED_DIVERSION',
          correlated_active_session: activeSessionId,
          honeypot_deception_active: true,
        },
      });

      // Dispatch signed diversion to live ERP endpoint
      let erpResult = null;
      try {
        erpResult = await erpResponseService.dispatchErpHoneypotDiversion({
          clientId: incident.client_id,
          websiteId: incident.website_id,
          externalUserId: incident.external_user_id,
          sessionId: activeSessionId,
          incidentRef: incident.incident_id,
          incidentId: incident.id,
          reason: '60-second unacknowledged critical tampering timeout',
          severity: incident.severity || 'CRITICAL',
          responseType: 'AUTOMATIC',
        });
      } catch (dispErr) {
        console.error('[CriticalIncidentService] Failed to dispatch ERP diversion:', dispErr.message);
      }

      // Check strict confirmation from ERP
      const erpConfirmed = erpResult?.success === true && (erpResult?.erpData?.status === 'APPLIED' || erpResult?.erpData?.success === true);
      const erpConfirmationStatus = erpConfirmed
        ? 'CONFIRMED'
        : (erpResult?.isTimeout ? 'PENDING_CONFIRMATION' : 'FAILED');

      const diversionDetails = {
        session_id: hpSession.session_id,
        correlated_session: activeSessionId,
        diversion_scope: 'EXACT_SESSION',
        auto_diverted: true,
        redirected_at: new Date().toISOString(),
        diverted_at: new Date().toISOString(),
        erp_response: erpResult,
        erp_confirmation_status: erpConfirmationStatus,
      };

      if (erpConfirmed) {
        await dbQuery(
          `UPDATE incidents
           SET status = 'DIVERTED_TO_HONEYPOT',
               response_status = 'SUCCESS',
               honeypot_session_id = $1,
               diversion_status = 'DIVERTED',
               diversion_details = $2,
               erp_confirmation_status = $3,
               updated_at = NOW()
           WHERE id = $4`,
          [hpSession.session_id, JSON.stringify(diversionDetails), erpConfirmationStatus, incident.id]
        );

        // Persist account diversion status & ERP confirmation status into honeypot_sessions
        await dbQuery(
          `UPDATE honeypot_sessions
           SET account_diversion_status = 'DIVERTED',
               erp_confirmation_status = $1,
               diversion_scope = $2
           WHERE session_id = $3`,
          [erpConfirmationStatus, 'EXACT_SESSION', hpSession.session_id]
        );

        console.log(`[CriticalIncidentService] 🎯 Session ${activeSessionId} (${incident.external_user_id}) successfully DIVERTED to Honeypot session ${hpSession.session_id}.`);

        broadcastResponseAction(incident.client_id, {
          action: 'HONEYPOT_DIVERTED',
          incident_id: incident.id,
          incident_ref: incident.incident_id,
          website_id: incident.website_id,
          target_user: incident.external_user_id,
          honeypot_session_id: hpSession.session_id,
        });

        await logEvent(null, 'HONEYPOT_DIVERSION_EXECUTED', incident.source_ip, {
          incident_id: incident.id,
          incident_ref: incident.incident_id,
          target_account: incident.external_user_id,
          website_id: incident.website_id,
          honeypot_session_id: hpSession.session_id,
          correlated_session: activeSessionId,
        });

        return { success: true, diverted: true, honeypot_session_id: hpSession.session_id };
      } else {
        await dbQuery(
          `UPDATE incidents
           SET status = 'DIVERSION_FAILED',
               response_status = 'FAILED',
               honeypot_session_id = $1,
               diversion_status = 'FAILED',
               diversion_details = $2,
               erp_confirmation_status = $3,
               updated_at = NOW()
           WHERE id = $4`,
          [hpSession.session_id, JSON.stringify(diversionDetails), erpConfirmationStatus, incident.id]
        );

        console.warn(`[CriticalIncidentService] ⚠ Honeypot diversion rejected or unconfirmed by ERP for session ${activeSessionId} (${incident.external_user_id}): Status ${erpConfirmationStatus}.`);

        broadcastResponseAction(incident.client_id, {
          action: 'DIVERSION_FAILED',
          incident_id: incident.id,
          incident_ref: incident.incident_id,
          target_user: incident.external_user_id,
          reason: `ERP diversion confirmation failed: ${erpResult?.error || 'Unconfirmed'}`,
        });

        return { success: false, diverted: false, error: erpResult?.error || 'ERP diversion confirmation failed' };
      }
    } else {
      // No valid session exists -> Record failed diversion outcome & notify Analyst
      console.warn(`[CriticalIncidentService] ⚠ Honeypot diversion FAILED for incident ${incident.incident_id}: No active suspicious session identified for account ${incident.external_user_id}.`);

      const failureReason = 'No active suspicious session identified for account to divert';
      const diversionDetails = {
        outcome: 'FAILED',
        reason: failureReason,
        attempted_at: new Date().toISOString(),
      };

      await dbQuery(
        `UPDATE incidents
         SET status = 'DIVERSION_FAILED',
             response_status = 'FAILED',
             diversion_status = 'FAILED',
             diversion_details = $1,
             updated_at = NOW()
         WHERE id = $2`,
        [JSON.stringify(diversionDetails), incident.id]
      );

      broadcastResponseAction(incident.client_id, {
        action: 'DIVERSION_FAILED',
        incident_id: incident.id,
        incident_ref: incident.incident_id,
        website_id: incident.website_id,
        target_user: incident.external_user_id,
        error: failureReason,
      });

      await logEvent(null, 'HONEYPOT_DIVERSION_FAILED', incident.source_ip, {
        incident_id: incident.id,
        incident_ref: incident.incident_id,
        target_account: incident.external_user_id,
        website_id: incident.website_id,
        reason: failureReason,
      });

      return { success: false, diverted: false, error: failureReason };
    }
  } catch (err) {
    console.error('[CriticalIncidentService] Timeout handler error:', err.message);
  }
}

/**
 * Manual Honeypot diversion performed by an authorized Security Analyst or Client Admin.
 *
 * @param {object} params
 * @param {string} params.incidentId - Incident UUID or ref
 * @param {string} params.userId - Authenticated user UUID
 * @param {string} params.userRole - 'ADMIN' | 'ANALYST'
 * @param {string} params.clientId - Client UUID
 * @param {string} params.reason - Analyst justification
 * @param {string} [params.sessionId] - Optional explicit session ID
 * @returns {Promise<object>} Result
 */
async function manualRedirectToHoneypot({
  incidentId,
  userId,
  userRole,
  clientId,
  reason,
  sessionId,
}) {
  await ensureCriticalIncidentSchema();

  if (userRole !== 'ADMIN' && userRole !== 'ANALYST') {
    return {
      success: false,
      statusCode: 403,
      error: 'Only Client Administrators or Security Analysts may divert sessions to Honeypot.',
    };
  }

  try {
    const incident = await resolveAndPersistIncident({ incidentIdOrRef: incidentId, clientId });
    if (!incident) {
      return { success: false, statusCode: 404, error: 'Incident not found or unauthorized.' };
    }

    // Invalidate in-memory timer
    if (activeTimers.has(incident.id)) {
      clearTimeout(activeTimers.get(incident.id));
      activeTimers.delete(incident.id);
    }
    if (activeTimers.has(incident.incident_id)) {
      clearTimeout(activeTimers.get(incident.incident_id));
      activeTimers.delete(incident.incident_id);
    }

    const evidence = typeof incident.evidence === 'string' ? JSON.parse(incident.evidence || '{}') : (incident.evidence || {});
    const targetSessionId = (
      sessionId ||
      evidence.active_session_id ||
      evidence.session_id ||
      evidence.session_identifier ||
      evidence.correlated_session_id ||
      evidence.actor?.session_id ||
      ''
    ).trim();

    if (!targetSessionId) {
      const failureReason = 'No active suspicious ERP session identified for this alert/incident. Exact active session ID is required.';
      console.warn(`[CriticalIncidentService] ⚠ Manual Honeypot diversion rejected for incident ${incident.incident_id}: ${failureReason}`);

      const diversionDetails = {
        outcome: 'FAILED',
        manually_diverted: true,
        diverted_by: userId,
        reason: failureReason,
        attempted_at: new Date().toISOString(),
      };

      await dbQuery(
        `UPDATE incidents
         SET status = 'DIVERSION_FAILED',
             response_type = 'MANUAL_HONEYPOT_DIVERSION',
             response_status = 'FAILED',
             diversion_status = 'FAILED',
             diversion_details = $1,
             updated_at = NOW()
         WHERE id = $2 AND client_id = $3`,
        [JSON.stringify(diversionDetails), incident.id, clientId]
      );

      broadcastResponseAction(clientId, {
        action: 'DIVERSION_FAILED',
        incident_id: incident.id,
        incident_ref: incident.incident_id,
        website_id: incident.website_id,
        target_user: incident.external_user_id || incident.target_user,
        error: failureReason,
      });

      return {
        success: false,
        statusCode: 400,
        error: failureReason,
        incident_id: incident.id,
      };
    }

    // Dispatch signed diversion to live ERP endpoint
    let erpResult = null;
    try {
      erpResult = await erpResponseService.dispatchErpHoneypotDiversion({
        clientId,
        websiteId: incident.website_id,
        externalUserId: incident.external_user_id || incident.target_user || 'unknown-adversary',
        sessionId: targetSessionId,
        incidentRef: incident.incident_id,
        incidentId: incident.id,
        reason: reason || 'Manual analyst diversion from incident investigation',
        severity: incident.severity || 'CRITICAL',
        responseType: 'MANUAL',
        initiatedBy: userId,
      });
    } catch (dispErr) {
      console.error('[CriticalIncidentService] Failed to dispatch ERP diversion:', dispErr.message);
      erpResult = { success: false, statusCode: 500, error: dispErr.message };
    }

    // Requirement 4: Wait for explicit ERP status APPLIED before marking the incident DIVERTED_TO_HONEYPOT
    const erpStatus = erpResult?.erpData?.status || (erpResult?.success ? 'APPLIED' : 'FAILED');
    const isApplied = Boolean(erpResult?.success === true && erpStatus === 'APPLIED');

    if (!isApplied) {
      const failureReason = erpResult?.error || erpResult?.erpData?.message || `ERP diversion unconfirmed (HTTP ${erpResult?.statusCode || 0})`;
      console.warn(`[CriticalIncidentService] ⚠ Manual Honeypot diversion FAILED for incident ${incident.incident_id}: ${failureReason}`);

      const diversionDetails = {
        outcome: 'FAILED',
        manually_diverted: true,
        diverted_by: userId,
        reason: failureReason,
        target_session: targetSessionId,
        erp_response: erpResult,
        erp_confirmation_status: 'FAILED',
        attempted_at: new Date().toISOString(),
      };

      const updateRes = await dbQuery(
        `UPDATE incidents
         SET status = 'DIVERSION_FAILED',
             response_type = 'MANUAL_HONEYPOT_DIVERSION',
             response_status = 'FAILED',
             diversion_status = 'FAILED',
             diversion_details = $1,
             erp_confirmation_status = 'FAILED',
             updated_at = NOW()
         WHERE id = $2 AND client_id = $3
         RETURNING *`,
        [JSON.stringify(diversionDetails), incident.id, clientId]
      );

      broadcastResponseAction(clientId, {
        action: 'DIVERSION_FAILED',
        incident_id: incident.id,
        incident_ref: incident.incident_id,
        website_id: incident.website_id,
        target_user: incident.external_user_id || incident.target_user,
        error: failureReason,
      });

      await logEvent(userId, 'HONEYPOT_DIVERSION_FAILED', incident.source_ip, {
        incident_id: incident.id,
        incident_ref: incident.incident_id,
        target_account: incident.external_user_id,
        website_id: incident.website_id,
        reason: failureReason,
        target_session: targetSessionId,
      });

      return {
        success: false,
        statusCode: (erpResult?.statusCode >= 400 && erpResult?.statusCode < 600) ? erpResult.statusCode : 502,
        error: `ERP diversion rejected or unconfirmed: ${failureReason}`,
        details: erpResult,
        incident: updateRes.rows && updateRes.rows[0] ? updateRes.rows[0] : incident,
      };
    }

    // ERP confirmation confirmed (status: APPLIED) -> Create diversion session in Honeypot service
    const hpSession = await honeypotService.createHoneypotSession(clientId, {
      website_id: incident.website_id,
      user_id: incident.external_user_id || incident.target_user || 'unknown-adversary',
      user_identifier: incident.external_user_id || incident.target_user || 'unknown-adversary',
      source_ip: incident.source_ip || '127.0.0.1',
      incident_id: incident.incident_id,
      metadata: {
        original_incident_id: incident.id,
        incident_ref: incident.incident_id,
        manually_diverted: true,
        diverted_by: userId,
        diverted_by_role: userRole,
        reason: reason || 'Manual analyst diversion from incident investigation',
        target_session_id: targetSessionId,
        diverted_at: new Date().toISOString(),
      },
    });

    // Record activity in Honeypot
    await honeypotService.recordHoneypotActivity(clientId, {
      session_id: hpSession.session_id,
      activity_type: 'MANUAL_DIVERSION',
      target_module: evidence.category || 'ERP_SECURITY',
      action_attempted: 'ANALYST_HONEYPOT_DIVERSION',
      endpoint: '/honeypot/manual-divert',
      http_method: 'REDIRECT',
      severity: 'HIGH',
      payload_captured: {
        incident_id: incident.incident_id,
        diverted_by: userId,
        reason,
        target_session_id: targetSessionId,
      },
      forensic_details: {
        manual_diversion: true,
        analyst_id: userId,
        analyst_role: userRole,
      },
    });

    // Update incident record to DIVERTED_TO_HONEYPOT only after confirmed APPLIED status
    const diversionDetails = {
      session_id: hpSession.session_id,
      manually_diverted: true,
      diverted_by: userId,
      diverted_at: new Date().toISOString(),
      reason,
      target_session: targetSessionId,
      diversion_scope: 'EXACT_SESSION',
      erp_response: erpResult,
      erp_confirmation_status: 'CONFIRMED',
    };

    const updateRes = await dbQuery(
      `UPDATE incidents
       SET status = 'DIVERTED_TO_HONEYPOT',
           response_type = 'MANUAL_HONEYPOT_DIVERSION',
           response_status = 'SUCCESS',
           honeypot_session_id = $1,
           diversion_status = 'DIVERTED',
           diversion_details = $2,
           erp_confirmation_status = $3,
           acknowledgement_deadline = NULL,
           updated_at = NOW()
       WHERE id = $4 AND client_id = $5
       RETURNING *`,
      [hpSession.session_id, JSON.stringify(diversionDetails), 'CONFIRMED', incident.id, clientId]
    );

    // Persist account diversion status & ERP confirmation status into honeypot_sessions
    await dbQuery(
      `UPDATE honeypot_sessions
       SET account_diversion_status = 'DIVERTED',
           erp_confirmation_status = 'CONFIRMED',
           diversion_scope = 'EXACT_SESSION'
       WHERE session_id = $1`,
      [hpSession.session_id]
    );

    const updatedIncident = updateRes.rows && updateRes.rows[0] ? updateRes.rows[0] : incident;

    broadcastResponseAction(clientId, {
      action: 'MANUAL_HONEYPOT_DIVERTED',
      incident_id: incident.id,
      incident_ref: incident.incident_id,
      target_user: incident.external_user_id,
      honeypot_session_id: hpSession.session_id,
      diverted_by: userId,
    });

    await logEvent(userId, 'MANUAL_HONEYPOT_DIVERSION', incident.source_ip, {
      incident_id: incident.id,
      incident_ref: incident.incident_id,
      target_account: incident.external_user_id,
      honeypot_session_id: hpSession.session_id,
      reason,
    });

    return {
      success: true,
      statusCode: 200,
      message: `Session diverted to Honeypot decoy environment and confirmed by ERP. Honeypot session ${hpSession.session_id} active.`,
      honeypot_session: hpSession,
      incident: updatedIncident,
    };
  } catch (err) {
    console.error('[CriticalIncidentService] Manual diversion error:', err.message);
    return { success: false, statusCode: 500, error: 'Internal error executing honeypot diversion.' };
  }
}

/**
 * Release an account or session from Honeypot diversion.
 * Authorized for Client Admin and Security Analyst.
 * Dispatches signed HMAC RELEASE_HONEYPOT to ERP staging backend,
 * restores incident state, and terminates/releases the honeypot session.
 *
 * @param {object} params
 * @param {string} [params.incidentId] - Incident UUID or ref
 * @param {string} [params.sessionId] - Honeypot session ID
 * @param {string} params.userId - Authenticated user UUID
 * @param {string} params.userRole - 'ADMIN' | 'ANALYST'
 * @param {string} params.clientId - Client UUID
 * @param {string} [params.reason] - Justification for release
 * @returns {Promise<object>} Result
 */
async function releaseHoneypotAccount({
  incidentId,
  sessionId,
  userId,
  userRole,
  clientId,
  reason = 'Analyst authorized release from Honeypot containment',
}) {
  await ensureCriticalIncidentSchema();

  if (userRole !== 'ADMIN' && userRole !== 'ANALYST') {
    return {
      success: false,
      statusCode: 403,
      error: 'Only Client Administrators or Security Analysts may release accounts from Honeypot.',
    };
  }

  try {
    let incident = null;
    if (incidentId) {
      incident = await resolveAndPersistIncident({ incidentIdOrRef: incidentId, clientId });
    }

    // Resolve target session ID and external user ID
    let targetSessionId = sessionId;
    if (!targetSessionId && incident?.honeypot_session_id) {
      targetSessionId = incident.honeypot_session_id;
    }

    let exactErpSessionId = (sessionId && !sessionId.startsWith('HPS-')) ? sessionId : null;

    // Check diversion_details on incident for the exact ERP session
    const divDetails = typeof incident?.diversion_details === 'string'
      ? JSON.parse(incident.diversion_details || '{}')
      : (incident?.diversion_details || {});

    if (divDetails.target_session || divDetails.correlated_session) {
      exactErpSessionId = divDetails.target_session || divDetails.correlated_session;
    }

    let externalUserId = incident?.external_user_id || incident?.target_user;
    let websiteId = incident?.website_id || 'WEB-003';

    // If we have sessionId but not incident/user or exactErpSessionId, look up honeypot_sessions
    if (targetSessionId && (!externalUserId || !incident || !exactErpSessionId)) {
      const sessRes = await dbQuery(
        `SELECT * FROM honeypot_sessions WHERE client_id = $1 AND (session_id = $2 OR session_id = $3) LIMIT 1`,
        [clientId, targetSessionId, incident?.honeypot_session_id || '']
      );
      if (sessRes.rows && sessRes.rows.length > 0) {
        const hpSess = sessRes.rows[0];
        externalUserId = externalUserId || hpSess.user_id || hpSess.user_identifier;
        websiteId = websiteId || hpSess.website_id;
        const meta = typeof hpSess.metadata === 'string' ? JSON.parse(hpSess.metadata || '{}') : (hpSess.metadata || {});
        if (!exactErpSessionId) {
          exactErpSessionId = meta.target_session_id || meta.correlated_session_id;
        }
        if (!incident && hpSess.incident_id) {
          incident = await resolveAndPersistIncident({ incidentIdOrRef: hpSess.incident_id, clientId });
        }
      }
    }

    const sessionToRelease = exactErpSessionId || targetSessionId;
    if (!sessionToRelease) {
      return {
        success: false,
        statusCode: 400,
        error: 'EXACT_SESSION release required: An exact diverted session ID is required. Account-wide release is prohibited.',
      };
    }

    // Dispatch signed release to ERP for the exact session
    let erpResult = null;
    try {
      erpResult = await erpResponseService.dispatchErpHoneypotRelease({
        clientId,
        websiteId,
        externalUserId: externalUserId || `SESSION:${sessionToRelease}`,
        sessionId: sessionToRelease,
        incidentId: incident?.id,
        reason: (reason || '').trim(),
        initiatedBy: userId,
      });
    } catch (dispErr) {
      console.error('[CriticalIncidentService] Failed to dispatch ERP release:', dispErr.message);
    }

    const erpConfirmed = erpResult?.success === true;
    const erpConfirmationStatus = erpConfirmed
      ? 'CONFIRMED'
      : (erpResult?.isTimeout ? 'PENDING_CONFIRMATION' : 'FAILED');

    // Update honeypot_sessions if targetSessionId exists
    if (targetSessionId) {
      await dbQuery(
        `UPDATE honeypot_sessions
         SET status = 'TERMINATED',
             account_diversion_status = 'RELEASED',
             erp_confirmation_status = $1,
             terminated_at = NOW(),
             terminated_by = $2,
             released_at = NOW(),
             released_by = $2,
             release_reason = $3
         WHERE client_id = $4 AND session_id = $5`,
        [erpConfirmationStatus, userId, (reason || '').trim(), clientId, targetSessionId]
      );

      // Record release activity into Honeypot forensic timeline
      await honeypotService.recordHoneypotActivity(clientId, {
        session_id: targetSessionId,
        activity_type: 'SESSION_RELEASED',
        target_module: 'ERP_SECURITY',
        action_attempted: 'ANALYST_HONEYPOT_RELEASE',
        endpoint: '/honeypot/release',
        http_method: 'POST',
        severity: 'LOW',
        payload_captured: {
          reason: (reason || '').trim(),
          released_by: userId,
          released_by_role: userRole,
          erp_result: erpResult,
        },
        forensic_details: {
          analyst_release: true,
          erp_confirmed: erpConfirmed,
          released_at: new Date().toISOString(),
        },
      }).catch(err => console.warn('[CriticalIncidentService] Release activity log warning:', err.message));
    }

    // Update incident record
    if (incident) {
      await dbQuery(
        `UPDATE incidents
         SET status = 'RESOLVED',
             diversion_status = 'RELEASED',
             erp_confirmation_status = $1,
             response_status = 'RELEASED',
             admin_decision = 'ANALYST_RELEASE_HONEYPOT',
             resolution_notes = COALESCE(resolution_notes, '') || E'\n[Honeypot Diversion Released by Analyst]: ' || $2,
             resolved_at = NOW(),
             resolved_by = $3,
             updated_at = NOW()
         WHERE id = $4 AND client_id = $5`,
        [erpConfirmationStatus, (reason || '').trim(), userId, incident.id, clientId]
      );
    }

    broadcastResponseAction(clientId, {
      action: 'HONEYPOT_RELEASED',
      incident_id: incident?.id,
      incident_ref: incident?.incident_id,
      target_user: externalUserId,
      honeypot_session_id: targetSessionId,
      erp_confirmation_status: erpConfirmationStatus,
      released_by: userId,
    });

    await logEvent(userId, 'HONEYPOT_ACCOUNT_RELEASED', incident?.source_ip, {
      incident_id: incident?.id,
      incident_ref: incident?.incident_id,
      target_account: externalUserId,
      honeypot_session_id: targetSessionId,
      erp_confirmation_status: erpConfirmationStatus,
      reason: (reason || '').trim(),
    });

    return {
      success: true,
      statusCode: 200,
      message: `Account ${externalUserId || targetSessionId} successfully released from Honeypot diversion. ERP confirmation: ${erpConfirmationStatus}.`,
      erp_response: erpResult,
      erp_confirmation_status: erpConfirmationStatus,
    };
  } catch (err) {
    console.error('[CriticalIncidentService] Release error:', err.message);
    return { success: false, statusCode: 500, error: 'Internal error executing honeypot release.' };
  }
}

/**
 * Manual account block performed by an authorized Client Admin or Security Analyst.
 *
 * @param {object} params
 * @param {string} params.incidentId - Incident UUID
 * @param {string} params.userId - Authenticated user UUID
 * @param {string} params.userRole - 'ADMIN' | 'ANALYST'
 * @param {string} params.clientId - Client UUID
 * @param {string} params.reason - Justification for blocking
 * @param {number} [params.durationHours=24] - Block duration
 * @param {boolean} [params.isPermanent=false] - Permanent flag
 * @returns {Promise<object>} Result
 */
async function manualBlockAccount({
  incidentId,
  userId,
  userRole,
  clientId,
  reason,
  durationHours = 24,
  isPermanent = false,
}) {
  await ensureCriticalIncidentSchema();

  if (userRole !== 'ADMIN' && userRole !== 'ANALYST') {
    return {
      success: false,
      statusCode: 403,
      error: 'Only authorized Client Administrators or Security Analysts may block user accounts.',
    };
  }

  if (!reason || reason.trim().length === 0) {
    return {
      success: false,
      statusCode: 400,
      error: 'A justification/reason is required to block an account.',
    };
  }

  try {
    // 1. Fetch or resolve incident record (supports persisted UUID, business incident_id, and synthetic security_events)
    const incident = await resolveAndPersistIncident({ incidentIdOrRef: incidentId, clientId });

    if (!incident) {
      return { success: false, statusCode: 404, error: 'Incident not found or unauthorized.' };
    }

    let externalUserId = incident.external_user_id || incident.target_user;

    // If externalUserId is an internal UUID, resolve actual user identifier (email) from security_events
    if (externalUserId && externalUserId.length === 36 && externalUserId.includes('-')) {
      try {
        const evMetaRes = await query(
          `SELECT metadata FROM security_events
           WHERE (user_id = $1 OR id::text = $1) AND client_id = $2
             AND (metadata->'actor'->>'email' IS NOT NULL OR metadata->>'account_identifier' IS NOT NULL)
           LIMIT 1`,
          [externalUserId, clientId]
        );
        if (evMetaRes.rows.length > 0) {
          const resolvedEmail = evMetaRes.rows[0].metadata?.actor?.email || evMetaRes.rows[0].metadata?.account_identifier;
          if (resolvedEmail && resolvedEmail.trim()) {
            externalUserId = resolvedEmail.trim();
          }
        }
      } catch (metaErr) {
        // Fallback to existing externalUserId
      }
    }

    if (!externalUserId) {
      return { success: false, statusCode: 400, error: 'Incident does not contain a valid target user account.' };
    }

    // Account-level idempotency: If account is already actively blocked, prevent duplicate blocking
    const activeBlockCheck = await dbQuery(
      `SELECT id FROM blocked_entities
       WHERE client_id = $1 AND website_id = $2 AND target_type = 'ACCOUNT' AND LOWER(target_value) = LOWER($3) AND is_active = TRUE LIMIT 1`,
      [clientId, incident.website_id, externalUserId]
    );

    if (activeBlockCheck.rows.length > 0) {
      // Synchronize incident record without issuing unnecessary redundant block command to ERP
      await dbQuery(
        `UPDATE incidents
         SET status = 'MANUALLY_BLOCKED',
             response_type = 'MANUAL',
             response_status = 'SUCCESS',
             admin_decision = 'MANUAL_BLOCK',
             updated_at = NOW()
         WHERE id = $1`,
        [incident.id]
      );

      return {
        success: true,
        statusCode: 200,
        alreadyBlocked: true,
        message: `Account ${externalUserId} is already confirmed BLOCKED in ERP. Incident state updated.`,
      };
    }

    // Calculate expiration
    const expiresAt = isPermanent ? null : new Date(Date.now() + Number(durationHours) * 3600 * 1000);

    // 2. Dispatch BLOCK_USER request to ERP
    const erpResult = await erpResponseService.dispatchErpAccountAction({
      clientId,
      websiteId: incident.website_id,
      action: 'BLOCK_USER',
      externalUserId,
      reason: reason.trim(),
      severity: 'CRITICAL',
      expiresAt,
      incidentRef: incident.incident_id,
      responseType: 'MANUAL',
      initiatedBy: userId,
      incidentId: incident.id,
    });

    if (!erpResult.success) {
      if (erpResult.isTimeout || erpResult.outcome === 'UNKNOWN') {
        // ERP timed out or status is unknown.
        // DO NOT prematurely mark as BLOCK_FAILED.
        // Keep incident open in active status with response_status = 'PENDING_VERIFICATION'.
        await dbQuery(
          `UPDATE incidents
           SET response_type = 'MANUAL',
               response_status = 'PENDING_VERIFICATION',
               erp_response = $1,
               updated_at = NOW()
           WHERE id = $2`,
          [
            JSON.stringify({
              outcome: 'UNKNOWN',
              error: erpResult.error,
              response_id: erpResult.responseId,
              pendingVerification: true,
              timedOutAt: new Date().toISOString(),
            }),
            incident.id,
          ]
        );

        const timeoutSec = Math.max(1, Math.round(parseInt(process.env.SOC_ERP_TIMEOUT_MS || process.env.ERP_TIMEOUT_MS || '35000', 10) / 1000));
        return {
          success: false,
          statusCode: 504,
          outcome: 'UNKNOWN',
          responseId: erpResult.responseId,
          error: `ERP request timed out (${timeoutSec}s). Account block status is UNKNOWN and pending verification. The incident remains open for investigation.`,
          response: erpResult,
        };
      }

      // Explicit ERP refusal or failure (e.g. 404 User Not Found or 400 Bad Request)
      await dbQuery(
        `UPDATE incidents
         SET status = 'BLOCK_FAILED',
             response_type = 'MANUAL',
             response_status = 'FAILED',
             erp_response = $1,
             updated_at = NOW()
         WHERE id = $2`,
        [JSON.stringify(erpResult.erpData || { error: erpResult.error }), incident.id]
      );

      return {
        success: false,
        statusCode: erpResult.statusCode || 502,
        error: `ERP response API refused or failed: ${erpResult.error || 'Unknown error'}`,
        response: erpResult,
      };
    }

    // 3. ERP confirmed: Cancel active countdown timer if pending
    if (activeTimers.has(incident.id)) {
      clearTimeout(activeTimers.get(incident.id));
      activeTimers.delete(incident.id);
    }

    // Update incident status
    await dbQuery(
      `UPDATE incidents
       SET status = 'MANUALLY_BLOCKED',
           response_type = 'MANUAL',
           response_status = 'SUCCESS',
           admin_decision = 'MANUAL_BLOCK',
           erp_response = $1,
           updated_at = NOW()
       WHERE id = $2`,
      [JSON.stringify(erpResult.erpData || erpResult), incident.id]
    );

    // Register or update blocked_entities
    await dbQuery(
      `INSERT INTO blocked_entities (
         client_id, website_id, target_type, target_value, reason, incident_ref,
         blocked_by, expires_at, is_active, sync_status, sync_response, last_synced_at
       ) VALUES ($1, $2, 'ACCOUNT', $3, $4, $5, $6, $7, TRUE, 'SYNCED', $8, NOW())`,
      [
        clientId,
        incident.website_id,
        externalUserId,
        reason.trim(),
        incident.incident_id,
        userId,
        expiresAt,
        JSON.stringify(erpResult.erpData || erpResult),
      ]
    );

    // Fetch user and website details for notification
    const userRes = await dbQuery(`SELECT name, email FROM users WHERE id = $1`, [userId]);
    const adminUser = userRes.rows ? userRes.rows[0] : null;

    const webRes = await dbQuery(`SELECT name FROM websites WHERE website_id = $1 AND client_id = $2`, [incident.website_id, clientId]);
    const websiteName = (webRes.rows && webRes.rows[0]?.name) || incident.website_id;

    if (adminUser?.email) {
      emailService.sendAccountBlockedEmail({
        to: adminUser.email,
        userName: adminUser.name,
        incidentId: incident.incident_id,
        websiteName,
        externalUserId,
        actionType: 'MANUAL',
        reason: reason.trim(),
        timestamp: new Date().toISOString(),
      }).catch((e) => console.warn('[Email] Manual block notification error:', e.message));
    }

    broadcastResponseAction(clientId, {
      action: 'MANUAL_BLOCK',
      incident_id: incident.id,
      website_id: incident.website_id,
      target_user: externalUserId,
      sync_status: 'SYNCED',
    });

    await logEvent(userId, 'MANUAL_BLOCK_EXECUTED', null, {
      incident_id: incident.id,
      incident_ref: incident.incident_id,
      target_account: externalUserId,
      reason: reason.trim(),
      response_id: erpResult.responseId,
    });

    return {
      success: true,
      statusCode: 200,
      message: `Account ${externalUserId} successfully blocked and confirmed by ERP.`,
      response: erpResult,
    };
  } catch (err) {
    console.error('[CriticalIncidentService] Manual block error:', {
      message: err.message,
      code: err.code,
      detail: err.detail,
      stack: err.stack,
      incidentId,
      clientId,
    });
    return {
      success: false,
      statusCode: 500,
      error: `Internal error executing manual block: ${err.message || 'Unknown error'}`,
      details: {
        code: err.code || null,
        message: err.message || null,
      },
    };
  }
}

/**
 * Manual account unblock performed by an authorized Client Admin or Security Analyst.
 *
 * @param {object} params
 * @param {string} params.incidentId - Incident UUID
 * @param {string} params.userId - Authenticated user UUID
 * @param {string} params.userRole - 'ADMIN' | 'ANALYST'
 * @param {string} params.clientId - Client UUID
 * @param {string} params.reason - Unblock reason
 * @returns {Promise<object>} Result
 */
async function manualUnblockAccount({ incidentId, userId, userRole, clientId, reason }) {
  await ensureCriticalIncidentSchema();

  if (userRole !== 'ADMIN' && userRole !== 'ANALYST') {
    return {
      success: false,
      statusCode: 403,
      error: 'Only authorized Client Administrators or Security Analysts may unblock user accounts.',
    };
  }

  if (!reason || reason.trim().length === 0) {
    return {
      success: false,
      statusCode: 400,
      error: 'A justification/reason is required to unblock an account.',
    };
  }

  try {
    // 1. Fetch or resolve incident record
    const incident = await resolveAndPersistIncident({ incidentIdOrRef: incidentId, clientId });

    if (!incident) {
      return { success: false, statusCode: 404, error: 'Incident not found or unauthorized.' };
    }

    let externalUserId = incident.external_user_id || incident.target_user;

    if (externalUserId && externalUserId.length === 36 && externalUserId.includes('-')) {
      try {
        const evMetaRes = await dbQuery(
          `SELECT metadata FROM security_events
           WHERE (user_id = $1 OR id::text = $1) AND client_id = $2
             AND (metadata->'actor'->>'email' IS NOT NULL OR metadata->>'account_identifier' IS NOT NULL)
           LIMIT 1`,
          [externalUserId, clientId]
        );
        if (evMetaRes.rows && evMetaRes.rows.length > 0) {
          const resolvedEmail = evMetaRes.rows[0].metadata?.actor?.email || evMetaRes.rows[0].metadata?.account_identifier;
          if (resolvedEmail && resolvedEmail.trim()) {
            externalUserId = resolvedEmail.trim();
          }
        }
      } catch (metaErr) {
        // Fallback to existing externalUserId
      }
    }

    // 1. Dispatch UNBLOCK_USER request to ERP
    const erpResult = await erpResponseService.dispatchErpAccountAction({
      clientId,
      websiteId: incident.website_id,
      action: 'UNBLOCK_USER',
      externalUserId,
      reason: reason.trim(),
      severity: 'CRITICAL',
      expiresAt: null,
      incidentRef: incident.incident_id,
      responseType: 'MANUAL',
      initiatedBy: userId,
      incidentId: incident.id,
    });

    if (!erpResult.success) {
      if (erpResult.isTimeout || erpResult.outcome === 'UNKNOWN') {
        await dbQuery(
          `UPDATE incidents
           SET response_status = 'PENDING_VERIFICATION',
               erp_response = $1,
               updated_at = NOW()
           WHERE id = $2`,
          [
            JSON.stringify({
              outcome: 'UNKNOWN',
              action: 'UNBLOCK_USER',
              error: erpResult.error,
              response_id: erpResult.responseId,
              pendingVerification: true,
              timedOutAt: new Date().toISOString(),
            }),
            incident.id,
          ]
        );

        const timeoutSec = Math.max(1, Math.round(parseInt(process.env.SOC_ERP_TIMEOUT_MS || process.env.ERP_TIMEOUT_MS || '35000', 10) / 1000));
        return {
          success: false,
          statusCode: 504,
          outcome: 'UNKNOWN',
          responseId: erpResult.responseId,
          error: `ERP request timed out (${timeoutSec}s). Account unblock status is UNKNOWN and pending verification.`,
          response: erpResult,
        };
      }

      await dbQuery(
        `UPDATE incidents
         SET erp_response = $1,
             updated_at = NOW()
         WHERE id = $2`,
        [JSON.stringify(erpResult.erpData || { error: erpResult.error }), incident.id]
      );

      return {
        success: false,
        statusCode: erpResult.statusCode || 502,
        error: `ERP response API refused or failed: ${erpResult.error || 'Unknown error'}`,
        response: erpResult,
      };
    }

    // 2. ERP confirmed unblock: Deactivate in blocked_entities (mark account ACTIVE)
    await dbQuery(
      `UPDATE blocked_entities
       SET is_active = FALSE,
           unblocked_by = $1,
           unblocked_at = NOW(),
           unblock_reason = $2,
           sync_status = 'REVOKED',
           updated_at = NOW()
       WHERE client_id = $3
         AND target_type = 'ACCOUNT'
         AND LOWER(target_value) = LOWER($4)
         AND is_active = TRUE`,
      [userId, reason.trim(), clientId, externalUserId]
    );

    await dbQuery(
      `UPDATE incidents
       SET status = CASE
             WHEN status IN ('MANUALLY_BLOCKED', 'AUTO_BLOCKED', 'BLOCKED') THEN 'INVESTIGATING'
             ELSE status
           END,
           response_status = 'UNBLOCKED',
           response_type = 'MANUAL',
           admin_decision = 'MANUAL_UNBLOCK',
           resolution_notes = COALESCE(resolution_notes, '') || E'\n[Account Unblocked by Admin]: ' || $1,
           updated_at = NOW()
       WHERE id = $2`,
      [`Account unblocked: ${reason.trim()}`, incident.id]
    );

    const userRes = await dbQuery(`SELECT name, email FROM users WHERE id = $1`, [userId]);
    const adminUser = userRes.rows ? userRes.rows[0] : null;

    const webRes = await dbQuery(`SELECT name FROM websites WHERE website_id = $1 AND client_id = $2`, [incident.website_id, clientId]);
    const websiteName = (webRes.rows && webRes.rows[0]?.name) || incident.website_id;

    if (adminUser?.email) {
      emailService.sendAccountUnblockedEmail({
        to: adminUser.email,
        userName: adminUser.name,
        incidentId: incident.incident_id,
        websiteName,
        externalUserId,
        unblockedBy: adminUser.name,
        reason: reason.trim(),
        timestamp: new Date().toISOString(),
      }).catch((e) => console.warn('[Email] Unblock notification error:', e.message));
    }

    broadcastResponseAction(clientId, {
      action: 'UNBLOCK',
      incident_id: incident.id,
      website_id: incident.website_id,
      target_user: externalUserId,
      sync_status: 'REVOKED',
    });

    await logEvent(userId, 'ACCOUNT_UNBLOCKED', null, {
      incident_id: incident.id,
      incident_ref: incident.incident_id,
      target_account: externalUserId,
      reason: reason.trim(),
      response_id: erpResult.responseId,
    });

    return {
      success: true,
      statusCode: 200,
      message: `Account ${externalUserId} successfully unblocked and confirmed by ERP.`,
      response: erpResult,
    };
  } catch (err) {
    console.error('[CriticalIncidentService] Unblock error:', err.message);
    return { success: false, statusCode: 500, error: 'Internal error executing unblock.' };
  }
}

/**
 * Recovers and handles any pending incidents that passed their deadline while
 * the server was offline, asleep, or restarting.
 */
async function recoverOverduePendingIncidents() {
  await ensureCriticalIncidentSchema();
  try {
    // 1. Check for incidents whose deadline already passed
    const overdueRes = await dbQuery(
      `SELECT id, incident_id, acknowledgement_deadline
       FROM incidents
       WHERE status = 'PENDING_ACKNOWLEDGEMENT'
         AND acknowledgement_deadline <= NOW()
       ORDER BY acknowledgement_deadline ASC
       LIMIT 50`
    );

    if (overdueRes.rows) {
      for (const row of overdueRes.rows) {
        console.log(`[CriticalIncidentService:Recovery] ⚠ Overdue incident found from downtime: ${row.incident_id}. Triggering Honeypot diversion...`);
        await handleAcknowledgementTimeout(row.id);
      }
    }

    // 2. Check for active pending incidents whose deadline is still in the future
    const pendingRes = await dbQuery(
      `SELECT id, incident_id, acknowledgement_deadline
       FROM incidents
       WHERE status = 'PENDING_ACKNOWLEDGEMENT'
         AND acknowledgement_deadline > NOW()`
    );

    if (pendingRes.rows) {
      for (const row of pendingRes.rows) {
        if (!activeTimers.has(row.id)) {
          console.log(`[CriticalIncidentService:Recovery] Rescheduling in-memory timer for pending incident ${row.incident_id}`);
          scheduleAcknowledgementTimeout(row.id, row.acknowledgement_deadline);
        }
      }
    }
  } catch (err) {
    console.warn('[CriticalIncidentService] Recovery check notice:', err.message);
  }
}

let workerInterval = null;

/**
 * Initialize persistent background scheduler and recovery worker for 60-second Honeypot response policy.
 * Runs on server start.
 */
function initCriticalIncidentWorker() {
  if (workerInterval) return;

  // Run initial recovery sweep on startup
  recoverOverduePendingIncidents();

  // Run periodic sweep every 10 seconds to ensure deadlines are never missed
  workerInterval = setInterval(() => {
    recoverOverduePendingIncidents();
  }, 10000);
  if (workerInterval.unref) workerInterval.unref();

  console.log('[CriticalIncidentService] 🚀 Critical Incident 60-Second Honeypot Response Worker initialized (10s sweep active).');
}

/**
 * Fetch Critical Incident statistics for tenant dashboard.
 */
async function getCriticalIncidentStats(clientId) {
  await ensureCriticalIncidentSchema();
  try {
    const statsRes = await dbQuery(
      `SELECT
         COUNT(*) FILTER (WHERE severity = 'CRITICAL') AS total_critical,
         COUNT(*) FILTER (WHERE status = 'PENDING_ACKNOWLEDGEMENT') AS pending_acknowledgement,
         COUNT(*) FILTER (WHERE status = 'ACKNOWLEDGED') AS acknowledged_count,
         COUNT(*) FILTER (WHERE status = 'DIVERTED_TO_HONEYPOT') AS diverted_count,
         COUNT(*) FILTER (WHERE status = 'DIVERSION_FAILED' OR status = 'BLOCK_FAILED' OR response_status = 'FAILED') AS failed_response_count,
         COUNT(*) FILTER (WHERE status = 'MANUALLY_BLOCKED') AS manual_blocked_count,
         COUNT(*) FILTER (WHERE status = 'AUTO_BLOCKED') AS auto_blocked_count
       FROM incidents
       WHERE client_id = $1`,
      [clientId]
    );

    const row = (statsRes.rows && statsRes.rows[0]) || {};
    return {
      totalCritical: parseInt(row.total_critical || '0', 10),
      pendingAcknowledgement: parseInt(row.pending_acknowledgement || '0', 10),
      acknowledgedCount: parseInt(row.acknowledged_count || '0', 10),
      divertedCount: parseInt(row.diverted_count || '0', 10),
      failedResponseCount: parseInt(row.failed_response_count || '0', 10),
      failedDiversionCount: parseInt(row.failed_response_count || '0', 10),
      manualBlockedCount: parseInt(row.manual_blocked_count || '0', 10),
      autoBlockedCount: parseInt(row.auto_blocked_count || '0', 10),
    };
  } catch (err) {
    console.warn('[CriticalIncidentService] Stats query notice:', err.message);
    return {
      totalCritical: 0,
      pendingAcknowledgement: 0,
      acknowledgedCount: 0,
      divertedCount: 0,
      failedDiversionCount: 0,
      manualBlockedCount: 0,
      autoBlockedCount: 0,
    };
  }
}

function stopCriticalIncidentWorker() {
  if (workerInterval) {
    clearInterval(workerInterval);
    workerInterval = null;
  }
}

function isWorkerActive() {
  return workerInterval !== null;
}

module.exports = {
  ensureCriticalIncidentSchema,
  resolveAndPersistIncident,
  processCriticalIncidentCreation,
  acknowledgeCriticalIncident,
  handleAcknowledgementTimeout,
  manualBlockAccount,
  manualUnblockAccount,
  manualRedirectToHoneypot,
  releaseHoneypotAccount,
  initCriticalIncidentWorker,
  stopCriticalIncidentWorker,
  isWorkerActive,
  recoverOverduePendingIncidents,
  getCriticalIncidentStats,
  setQueryFn,
  isEligibleTamperingEvent,
  isDetectionOnlyEvent,
  isConditionalEvent,
  activeTimers,
  ACKNOWLEDGEMENT_WINDOW_MS,
};
