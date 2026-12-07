'use strict';
/**
 * erpResponseService.js
 *
 * Dedicated client service for communicating with protected website's
 * response API (College ERP or other registered applications).
 *
 * Contract:
 * - Block User:   POST /api/soc/response/block-user
 * - Unblock User: POST /api/soc/response/unblock-user
 *
 * Headers:
 * - Content-Type: application/json
 * - X-SOC-Timestamp: <Unix epoch seconds string, e.g. "1764402600">
 * - X-SOC-Signature: <HMAC-SHA256 hex signature>
 *
 * Signature Contract:
 * canonical_message = timestamp + "." + exact_raw_request_body
 * signature = HMAC-SHA256(response_secret, canonical_message).hex()
 *
 * Uses the exact raw JSON body bytes and exact timestamp string for signing and sending.
 */
const crypto = require('crypto');
const { query } = require('../db/pool');

/**
 * Dispatch an account response action to the protected website's response API.
 *
 * @param {object} params
 * @param {string} params.clientId - Client UUID
 * @param {string} params.websiteId - Website identifier (e.g. 'WEB-001')
 * @param {'BLOCK_USER'|'UNBLOCK_USER'} params.action - Response action
 * @param {string} params.externalUserId - External ERP account identifier (e.g. 'STU-101')
 * @param {string} params.reason - Justification for the action
 * @param {string} [params.severity='CRITICAL'] - Severity level
 * @param {Date|string|null} [params.expiresAt=null] - Block expiration timestamp
 * @param {string} [params.incidentRef=null] - Incident reference code
 * @param {string} [params.responseId=null] - Pre-generated unique response ID for idempotency
 * @param {string} [params.responseType='AUTOMATIC'] - 'AUTOMATIC' | 'MANUAL'
 * @param {string} [params.initiatedBy=null] - User UUID who initiated (null for automatic)
 * @param {string} [params.incidentId=null] - Incidents table UUID
 * @returns {Promise<object>} Result containing success, statusCode, erpData, and error
 */
async function dispatchErpAccountAction({
  clientId,
  websiteId,
  action,
  externalUserId,
  reason,
  severity = 'CRITICAL',
  expiresAt = null,
  incidentRef = null,
  responseId = null,
  responseType = 'AUTOMATIC',
  initiatedBy = null,
  incidentId = null,
}) {
  const isBlock = action === 'BLOCK_USER';
  const resolvedResponseId = responseId || `RESP-${Date.now()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  
  // Standardized Unix epoch seconds string for contract compliance
  const timestampSeconds = Math.floor(Date.now() / 1000).toString();
  const timestampIso = new Date(Number(timestampSeconds) * 1000).toISOString();

  // 1. Fetch website connection details and response secret
  let website = null;
  try {
    const webRes = await query(
      `SELECT id, website_id, name, website_name, website_url, response_url, response_secret, status
       FROM websites
       WHERE client_id = $1 AND (website_id = $2 OR id::text = $2)
       LIMIT 1`,
      [clientId, websiteId]
    );
    if (webRes.rows.length > 0) {
      website = webRes.rows[0];
    }
  } catch (err) {
    console.warn('[ErpResponseService] Website query error:', err.message);
  }

  // 2. Resolve target URL and dedicated response secret
  const configuredUrl = website?.response_url || process.env.SOC_ERP_RESPONSE_URL || process.env.ERP_RESPONSE_URL || website?.website_url;
  const dedicatedSecret = (website?.response_secret || process.env.SOC_ERP_RESPONSE_SECRET || process.env.ERP_RESPONSE_SECRET || '').trim();

  // Security enforcement: Fail securely if no dedicated response secret is configured
  if (!dedicatedSecret) {
    const secretFailureMsg = `ERP response integration secret is not configured for website ${websiteId}. Requests will not be dispatched unsigned or with fallback secrets. Please configure website.response_secret or SOC_ERP_RESPONSE_SECRET environment variable.`;
    console.error(`[ErpResponseService] ❌ Security check failed: ${secretFailureMsg}`);

    const failureResult = {
      success: false,
      responseId: resolvedResponseId,
      action,
      websiteId,
      externalUserId,
      statusCode: 0,
      error: secretFailureMsg,
      erpData: null,
      timestamp: timestampIso,
    };

    if (incidentId) {
      await recordResponseAuditLog({
        responseId: resolvedResponseId,
        incidentId,
        clientId,
        websiteId,
        externalUserId,
        action,
        responseType,
        initiatedBy,
        reason,
        severity,
        issuedAt: timestampIso,
        expiresAt,
        status: 'FAILED',
        statusCode: 0,
        erpData: null,
        errorDetails: secretFailureMsg,
      });
    }

    return failureResult;
  }

  // If no base URL is configured, record failure and return
  if (!configuredUrl || !configuredUrl.startsWith('http')) {
    const failureResult = {
      success: false,
      responseId: resolvedResponseId,
      action,
      websiteId,
      externalUserId,
      statusCode: 0,
      error: `ERP response URL is not configured for website ${websiteId}. Please set website response_url or SOC_ERP_RESPONSE_URL environment variable.`,
      erpData: null,
      timestamp: timestampIso,
    };

    if (incidentId) {
      await recordResponseAuditLog({
        responseId: resolvedResponseId,
        incidentId,
        clientId,
        websiteId,
        externalUserId,
        action,
        responseType,
        initiatedBy,
        reason,
        severity,
        issuedAt: timestampIso,
        expiresAt,
        status: 'FAILED',
        statusCode: 0,
        erpData: null,
        errorDetails: failureResult.error,
      });
    }

    return failureResult;
  }

  const endpointPath = isBlock ? '/api/soc/response/block-user' : '/api/soc/response/unblock-user';

  // 3. Build exact JSON body
  const payload = {
    response_id: resolvedResponseId,
    action: isBlock ? 'BLOCK_USER' : 'UNBLOCK_USER',
    website_id: website?.website_id || websiteId,
    external_user_id: externalUserId,
    reason: reason || (isBlock ? 'Manual administrative account block authorized' : 'Administrative account unblock authorized'),
    severity: severity || 'CRITICAL',
    issued_at: timestampIso,
    expires_at: expiresAt ? new Date(expiresAt).toISOString() : null,
  };

  const exactRawBody = JSON.stringify(payload);

  // 4. Compute cryptographic HMAC-SHA256 signature using standardized Unix epoch seconds
  const canonicalMessage = `${timestampSeconds}.${exactRawBody}`;
  const signature = crypto
    .createHmac('sha256', dedicatedSecret)
    .update(canonicalMessage)
    .digest('hex');

  const cleanBaseUrl = configuredUrl.replace(/\/+$/, '');
  const fullTargetUrl = `${cleanBaseUrl}${endpointPath}`;

  // Configurable timeout (defaults to 35s to comfortably handle Render staging cold-start latency)
  const erpTimeoutMs = parseInt(
    process.env.SOC_ERP_TIMEOUT_MS || process.env.ERP_TIMEOUT_MS || '35000',
    10
  );

  // 5. Send signed HTTP POST with configurable timeout and safe idempotency handling
  let lastError = null;
  let finalStatus = 'FAILED';
  let httpStatusCode = 0;
  let erpResponseData = null;
  let attempts = 0;
  let isTimeout = false;
  let outcome = 'REJECTED';

  for (let attempt = 1; attempt <= 2; attempt++) {
    attempts = attempt;
    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), erpTimeoutMs);

    try {
      console.log(`[ErpResponseService] 📡 Dispatching ${action} to ERP: ${fullTargetUrl} (Attempt ${attempt}, ID: ${resolvedResponseId}, Timeout: ${erpTimeoutMs}ms)`);

      const res = await fetch(fullTargetUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-SOC-Timestamp': timestampSeconds,
          'X-SOC-Signature': signature,
        },
        body: exactRawBody,
        signal: controller.signal,
      });

      clearTimeout(timeoutTimer);
      httpStatusCode = res.status;

      try {
        erpResponseData = await res.json();
      } catch {
        erpResponseData = null;
      }

      // Check ERP acknowledgement
      if (res.ok && erpResponseData?.success !== false) {
        console.log(`[ErpResponseService] ✅ ERP confirmed ${action} for ${externalUserId} (HTTP ${res.status})`);
        finalStatus = 'SUCCESS';
        outcome = 'CONFIRMED';
        lastError = null;
        break;
      } else {
        lastError = erpResponseData?.error || erpResponseData?.message || `ERP returned HTTP status ${res.status}`;
        console.warn(`[ErpResponseService] ⚠ ERP rejected ${action} (HTTP ${res.status}): ${lastError}`);
        // If 4xx client rejection, do not retry
        if (res.status >= 400 && res.status < 500) {
          finalStatus = 'FAILED';
          outcome = 'REJECTED';
          break;
        }
      }
    } catch (fetchErr) {
      clearTimeout(timeoutTimer);
      if (fetchErr.name === 'AbortError') {
        isTimeout = true;
        finalStatus = 'UNKNOWN';
        outcome = 'UNKNOWN';
        const timeoutSeconds = Math.max(1, Math.round(erpTimeoutMs / 1000));
        lastError = `Connection timed out (${timeoutSeconds}s)`;
        console.warn(`[ErpResponseService] ⚠ Attempt ${attempt} timed out after ${erpTimeoutMs}ms (${timeoutSeconds}s). Status is UNKNOWN.`);
        // Idempotency protection: DO NOT automatically retry a timed-out POST without verifying outcome
        break;
      } else {
        lastError = fetchErr.message;
        console.warn(`[ErpResponseService] ⚠ Attempt ${attempt} network error: ${lastError}`);
      }
    }

    if (attempt === 1 && !isTimeout) {
      // Pause 1.5s before retry only on network disconnect (non-timeout) or 5xx gateway error
      await new Promise((r) => setTimeout(r, 1500));
    }
  }

  const isSuccess = finalStatus === 'SUCCESS';

  // 6. Record in incident_responses audit trail
  if (incidentId) {
    await recordResponseAuditLog({
      responseId: resolvedResponseId,
      incidentId,
      clientId,
      websiteId,
      externalUserId,
      action,
      responseType,
      initiatedBy,
      reason,
      severity,
      issuedAt: timestampIso,
      expiresAt,
      status: isSuccess ? 'SUCCESS' : (isTimeout ? 'UNKNOWN' : 'FAILED'),
      statusCode: httpStatusCode,
      erpData: erpResponseData,
      errorDetails: isSuccess ? null : (isTimeout ? `${lastError} - ERP response pending verification` : lastError),
      attemptCount: attempts,
    });
  }

  return {
    success: isSuccess,
    isTimeout,
    outcome,
    responseId: resolvedResponseId,
    action,
    websiteId,
    externalUserId,
    statusCode: httpStatusCode || (isTimeout ? 504 : 0),
    erpData: erpResponseData,
    error: isSuccess ? null : lastError,
    timestamp: timestampIso,
    attempts,
  };
}

/**
 * Dispatch a session Honeypot diversion to the protected website's response API.
 * Endpoint: POST /api/soc/response/divert-honeypot
 */
async function dispatchErpHoneypotDiversion({
  clientId,
  websiteId,
  externalUserId,
  sessionId,
  incidentRef = null,
  incidentId = null,
  reason = 'Critical security tampering timeout diversion',
  severity = 'CRITICAL',
  expiresAt = null,
  responseId = null,
  responseType = 'AUTOMATIC',
  initiatedBy = null,
}) {
  const resolvedResponseId = responseId || `RESP-${Date.now()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  const timestampSeconds = Math.floor(Date.now() / 1000).toString();
  const timestampIso = new Date(Number(timestampSeconds) * 1000).toISOString();

  // 1. Fetch website connection details
  let website = null;
  try {
    const webRes = await query(
      `SELECT id, website_id, name, website_name, website_url, response_url, response_secret, status
       FROM websites
       WHERE client_id = $1 AND (website_id = $2 OR id::text = $2)
       LIMIT 1`,
      [clientId, websiteId]
    );
    if (webRes.rows.length > 0) {
      website = webRes.rows[0];
    }
  } catch (err) {
    console.warn('[ErpResponseService] Website query error:', err.message);
  }

  // 2. Resolve target URL and dedicated response secret
  const configuredUrl = website?.response_url || process.env.SOC_ERP_RESPONSE_URL || process.env.ERP_RESPONSE_URL || website?.website_url;
  const dedicatedSecret = (website?.response_secret || process.env.SOC_ERP_RESPONSE_SECRET || process.env.ERP_RESPONSE_SECRET || '').trim();

  if (!dedicatedSecret) {
    const secretFailureMsg = `ERP response integration secret is not configured for website ${websiteId}. Diversion cannot be dispatched unsigned.`;
    console.error(`[ErpResponseService] ❌ Security check failed: ${secretFailureMsg}`);
    return {
      success: false,
      responseId: resolvedResponseId,
      action: 'DIVERT_HONEYPOT',
      websiteId,
      externalUserId,
      sessionId,
      statusCode: 0,
      error: secretFailureMsg,
      erpData: null,
      timestamp: timestampIso,
    };
  }

  if (!configuredUrl || !configuredUrl.startsWith('http')) {
    const failureMsg = `ERP response URL is not configured for website ${websiteId}.`;
    return {
      success: false,
      responseId: resolvedResponseId,
      action: 'DIVERT_HONEYPOT',
      websiteId,
      externalUserId,
      sessionId,
      statusCode: 0,
      error: failureMsg,
      erpData: null,
      timestamp: timestampIso,
    };
  }

  // Exact session validation: Honeypot diversion must be scoped strictly to the suspicious session
  if (!sessionId) {
    const sessionFailureMsg = `EXACT_SESSION diversion required for ${websiteId}: sessionId must be provided. Account-wide or future session diversion is strictly prohibited.`;
    console.error(`[ErpResponseService] ❌ Validation failed: ${sessionFailureMsg}`);
    return {
      success: false,
      responseId: resolvedResponseId,
      action: 'DIVERT_HONEYPOT',
      websiteId,
      externalUserId,
      sessionId: null,
      statusCode: 400,
      error: sessionFailureMsg,
      erpData: null,
      timestamp: timestampIso,
    };
  }

  const endpointPath = '/api/soc/response/divert-honeypot';
  const cleanBaseUrl = configuredUrl.replace(/\/+$/, '');
  const fullTargetUrl = `${cleanBaseUrl}${endpointPath}`;

  // 3. Build exact JSON body matching ERP DTO (strictly scoped to EXACT_SESSION)
  const payload = {
    response_id: resolvedResponseId,
    action: 'DIVERT_HONEYPOT',
    diversion_scope: 'EXACT_SESSION',
    scope: 'EXACT_SESSION',
    website_id: website?.website_id || websiteId,
    external_user_id: externalUserId,
    session_id: sessionId,
    incident_id: incidentRef || incidentId || resolvedResponseId,
    reason: reason || 'Critical security tampering timeout diversion',
    severity: severity || 'CRITICAL',
    issued_at: timestampIso,
    expires_at: expiresAt ? new Date(expiresAt).toISOString() : null,
  };

  const exactRawBody = JSON.stringify(payload);

  // 4. Compute cryptographic HMAC-SHA256 signature
  const canonicalMessage = `${timestampSeconds}.${exactRawBody}`;
  const signature = crypto
    .createHmac('sha256', dedicatedSecret)
    .update(canonicalMessage)
    .digest('hex');

  const erpTimeoutMs = parseInt(
    process.env.SOC_ERP_TIMEOUT_MS || process.env.ERP_TIMEOUT_MS || '35000',
    10
  );

  let lastError = null;
  let finalStatus = 'FAILED';
  let httpStatusCode = 0;
  let erpResponseData = null;
  let attempts = 0;
  let isTimeout = false;

  for (let attempt = 1; attempt <= 2; attempt++) {
    attempts = attempt;
    const controller = new AbortController();
    const timeoutTimer = setTimeout(() => controller.abort(), erpTimeoutMs);

    try {
      console.log(`[ErpResponseService] 📡 Dispatching DIVERT_HONEYPOT to ERP: ${fullTargetUrl} (Session: ${sessionId}, ID: ${resolvedResponseId})`);

      const res = await fetch(fullTargetUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-SOC-Timestamp': timestampSeconds,
          'X-SOC-Signature': signature,
        },
        body: exactRawBody,
        signal: controller.signal,
      });

      clearTimeout(timeoutTimer);
      httpStatusCode = res.status;

      try {
        erpResponseData = await res.json();
      } catch {
        erpResponseData = null;
      }

      if (res.ok && erpResponseData?.success !== false) {
        console.log(`[ErpResponseService] ✅ ERP confirmed DIVERT_HONEYPOT for session ${sessionId} (HTTP ${res.status})`);
        finalStatus = 'SUCCESS';
        lastError = null;
        break;
      } else {
        lastError = erpResponseData?.error || erpResponseData?.message || `ERP returned HTTP status ${res.status}`;
        console.warn(`[ErpResponseService] ⚠ ERP rejected DIVERT_HONEYPOT (HTTP ${res.status}): ${lastError}`);
        if (res.status >= 400 && res.status < 500) {
          finalStatus = 'FAILED';
          break;
        }
      }
    } catch (fetchErr) {
      clearTimeout(timeoutTimer);
      if (fetchErr.name === 'AbortError') {
        isTimeout = true;
        finalStatus = 'UNKNOWN';
        const timeoutSeconds = Math.max(1, Math.round(erpTimeoutMs / 1000));
        lastError = `Connection timed out (${timeoutSeconds}s)`;
        console.warn(`[ErpResponseService] ⚠ Attempt ${attempt} timed out after ${erpTimeoutMs}ms (${timeoutSeconds}s).`);
        break;
      } else {
        lastError = fetchErr.message;
        console.warn(`[ErpResponseService] ⚠ Attempt ${attempt} network error: ${lastError}`);
      }
    }

    if (attempt === 1 && !isTimeout) {
      await new Promise((r) => setTimeout(r, 1500));
    }
  }

  const isSuccess = finalStatus === 'SUCCESS';

  if (incidentId) {
    await recordResponseAuditLog({
      responseId: resolvedResponseId,
      incidentId,
      clientId,
      websiteId,
      externalUserId,
      action: 'DIVERT_HONEYPOT',
      responseType,
      initiatedBy,
      reason,
      severity,
      issuedAt: timestampIso,
      expiresAt,
      status: isSuccess ? 'SUCCESS' : (isTimeout ? 'UNKNOWN' : 'FAILED'),
      statusCode: httpStatusCode,
      erpData: erpResponseData,
      errorDetails: isSuccess ? null : lastError,
      attemptCount: attempts,
    });
  }

  return {
    success: isSuccess,
    isTimeout,
    responseId: resolvedResponseId,
    action: 'DIVERT_HONEYPOT',
    websiteId,
    externalUserId,
    sessionId,
    statusCode: httpStatusCode || (isTimeout ? 504 : 0),
    erpData: erpResponseData,
    error: isSuccess ? null : lastError,
    timestamp: timestampIso,
    attempts,
  };
}

/**
 * Dispatch a session Honeypot release to the protected website's response API.
 * Endpoint: POST /api/soc/response/release-honeypot
 */
async function dispatchErpHoneypotRelease({
  clientId,
  websiteId,
  externalUserId,
  sessionId,
  incidentId = null,
  reason = 'Administrative session release authorized',
  responseId = null,
  initiatedBy = null,
}) {
  const resolvedResponseId = responseId || `RESP-${Date.now()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  const timestampSeconds = Math.floor(Date.now() / 1000).toString();
  const timestampIso = new Date(Number(timestampSeconds) * 1000).toISOString();

  // 1. Fetch website connection details
  let website = null;
  try {
    const webRes = await query(
      `SELECT id, website_id, name, website_name, website_url, response_url, response_secret, status
       FROM websites
       WHERE client_id = $1 AND (website_id = $2 OR id::text = $2)
       LIMIT 1`,
      [clientId, websiteId]
    );
    if (webRes.rows.length > 0) {
      website = webRes.rows[0];
    }
  } catch (err) {
    console.warn('[ErpResponseService] Website query error:', err.message);
  }

  const configuredUrl = website?.response_url || process.env.SOC_ERP_RESPONSE_URL || process.env.ERP_RESPONSE_URL || website?.website_url;
  const dedicatedSecret = (website?.response_secret || process.env.SOC_ERP_RESPONSE_SECRET || process.env.ERP_RESPONSE_SECRET || '').trim();

  if (!dedicatedSecret || !configuredUrl) {
    return {
      success: false,
      responseId: resolvedResponseId,
      action: 'RELEASE_HONEYPOT',
      websiteId,
      sessionId,
      error: 'Missing ERP response secret or URL configuration',
    };
  }

  // Exact session validation: Honeypot release must be scoped strictly to the exact diverted session
  if (!sessionId) {
    const sessionFailureMsg = `EXACT_SESSION release required for ${websiteId}: sessionId must be provided. Account-wide release is strictly prohibited.`;
    console.error(`[ErpResponseService] ❌ Validation failed: ${sessionFailureMsg}`);
    return {
      success: false,
      responseId: resolvedResponseId,
      action: 'RELEASE_HONEYPOT',
      websiteId,
      externalUserId,
      sessionId: null,
      statusCode: 400,
      error: sessionFailureMsg,
      erpData: null,
      timestamp: timestampIso,
    };
  }

  const endpointPath = '/api/soc/response/release-honeypot';
  const cleanBaseUrl = configuredUrl.replace(/\/+$/, '');
  const fullTargetUrl = `${cleanBaseUrl}${endpointPath}`;

  const payload = {
    response_id: resolvedResponseId,
    action: 'RELEASE_HONEYPOT',
    diversion_scope: 'EXACT_SESSION',
    scope: 'EXACT_SESSION',
    website_id: website?.website_id || websiteId,
    external_user_id: externalUserId || `SESSION:${sessionId}`,
    session_id: sessionId,
    reason,
    issued_at: timestampIso,
  };

  const exactRawBody = JSON.stringify(payload);
  const canonicalMessage = `${timestampSeconds}.${exactRawBody}`;
  const signature = crypto
    .createHmac('sha256', dedicatedSecret)
    .update(canonicalMessage)
    .digest('hex');

  const erpTimeoutMs = parseInt(
    process.env.SOC_ERP_TIMEOUT_MS || process.env.ERP_TIMEOUT_MS || '35000',
    10
  );

  let lastError = null;
  let isSuccess = false;
  let httpStatusCode = 0;
  let erpResponseData = null;

  try {
    console.log(`[ErpResponseService] 📡 Dispatching RELEASE_HONEYPOT to ERP: ${fullTargetUrl} (Session: ${sessionId})`);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), erpTimeoutMs);

    const res = await fetch(fullTargetUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-SOC-Timestamp': timestampSeconds,
        'X-SOC-Signature': signature,
      },
      body: exactRawBody,
      signal: controller.signal,
    });

    clearTimeout(timer);
    httpStatusCode = res.status;

    try {
      erpResponseData = await res.json();
    } catch {
      erpResponseData = null;
    }

    if (res.ok && erpResponseData?.success !== false) {
      console.log(`[ErpResponseService] ✅ ERP confirmed RELEASE_HONEYPOT for session ${sessionId}`);
      isSuccess = true;
    } else {
      lastError = erpResponseData?.error || erpResponseData?.message || `HTTP ${res.status}`;
    }
  } catch (err) {
    lastError = err.message;
  }

  if (incidentId) {
    await recordResponseAuditLog({
      responseId: resolvedResponseId,
      incidentId,
      clientId,
      websiteId,
      externalUserId: externalUserId || `SESSION:${sessionId}`,
      action: 'RELEASE_HONEYPOT',
      responseType: 'MANUAL',
      initiatedBy,
      reason,
      severity: 'LOW',
      issuedAt: timestampIso,
      expiresAt: null,
      status: isSuccess ? 'SUCCESS' : 'FAILED',
      statusCode: httpStatusCode,
      erpData: erpResponseData,
      errorDetails: isSuccess ? null : lastError,
    });
  }

  return {
    success: isSuccess,
    responseId: resolvedResponseId,
    action: 'RELEASE_HONEYPOT',
    websiteId,
    sessionId,
    statusCode: httpStatusCode,
    erpData: erpResponseData,
    error: isSuccess ? null : lastError,
  };
}

/**
 * Record an entry into the incident_responses database table.
 */
async function recordResponseAuditLog({
  responseId,
  incidentId,
  clientId,
  websiteId,
  externalUserId,
  action,
  responseType,
  initiatedBy,
  reason,
  severity,
  issuedAt,
  expiresAt,
  status,
  statusCode,
  erpData,
  errorDetails,
  attemptCount = 1,
}) {
  try {
    await query(
      `INSERT INTO incident_responses (
         response_id, incident_id, client_id, website_id, external_user_id,
         action, response_type, initiated_by, reason, severity,
         issued_at, expires_at, status, attempt_count, last_attempt_at,
         erp_status_code, erp_acknowledgement, error_details, created_at, updated_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW(), $15, $16, $17, NOW(), NOW())
       ON CONFLICT (response_id) DO UPDATE SET
         status = EXCLUDED.status,
         attempt_count = incident_responses.attempt_count + 1,
         last_attempt_at = NOW(),
         erp_status_code = EXCLUDED.erp_status_code,
         erp_acknowledgement = EXCLUDED.erp_acknowledgement,
         error_details = EXCLUDED.error_details,
         updated_at = NOW()`,
      [
        responseId,
        incidentId,
        clientId,
        websiteId,
        externalUserId,
        action,
        responseType,
        initiatedBy || null,
        reason,
        severity,
        issuedAt ? new Date(issuedAt) : new Date(),
        expiresAt ? new Date(expiresAt) : null,
        status,
        attemptCount,
        statusCode || null,
        erpData ? JSON.stringify(erpData) : null,
        errorDetails || null,
      ]
    );
  } catch (err) {
    console.warn('[ErpResponseService] Failed to record response audit:', err.message);
  }
}

/**
 * Authoritatively query ERP account status directly from the ERP response API.
 * Endpoint: POST /api/soc/response/verify-account (fallback to /api/soc/enforce/status)
 *
 * @param {object} params
 * @param {string} params.clientId - Tenant client UUID
 * @param {string} params.websiteId - Website identifier (e.g. 'WEB-003')
 * @param {string} params.externalUserId - External ERP account identifier (e.g. 'student1@college.edu')
 * @returns {Promise<object>} Result containing verified, exists, isBlocked, accountStatus, activeBlock, etc.
 */
async function verifyErpAccountStatus({ clientId, websiteId = 'WEB-003', externalUserId }) {
  if (!externalUserId) {
    return { verified: false, outcome: 'INVALID_REQUEST', error: 'externalUserId is required' };
  }

  const timestampSeconds = Math.floor(Date.now() / 1000).toString();
  const timestampIso = new Date(Number(timestampSeconds) * 1000).toISOString();

  // 1. Fetch website connection details and response secret
  let website = null;
  try {
    const webRes = await query(
      `SELECT id, website_id, name, website_name, website_url, response_url, response_secret, status
       FROM websites
       WHERE client_id = $1 AND (website_id = $2 OR id::text = $2)
       LIMIT 1`,
      [clientId, websiteId]
    );
    if (webRes.rows.length > 0) {
      website = webRes.rows[0];
    }
  } catch (err) {
    console.warn('[ErpResponseService] Website query error:', err.message);
  }

  const configuredUrl = website?.response_url || process.env.SOC_ERP_RESPONSE_URL || process.env.ERP_RESPONSE_URL || website?.website_url;
  const dedicatedSecret = (website?.response_secret || process.env.SOC_ERP_RESPONSE_SECRET || process.env.ERP_RESPONSE_SECRET || '').trim();

  if (!dedicatedSecret || !configuredUrl || !configuredUrl.startsWith('http')) {
    return {
      verified: false,
      outcome: 'SYNC_UNKNOWN',
      error: 'ERP connection or response secret not configured',
    };
  }

  const payload = {
    external_user_id: externalUserId,
    website_id: website?.website_id || websiteId,
    timestamp: timestampIso,
  };

  const exactRawBody = JSON.stringify(payload);
  const canonicalMessage = `${timestampSeconds}.${exactRawBody}`;
  const signature = crypto
    .createHmac('sha256', dedicatedSecret)
    .update(canonicalMessage)
    .digest('hex');

  const cleanBaseUrl = configuredUrl.replace(/\/+$/, '');
  const fullTargetUrl = `${cleanBaseUrl}/api/soc/response/verify-account`;

  const erpTimeoutMs = Math.min(15000, parseInt(process.env.SOC_ERP_TIMEOUT_MS || '15000', 10));

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), erpTimeoutMs);

    const res = await fetch(fullTargetUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-SOC-Timestamp': timestampSeconds,
        'X-SOC-Signature': signature,
      },
      body: exactRawBody,
      signal: controller.signal,
    });
    clearTimeout(timer);

    let data = null;
    try {
      data = await res.json();
    } catch {}

    if (res.ok && data) {
      return {
        verified: true,
        success: true,
        outcome: data.is_blocked ? 'BLOCKED' : 'ACTIVE',
        isBlocked: Boolean(data.is_blocked),
        accountStatus: data.account_status || (data.is_blocked ? 'SOC_BLOCKED' : 'ACTIVE'),
        exists: Boolean(data.exists),
        activeBlock: data.active_block || null,
        raw: data,
        statusCode: res.status,
      };
    }

    if (res.status === 404 && data?.status === 'NOT_FOUND') {
      return {
        verified: true,
        success: false,
        outcome: 'NOT_FOUND',
        isBlocked: false,
        exists: false,
        accountStatus: null,
        error: data.message || 'User not found in ERP',
        statusCode: 404,
      };
    }

    return {
      verified: false,
      outcome: 'SYNC_UNKNOWN',
      isBlocked: null,
      accountStatus: null,
      error: data?.message || data?.error || `HTTP ${res.status}`,
      statusCode: res.status,
    };
  } catch (err) {
    return {
      verified: false,
      outcome: 'SYNC_UNKNOWN',
      isBlocked: null,
      accountStatus: null,
      error: err.message,
      isTimeout: err.name === 'AbortError',
    };
  }
}

module.exports = {
  dispatchErpAccountAction,
  dispatchErpHoneypotDiversion,
  dispatchErpHoneypotRelease,
  recordResponseAuditLog,
  verifyErpAccountStatus,
};
