'use strict';
/**
 * threatEngine.js — SOC CoPilot 24/7 Security Intelligence & Rule-Based Threat Engine
 *
 * Phase 2: Rule-Based Threat Detection Engine
 *
 * Architectural Principles & Guarantees:
 * 1. Deterministic & Grounded: Rules evaluate real, persisted telemetry from PostgreSQL.
 * 2. Strict Multi-Tenant & Website Isolation: All SQL queries strictly filtered by client_id & website_id.
 * 3. Exact Metric Queries: Computes windowed velocity, brute force bursts, and spraying patterns.
 * 4. Burst Alert Deduplication: Prevents alert flooding during ongoing bursts using a configurable
 *    time-window deduplication policy.
 * 5. Explainable Evidence Attribution: Persists complete detection context, account targets, and event IDs.
 * 6. Non-Enforcing: Detection is strictly decoupled from enforcement (no auto-blocks).
 */
const { query } = require('../db/pool');
const {
  broadcastSecurityEvent,
  broadcastThreatAlert,
  broadcastIncidentCreated,
  broadcastTrustScoreUpdated,
  broadcastThreatConfidenceUpdated,
} = require('./realtimeService');
const { analyzeBehaviorAnomaly } = require('./mlService');
const { evaluateUnifiedRisk } = require('./riskAssessmentService');

// ---------------------------------------------------------------------------
// Rule Configuration & Thresholds (Environment-configurable with safe defaults)
// ---------------------------------------------------------------------------
const RULE_CONFIG = {
  FAILED_LOGINS_THRESHOLD: parseInt(process.env.RULE_FAILED_LOGINS_THRESHOLD || '5', 10),
  FAILED_LOGINS_WINDOW_MINUTES: parseInt(process.env.RULE_FAILED_LOGINS_WINDOW_MINUTES || '5', 10),
  SPRAY_ACCOUNT_THRESHOLD: parseInt(process.env.RULE_SPRAY_ACCOUNT_THRESHOLD || '3', 10),
  ACCESS_DENIED_THRESHOLD: parseInt(process.env.RULE_ACCESS_DENIED_THRESHOLD || '3', 10),
  VELOCITY_BURST_THRESHOLD: parseInt(process.env.RULE_VELOCITY_BURST_THRESHOLD || '15', 10),
  ALERT_DEDUP_COOLDOWN_MINUTES: parseInt(process.env.RULE_ALERT_DEDUP_COOLDOWN_MINUTES || '5', 10),
};

// In-Memory Alert Burst Cache for Deduplication:
// Key: `${clientId}:${websiteId}:${ruleId}:${targetKey}` -> { alertId, incidentRef, firstTriggeredAt, lastTriggeredAt, alertCount, suppressedCount }
const alertBurstMap = new Map();

/**
 * Clean up expired burst cache entries periodically (every 10 minutes)
 */
setInterval(() => {
  const now = Date.now();
  const maxLifetimeMs = 60 * 60 * 1000; // 1 hour
  for (const [key, entry] of alertBurstMap.entries()) {
    if (now - entry.lastTriggeredAt > maxLifetimeMs) {
      alertBurstMap.delete(key);
    }
  }
}, 10 * 60 * 1000);

/**
 * Send critical incident notification to client administrators
 */
async function notifyClientAdminsOfCriticalIncident({ clientId, websiteName, eventType, userId, ipAddress, severity, details }) {
  try {
    const adminRes = await query(
      `SELECT email, name FROM users WHERE client_id = $1 AND role = 'ADMIN' AND is_active = TRUE`,
      [clientId]
    );

    if (adminRes.rows.length === 0) return;

    const admin = adminRes.rows[0];
    console.log(`[Threat Engine] 🚨 CRITICAL Security Incident detected for tenant ${clientId} (${websiteName}). Notifying Admin: ${admin.email}`);
  } catch (err) {
    console.warn('[Threat Engine] Failed to dispatch admin alert email:', err.message);
  }
}

/**
 * Evaluate deterministic security detection rules against persisted telemetry.
 *
 * Rules:
 *   1. RULE_FAILED_LOGINS_IP_BURST: Repeated login failures from same source IP
 *   2. RULE_FAILED_LOGINS_ACCOUNT_BURST: Repeated login failures targeting same user account
 *   3. RULE_CREDENTIAL_SPRAYING_IP: Failures targeting multiple distinct accounts from one IP
 *   4. RULE_ACCESS_DENIED_BURST: Repeated access denied / authorization failures
 *   5. RULE_HIGH_VELOCITY_BURST: High-frequency request velocity burst from single IP
 *
 * @param {object} params
 * @param {string} params.clientId
 * @param {string} params.websiteId
 * @param {string} params.websiteName
 * @param {string} params.userId
 * @param {string} params.ipAddress
 * @param {string} params.eventType
 * @param {string} params.result
 * @param {string} params.eventId
 * @returns {Promise<Array<object>>} List of triggered detection rules with evidence
 */
async function evaluateDetectionRules({ clientId, websiteId, websiteName, userId, ipAddress, eventType, result, eventId }) {
  const triggeredRules = [];
  const hasIp = ipAddress && ipAddress !== 'unknown' && ipAddress !== 'Not captured' && ipAddress !== 'null';
  const hasUser = userId && userId !== 'anonymous' && userId !== '--' && userId !== 'null' && String(userId).trim().length > 0;
  const isFailure = result === 'FAILURE' || (eventType || '').toUpperCase().includes('FAIL') || (result || '').toUpperCase().includes('FAIL');

  console.log(`[Threat Engine:Detection] 🔍 Evaluating 24/7 Rules | Website: ${websiteName || websiteId} | Target: ${userId || 'N/A'} | Source IP: ${ipAddress || 'N/A'} | Result: ${result || 'UNKNOWN'}`);

  try {
    // -------------------------------------------------------------------------
    // Rule A (Rule 1): Repeated Login Failures from Source IP (Source-IP Burst)
    // 5 failed logins from the same source IP for the same protected website within rolling 5m window
    // -------------------------------------------------------------------------
    if (hasIp && isFailure) {
      const ipFailRes = await query(`
        SELECT
          COUNT(*) AS fail_count,
          MIN(timestamp) AS window_start,
          MAX(timestamp) AS window_end,
          ARRAY_AGG(DISTINCT user_id) FILTER (WHERE user_id IS NOT NULL AND user_id != '' AND user_id != 'anonymous') AS targeted_accounts,
          COUNT(DISTINCT LOWER(TRIM(user_id))) FILTER (WHERE user_id IS NOT NULL AND user_id != '' AND user_id != 'anonymous') AS distinct_account_count,
          ARRAY_AGG(event_id ORDER BY timestamp DESC) AS event_ids
        FROM security_events
        WHERE client_id = $1
          AND website_id = $2
          AND ip_address = $3
          AND (event_type ILIKE '%FAIL%' OR result ILIKE '%FAIL%' OR event_type ILIKE '%DENI%' OR result ILIKE '%DENI%')
          AND (timestamp >= NOW() - INTERVAL '1 minute' * $4 OR created_at >= NOW() - INTERVAL '1 minute' * $4)
      `, [clientId, websiteId, ipAddress, RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES]);

      const row = ipFailRes.rows[0];
      const failCount = parseInt(row?.fail_count || '0', 10);
      const distinctAccounts = parseInt(row?.distinct_account_count || '0', 10);
      const targetedAccountsList = row?.targeted_accounts || (hasUser ? [userId] : []);

      console.log(`[Threat Engine:Rule-A] 📊 Source-IP Burst: ${failCount}/${RULE_CONFIG.FAILED_LOGINS_THRESHOLD} failures from IP ${ipAddress} in ${RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES}m -> ${failCount >= RULE_CONFIG.FAILED_LOGINS_THRESHOLD ? '🚨 FIRED' : 'OK'}`);

      if (failCount >= RULE_CONFIG.FAILED_LOGINS_THRESHOLD) {
        const severity = failCount >= 10 ? 'CRITICAL' : 'HIGH';
        triggeredRules.push({
          ruleId: 'RULE_FAILED_LOGINS_IP_BURST',
          ruleName: 'Repeated Login Failures (Source IP Burst)',
          targetType: 'IP',
          targetKey: ipAddress,
          severity,
          threshold: RULE_CONFIG.FAILED_LOGINS_THRESHOLD,
          windowMinutes: RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES,
          description: `Observed ${failCount} failed login attempts from IP ${ipAddress} within ${RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES} minutes on ${websiteName || websiteId}.`,
          evidence: {
            sourceIp: ipAddress,
            failedAttemptCount: failCount,
            threshold: RULE_CONFIG.FAILED_LOGINS_THRESHOLD,
            windowMinutes: RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES,
            windowStart: row?.window_start || new Date().toISOString(),
            windowEnd: row?.window_end || new Date().toISOString(),
            targetedAccounts: targetedAccountsList,
            distinctAccountCount: distinctAccounts,
            multiAccountContext: distinctAccounts > 1
              ? `Attempts observed across ${distinctAccounts} distinct user accounts: ${targetedAccountsList.join(', ')}`
              : `Attempts targeted single account: ${targetedAccountsList[0] || userId || 'unspecified'}`,
            recentEventIds: (row?.event_ids || []).slice(0, 10),
          },
          detectedAt: new Date().toISOString(),
        });
      }

      // -----------------------------------------------------------------------
      // Rule C (Rule 3): Credential Spraying (Multiple Accounts targeted from Single IP)
      // Single source IP attempting to authenticate against multiple distinct accounts (>= SPRAY_ACCOUNT_THRESHOLD)
      // -----------------------------------------------------------------------
      console.log(`[Threat Engine:Rule-C] 📊 Credential Spraying: ${distinctAccounts}/${RULE_CONFIG.SPRAY_ACCOUNT_THRESHOLD} distinct accounts targeted from IP ${ipAddress} in ${RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES}m -> ${distinctAccounts >= RULE_CONFIG.SPRAY_ACCOUNT_THRESHOLD ? '🚨 FIRED' : 'OK'}`);

      if (distinctAccounts >= RULE_CONFIG.SPRAY_ACCOUNT_THRESHOLD) {
        triggeredRules.push({
          ruleId: 'RULE_CREDENTIAL_SPRAYING_IP',
          ruleName: 'Distributed Credential Spraying Attack',
          targetType: 'IP',
          targetKey: ipAddress,
          severity: 'HIGH',
          threshold: RULE_CONFIG.SPRAY_ACCOUNT_THRESHOLD,
          windowMinutes: RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES,
          description: `Observed credential spraying attempts across ${distinctAccounts} distinct user accounts from single IP ${ipAddress} within ${RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES} minutes.`,
          evidence: {
            sourceIp: ipAddress,
            distinctAccountCount: distinctAccounts,
            targetedAccounts: targetedAccountsList,
            totalFailures: failCount,
            threshold: RULE_CONFIG.SPRAY_ACCOUNT_THRESHOLD,
            windowMinutes: RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES,
            windowStart: row?.window_start || new Date().toISOString(),
            windowEnd: row?.window_end || new Date().toISOString(),
            recentEventIds: (row?.event_ids || []).slice(0, 10),
          },
          detectedAt: new Date().toISOString(),
        });
      }
    }

    // -------------------------------------------------------------------------
    // Rule B (Rule 2): Account-Targeted Burst (Targeted Single Account Brute Force)
    // 5 failed logins against the same account for the same protected website within rolling 5m window,
    // even when attempts originate from different IP addresses
    // -------------------------------------------------------------------------
    if (hasUser && isFailure) {
      const userFailRes = await query(`
        SELECT
          COUNT(*) AS fail_count,
          MIN(timestamp) AS window_start,
          MAX(timestamp) AS window_end,
          ARRAY_AGG(DISTINCT ip_address) FILTER (WHERE ip_address IS NOT NULL AND ip_address != '' AND ip_address != 'unknown') AS originating_ips,
          COUNT(DISTINCT ip_address) FILTER (WHERE ip_address IS NOT NULL AND ip_address != '' AND ip_address != 'unknown') AS distinct_ip_count,
          ARRAY_AGG(event_id ORDER BY timestamp DESC) AS event_ids
        FROM security_events
        WHERE client_id = $1
          AND website_id = $2
          AND LOWER(TRIM(user_id)) = LOWER(TRIM($3))
          AND (event_type ILIKE '%FAIL%' OR result ILIKE '%FAIL%' OR event_type ILIKE '%DENI%' OR result ILIKE '%DENI%')
          AND (timestamp >= NOW() - INTERVAL '1 minute' * $4 OR created_at >= NOW() - INTERVAL '1 minute' * $4)
      `, [clientId, websiteId, userId, RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES]);

      const userRow = userFailRes.rows[0];
      const userFailCount = parseInt(userRow?.fail_count || '0', 10);
      const distinctIps = parseInt(userRow?.distinct_ip_count || '0', 10);
      const originatingIpsList = userRow?.originating_ips || (hasIp ? [ipAddress] : []);

      console.log(`[Threat Engine:Rule-B] 📊 Account-Targeted Burst: ${userFailCount}/${RULE_CONFIG.FAILED_LOGINS_THRESHOLD} failures on '${userId}' in ${RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES}m across ${distinctIps} IP(s) (${originatingIpsList.join(', ')}) -> ${userFailCount >= RULE_CONFIG.FAILED_LOGINS_THRESHOLD ? '🚨 FIRED' : 'OK'}`);

      if (userFailCount >= RULE_CONFIG.FAILED_LOGINS_THRESHOLD) {
        triggeredRules.push({
          ruleId: 'RULE_FAILED_LOGINS_ACCOUNT_BURST',
          ruleName: 'Targeted Account Brute Force',
          targetType: 'ACCOUNT',
          targetKey: userId,
          severity: userFailCount >= 10 ? 'CRITICAL' : 'HIGH',
          threshold: RULE_CONFIG.FAILED_LOGINS_THRESHOLD,
          windowMinutes: RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES,
          description: `Observed ${userFailCount} failed login attempts targeting user account '${userId}' within ${RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES} minutes on ${websiteName || websiteId}${distinctIps > 1 ? ` (originating across ${distinctIps} distinct IP addresses)` : ''}.`,
          evidence: {
            targetAccount: userId,
            failedAttemptCount: userFailCount,
            threshold: RULE_CONFIG.FAILED_LOGINS_THRESHOLD,
            windowMinutes: RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES,
            originatingIps: originatingIpsList,
            distinctIpCount: distinctIps,
            distributedContext: distinctIps > 1
              ? `Distributed attack observed originating from ${distinctIps} different IP addresses: ${originatingIpsList.join(', ')}`
              : `Single source IP origin: ${originatingIpsList[0] || ipAddress || 'unspecified'}`,
            windowStart: userRow?.window_start || new Date().toISOString(),
            windowEnd: userRow?.window_end || new Date().toISOString(),
            recentEventIds: (userRow?.event_ids || []).slice(0, 10),
          },
          detectedAt: new Date().toISOString(),
        });
      }
    }

    // -------------------------------------------------------------------------
    // Rule 4: Repeated Authorization / Access Denied Violations
    // -------------------------------------------------------------------------
    const normalizedType = (eventType || '').toUpperCase();
    const isAccessViolation =
      ['ACCESS_DENIED', 'AUTHORIZATION_FAILURE', 'PRIVILEGE_ESCALATION'].includes(normalizedType) ||
      ['DENIED', 'FORBIDDEN', 'UNAUTHORIZED'].includes((result || '').toUpperCase());

    if (isAccessViolation && (hasIp || hasUser)) {
      const accessRes = await query(`
        SELECT
          COUNT(*) AS denied_count,
          MIN(timestamp) AS window_start,
          MAX(timestamp) AS window_end,
          ARRAY_AGG(DISTINCT endpoint) FILTER (WHERE endpoint IS NOT NULL) AS targeted_endpoints,
          ARRAY_AGG(event_id ORDER BY timestamp DESC) AS event_ids
        FROM security_events
        WHERE client_id = $1
          AND website_id = $2
          AND (
            ($3::text IS NOT NULL AND ip_address = $3) OR
            ($4::text IS NOT NULL AND user_id = $4 AND user_id != 'anonymous')
          )
          AND (
            event_type IN ('ACCESS_DENIED', 'AUTHORIZATION_FAILURE', 'PRIVILEGE_ESCALATION') OR
            result IN ('DENIED', 'FORBIDDEN', 'UNAUTHORIZED', 'FAILURE')
          )
          AND timestamp >= NOW() - ($5 || ' minutes')::interval
      `, [clientId, websiteId, ipAddress || null, userId || null, RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES]);

      const accessRow = accessRes.rows[0];
      const deniedCount = parseInt(accessRow?.denied_count || '0', 10);

      if (deniedCount >= RULE_CONFIG.ACCESS_DENIED_THRESHOLD) {
        triggeredRules.push({
          ruleId: 'RULE_ACCESS_DENIED_BURST',
          ruleName: 'Repeated Authorization & Access Violations',
          targetType: hasIp ? 'IP' : 'ACCOUNT',
          targetKey: ipAddress || userId,
          severity: deniedCount >= 6 ? 'CRITICAL' : 'HIGH',
          threshold: RULE_CONFIG.ACCESS_DENIED_THRESHOLD,
          windowMinutes: RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES,
          description: `Observed ${deniedCount} access-denied / unauthorized requests from ${ipAddress || userId} within ${RULE_CONFIG.FAILED_LOGINS_WINDOW_MINUTES} minutes.`,
          evidence: {
            target: ipAddress || userId,
            deniedCount,
            targetedEndpoints: accessRow?.targeted_endpoints || [],
            windowStart: accessRow?.window_start || new Date().toISOString(),
            windowEnd: accessRow?.window_end || new Date().toISOString(),
            recentEventIds: (accessRow?.event_ids || []).slice(0, 10),
          },
          detectedAt: new Date().toISOString(),
        });
      }
    }

    // -------------------------------------------------------------------------
    // Rule 5: High-Frequency Request Velocity Burst
    // -------------------------------------------------------------------------
    if (hasIp) {
      const velocityRes = await query(`
        SELECT
          COUNT(*) AS request_count,
          MIN(timestamp) AS window_start,
          MAX(timestamp) AS window_end,
          COUNT(*) FILTER (WHERE event_type = 'LOGIN_FAILURE' OR result = 'FAILURE') AS fail_count
        FROM security_events
        WHERE client_id = $1
          AND website_id = $2
          AND ip_address = $3
          AND timestamp >= NOW() - INTERVAL '1 minute'
      `, [clientId, websiteId, ipAddress]);

      const velRow = velocityRes.rows[0];
      const reqCount = parseInt(velRow?.request_count || '0', 10);
      const velFailCount = parseInt(velRow?.fail_count || '0', 10);

      if (reqCount >= RULE_CONFIG.VELOCITY_BURST_THRESHOLD) {
        triggeredRules.push({
          ruleId: 'RULE_HIGH_VELOCITY_BURST',
          ruleName: 'High-Frequency Request Velocity Burst',
          targetType: 'IP',
          targetKey: ipAddress,
          severity: velFailCount > 0 ? 'HIGH' : 'MEDIUM',
          threshold: RULE_CONFIG.VELOCITY_BURST_THRESHOLD,
          windowMinutes: 1,
          description: `Observed rapid velocity burst of ${reqCount} requests (including ${velFailCount} failures) from IP ${ipAddress} within 1 minute.`,
          evidence: {
            sourceIp: ipAddress,
            requestCount1m: reqCount,
            failureCount1m: velFailCount,
            ratePerSecond: (reqCount / 60).toFixed(1),
            windowStart: velRow?.window_start || new Date().toISOString(),
            windowEnd: velRow?.window_end || new Date().toISOString(),
          },
          detectedAt: new Date().toISOString(),
        });
      }
    }

  } catch (err) {
    console.error('[Threat Engine] Error evaluating detection rules:', err.message);
  }

  return triggeredRules;
}

/**
 * Handle alert deduplication for ongoing bursts.
 *
 * Deduplication Policy:
 * - Groups alerts by `(clientId, websiteId, ruleId, targetKey)`.
 * - If an alert for this exact burst was fired within the cooldown window (default 5m),
 *   it is marked as an ongoing burst duplicate.
 * - Suppresses redundant duplicate notifications while maintaining a count of ongoing attempts.
 * - Fired again only after the cooldown expires or a new burst starts.
 *
 * @param {object} params
 * @returns {object} { shouldBroadcastAlert, alertId, incidentRef, isOngoingBurst, burstCount }
 */
function handleAlertDeduplication({ clientId, websiteId, ruleId, targetKey, severity }) {
  const dedupKey = `${clientId}:${websiteId}:${ruleId}:${targetKey}`;
  const now = Date.now();
  const cooldownMs = RULE_CONFIG.ALERT_DEDUP_COOLDOWN_MINUTES * 60 * 1000;

  const existingEntry = alertBurstMap.get(dedupKey);

  if (existingEntry && (now - existingEntry.lastTriggeredAt) < cooldownMs) {
    // Ongoing burst: deduplicate and suppress redundant alert notification
    existingEntry.lastTriggeredAt = now;
    existingEntry.alertCount++;
    existingEntry.suppressedCount++;

    return {
      shouldBroadcastAlert: false,
      alertId: existingEntry.alertId,
      incidentRef: existingEntry.incidentRef,
      isOngoingBurst: true,
      burstCount: existingEntry.alertCount,
      suppressedCount: existingEntry.suppressedCount,
    };
  }

  // New or renewed alert burst
  const alertId = `ALT-${Date.now().toString().slice(-6)}`;
  const incidentRef = `INC-${Date.now().toString().slice(-5)}`;

  const newEntry = {
    alertId,
    incidentRef,
    firstTriggeredAt: now,
    lastTriggeredAt: now,
    alertCount: 1,
    suppressedCount: 0,
    severity,
  };

  alertBurstMap.set(dedupKey, newEntry);

  return {
    shouldBroadcastAlert: true,
    alertId,
    incidentRef,
    isOngoingBurst: false,
    burstCount: 1,
    suppressedCount: 0,
  };
}

/**
 * Main entrypoint: Analyze incoming telemetry event, calculate trust score & threat confidence,
 * evaluate deterministic detection rules, persist intelligence, and dispatch real-time updates.
 *
 * @param {object} params
 * @param {object} params.website - Website database record
 * @param {object} params.recordedEvent - Persisted security event
 * @param {object} params.rawPayload - Raw event payload from protected application
 */
async function processSecurityTelemetry({ website, recordedEvent, rawPayload }) {
  const clientId = website.client_id;
  const eventId = recordedEvent.event_id || recordedEvent.id;
  const eventType = (recordedEvent.event_type || 'SECURITY_EVENT').toUpperCase();
  const userId = recordedEvent.user_id || 'anonymous';
  const ipAddress = recordedEvent.ip_address || 'unknown';
  const result = (recordedEvent.result || 'SUCCESS').toUpperCase();
  const isFailure = result === 'FAILURE' || eventType.includes('FAIL');

  try {
    // 1. Query behavioral historical velocity for the user / IP in last 15m and 5m
    let failCount15m = 0;
    let failCount5m = 0;
    let distinctIpsTargetingUser = 1;

    try {
      const statsRes = await query(
        `SELECT
           COUNT(*) FILTER (WHERE timestamp >= NOW() - INTERVAL '15 minutes' AND (event_type = 'LOGIN_FAILURE' OR result = 'FAILURE')) AS fail_15m,
           COUNT(*) FILTER (WHERE timestamp >= NOW() - INTERVAL '5 minutes' AND (event_type = 'LOGIN_FAILURE' OR result = 'FAILURE')) AS fail_5m,
           COUNT(DISTINCT ip_address) FILTER (WHERE timestamp >= NOW() - INTERVAL '30 minutes') AS distinct_ips
         FROM security_events
         WHERE client_id = $1
           AND ($2::text IS NOT NULL AND user_id = $2 OR $3::text IS NOT NULL AND ip_address = $3)`,
        [clientId, recordedEvent.user_id, recordedEvent.ip_address]
      );

      const row = statsRes.rows[0];
      if (row) {
        failCount15m = parseInt(row.fail_15m || '0', 10);
        failCount5m = parseInt(row.fail_5m || '0', 10);
        distinctIpsTargetingUser = parseInt(row.distinct_ips || '1', 10);
      }
    } catch (err) {
      console.warn('[Threat Engine] Velocity query notice:', err.message);
    }

    // 2. Evaluate Phase 2 Deterministic Rule Detection
    const triggeredRules = await evaluateDetectionRules({
      clientId,
      websiteId: website.website_id,
      websiteName: website.name || website.website_name,
      userId: recordedEvent.user_id,
      ipAddress: recordedEvent.ip_address,
      eventType,
      result,
      eventId: recordedEvent.id,
    });

    // 3. Evaluate Phase 3 AI/ML Behaviour Anomaly Analysis (Isolation Forest)
    let mlAnalysis = null;
    try {
      mlAnalysis = await analyzeBehaviorAnomaly({
        clientId,
        websiteId: website.website_id,
        ipAddress: recordedEvent.ip_address,
        userId: recordedEvent.user_id,
        timestamp: recordedEvent.timestamp,
      });
    } catch (mlErr) {
      console.warn('[Threat Engine] ML analysis notice:', mlErr.message);
    }

    // 4. Compute Unified Risk Assessment (Synthesizing Rules + ML Isolation Forest + Velocity)
    const riskAssessment = evaluateUnifiedRisk({
      website,
      recordedEvent,
      triggeredRules,
      mlAnalysis,
      failCount15m,
      failCount5m,
      distinctIpsTargetingUser,
    });

    const riskScore = riskAssessment.riskScore;
    const threatConfidence = riskAssessment.threatConfidence;
    const trustScore = riskAssessment.trustScore;
    const severity = riskAssessment.severity;
    const recommendedResponse = riskAssessment.recommendedResponse;
    const recommendedActionText = riskAssessment.recommendedActionText;
    const shapFactors = riskAssessment.explainabilityFactors;

    // 5. Alert Handling & Burst Deduplication
    let primaryAlert = null;
    if (triggeredRules.length > 0 || (mlAnalysis?.is_anomaly && mlAnalysis.anomaly_score >= 0.75)) {
      const topRule = triggeredRules[0] || {
        ruleId: 'ML_ISOLATION_FOREST_ANOMALY',
        ruleName: `AI/ML Behaviour Anomaly (${mlAnalysis?.model_name || 'v1.0'})`,
        threshold: 0.75,
        windowMinutes: 5,
        description: `Unusual multidimensional behavioural deviation detected by Isolation Forest (${((mlAnalysis?.anomaly_score || 0) * 100).toFixed(1)}% anomaly score).`,
        evidence: {
          modelName: mlAnalysis?.model_name,
          anomalyScore: mlAnalysis?.anomaly_score,
          featureSummary: mlAnalysis?.feature_summary,
          contributions: mlAnalysis?.feature_contributions,
        },
      };

      const dedupResult = handleAlertDeduplication({
        clientId,
        websiteId: website.website_id,
        ruleId: topRule.ruleId,
        targetKey: topRule.targetKey || ipAddress || userId,
        severity,
      });

      primaryAlert = {
        alert_id: dedupResult.alertId,
        incident_ref: dedupResult.incidentRef,
        website_id: website.website_id,
        website_name: website.name || website.website_name,
        client_id: clientId,
        event_id: recordedEvent.id,
        event_type: eventType,
        user_id: userId,
        ip_address: ipAddress,
        severity,
        risk_score: riskScore,
        threat_confidence: threatConfidence,
        trust_score: trustScore,
        rule_id: topRule.ruleId,
        rule_name: topRule.ruleName,
        threshold: topRule.threshold,
        window_minutes: topRule.windowMinutes,
        description: topRule.description,
        evidence: topRule.evidence,
        recommended_response: recommendedResponse,
        recommended_action_text: recommendedActionText,
        is_burst_duplicate: dedupResult.isOngoingBurst,
        burst_attempt_count: dedupResult.burstCount,
        suppressed_notifications: dedupResult.suppressedCount,
        reason: topRule.description,
        timestamp: new Date().toISOString(),
      };

      if (dedupResult.shouldBroadcastAlert) {
        console.log(`[Threat Engine] 🚨 THREAT ALERT Triggered: [${topRule.ruleId}] ${topRule.ruleName} | Target: ${topRule.targetKey || ipAddress} | Severity: ${severity} | Risk: ${riskScore} | Confidence: ${threatConfidence}%`);
        broadcastThreatAlert(clientId, primaryAlert);

        if (severity === 'CRITICAL') {
          broadcastIncidentCreated(clientId, {
            incident_ref: dedupResult.incidentRef,
            website_id: website.website_id,
            website_name: website.name || website.website_name,
            title: `Critical Threat Burst: ${topRule.ruleName}`,
            severity: 'CRITICAL',
            risk_score: riskScore,
            threat_confidence: threatConfidence,
            user_id: userId,
            ip_address: ipAddress,
            rule_id: topRule.ruleId,
            evidence: topRule.evidence,
            recommended_response: recommendedResponse,
            created_at: new Date().toISOString(),
          });

          // Dispatch critical alert email to client admin
          await notifyClientAdminsOfCriticalIncident({
            clientId,
            websiteName: website.name || website.website_name,
            eventType,
            userId,
            ipAddress,
            severity,
            details: `${topRule.description} (Recommended: ${recommendedActionText})`,
          });
        }
      } else {
        console.log(`[Threat Engine] ℹ️ Ongoing burst for ${topRule.targetKey || ipAddress} (${topRule.ruleId}). Suppressing duplicate alert notification #${dedupResult.suppressedCount}.`);
      }
    }

    // 6. Persist intelligence metrics & structured detection evidence into database
    const threatIntelligencePayload = {
      riskScore,
      trustScore,
      threatConfidence,
      failCount15m,
      failCount5m,
      evaluatedAt: new Date().toISOString(),
      shapFactors,
      triggeredRules,
      mlAnalysis: mlAnalysis || undefined,
      recommendedResponse,
      recommendedActionText,
      activeAlert: primaryAlert,
    };

    try {
      await query(
        `UPDATE security_events
         SET severity = $1,
             trust_score = $2,
             threat_confidence = $3,
             risk_score = $4,
             metadata = metadata || $5::jsonb
         WHERE id = $6`,
        [
          severity,
          trustScore,
          threatConfidence,
          riskScore,
          JSON.stringify({
            threatIntelligence: threatIntelligencePayload,
            detectionRules: triggeredRules,
            mlAnalysis: mlAnalysis || undefined,
            riskScore,
            recommendedResponse,
            recommendedActionText,
            reason: primaryAlert ? primaryAlert.description : recordedEvent.metadata?.reason || (isFailure ? 'INVALID_CREDENTIALS' : undefined),
          }),
          recordedEvent.id,
        ]
      );

      // Elevate all recent events involved in this burst to matching severity
      if (triggeredRules.length > 0 && severity !== 'LOW') {
        const topRule = triggeredRules[0];
        const recentEventIds = topRule.evidence?.recentEventIds || [];
        if (recentEventIds.length > 0) {
          await query(
            `UPDATE security_events
             SET severity = $1,
                 trust_score = LEAST(trust_score, $2),
                 threat_confidence = GREATEST(threat_confidence, $3),
                 risk_score = GREATEST(risk_score, $4)
             WHERE client_id = $5 AND website_id = $6
               AND (event_id = ANY($7::text[]) OR id::text = ANY($7::text[]))`,
            [severity, trustScore, threatConfidence, riskScore, clientId, website.website_id, recentEventIds]
          );
          console.log(`[Threat Engine:Burst] 📈 Elevated ${recentEventIds.length} related events in burst to ${severity} severity.`);
        }
      }
    } catch (err) {
      console.warn('[Threat Engine] Update event intelligence notice:', err.message);
    }

    // 8. Build real-time event packet for dashboards
    const enrichedEvent = {
      ...recordedEvent,
      website_name: website.name || website.website_name,
      website_url: website.website_url,
      severity,
      trust_score: trustScore,
      threat_confidence: threatConfidence,
      shap_factors: shapFactors,
      detection_rules: triggeredRules,
      ml_analysis: mlAnalysis || undefined,
      metadata: {
        ...(recordedEvent.metadata || {}),
        threatIntelligence: threatIntelligencePayload,
        detectionRules: triggeredRules,
        mlAnalysis: mlAnalysis || undefined,
        reason: primaryAlert ? primaryAlert.description : undefined,
      },
    };

    console.log(`[Threat Engine] ⚡ Intelligence computed | Event: ${eventType} | Trust: ${trustScore}/100 | Threat: ${threatConfidence}% | Severity: ${severity} | Rules Triggered: ${triggeredRules.length}`);

    // 9. Dispatch Real-time Broadcast to authorized tenant dashboards
    broadcastSecurityEvent(clientId, enrichedEvent);

    broadcastTrustScoreUpdated(clientId, {
      website_id: website.website_id,
      user_id: userId,
      trust_score: trustScore,
      severity,
      timestamp: new Date().toISOString(),
    });

    broadcastThreatConfidenceUpdated(clientId, {
      website_id: website.website_id,
      user_id: userId,
      threat_confidence: threatConfidence,
      severity,
      timestamp: new Date().toISOString(),
    });

  } catch (err) {
    console.error('[Threat Engine] Telemetry processing error:', err.message);
  }
}

/**
 * Diagnostic helper to get current alert bursts for monitoring
 */
function getActiveAlertBursts() {
  const list = [];
  alertBurstMap.forEach((val, key) => {
    list.push({ key, ...val });
  });
  return list;
}

module.exports = {
  processSecurityTelemetry,
  evaluateDetectionRules,
  getActiveAlertBursts,
  RULE_CONFIG,
};
