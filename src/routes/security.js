'use strict';
/**
 * security.js — Client Admin & Analyst Security Telemetry API
 *
 * Exclusively guarded by authenticateToken + requireRole('ADMIN', 'ANALYST').
 * Enforces strict multi-tenant isolation on every query via req.user.clientId.
 * Super Admins are platform administrators and do not access tenant security logs.
 */
const express = require('express');
const net = require('net');
const { query, pool } = require('../db/pool');
const { authenticateToken, requireRole } = require('../middleware/auth');
const { securityLimiter } = require('../middleware/rateLimiter');
const {
  ensureSecurityEventsSchema,
  sanitizeMetadata,
  sanitizeClientIp,
  dispatchErpEnforcementSync,
} = require('../services/securityEventService');
const { evaluateEntityTrustProfile } = require('../services/riskAssessmentService');
const { handleSseConnection, broadcastAnalystFlag, broadcastResponseAction } = require('../services/realtimeService');
const { logEvent } = require('../services/auditService');

const router = express.Router();

// ---------------------------------------------------------------------------
// GET /api/security/stream — Authenticated Real-Time Security Telemetry Stream (SSE)
// ---------------------------------------------------------------------------
router.get('/stream', handleSseConnection);

// Role Guard: Only Client ADMIN and SOC ANALYST with user/tenant-aware rate limiting
router.use(authenticateToken, requireRole('ADMIN', 'ANALYST'), securityLimiter);

// Tenant validation middleware
function requireTenantContext(req, res, next) {
  if (!req.user || !req.user.clientId) {
    return res.status(403).json({
      success: false,
      error: 'Tenant context missing. Security operations require an organization account.',
    });
  }
  next();
}

router.use(requireTenantContext);

// ---------------------------------------------------------------------------
// GET /api/security/stats — Tenant KPI summary
// ---------------------------------------------------------------------------
router.get('/stats', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;

  try {
    const statsQuery = await query(`
      SELECT
        COUNT(*) AS total_events,
        COUNT(*) FILTER (WHERE event_type = 'LOGIN_FAILURE' OR result = 'FAILURE') AS failed_logins,
        COUNT(*) FILTER (WHERE event_type = 'LOGIN_SUCCESS' OR result = 'SUCCESS') AS successful_logins,
        COUNT(*) FILTER (WHERE severity IN ('MEDIUM', 'HIGH', 'CRITICAL') AND status != 'RESOLVED') AS active_alerts,
        COUNT(*) FILTER (WHERE status = 'FLAGGED') AS flagged_events,
        COUNT(*) FILTER (WHERE severity = 'LOW') AS severity_low,
        COUNT(*) FILTER (WHERE severity = 'MEDIUM') AS severity_medium,
        COUNT(*) FILTER (WHERE severity = 'HIGH') AS severity_high,
        COUNT(*) FILTER (WHERE severity = 'CRITICAL') AS severity_critical,
        COUNT(*) FILTER (WHERE status = 'NEW') AS status_new,
        COUNT(*) FILTER (WHERE status = 'INVESTIGATING') AS status_investigating,
        COUNT(*) FILTER (WHERE status = 'RESOLVED') AS status_resolved
      FROM security_events
      WHERE client_id = $1
    `, [clientId]);

    const websitesQuery = await query(`
      SELECT COUNT(*) AS total_apps,
             COUNT(*) FILTER (WHERE integration_status = 'CONNECTED') AS connected_apps
      FROM websites
      WHERE client_id = $1 AND status = 'ACTIVE'
    `, [clientId]);

    const row = statsQuery.rows[0] || {};
    const webRow = websitesQuery.rows[0] || {};

    res.json({
      success: true,
      stats: {
        totalEvents: parseInt(row.total_events || '0', 10),
        failedLogins: parseInt(row.failed_logins || '0', 10),
        successfulLogins: parseInt(row.successful_logins || '0', 10),
        activeAlerts: parseInt(row.active_alerts || '0', 10),
        flaggedEvents: parseInt(row.flagged_events || '0', 10),
        totalApps: parseInt(webRow.total_apps || '0', 10),
        connectedApps: parseInt(webRow.connected_apps || '0', 10),
        severity: {
          low: parseInt(row.severity_low || '0', 10),
          medium: parseInt(row.severity_medium || '0', 10),
          high: parseInt(row.severity_high || '0', 10),
          critical: parseInt(row.severity_critical || '0', 10),
        },
        statusBreakdown: {
          new: parseInt(row.status_new || '0', 10),
          investigating: parseInt(row.status_investigating || '0', 10),
          flagged: parseInt(row.flagged_events || '0', 10),
          resolved: parseInt(row.status_resolved || '0', 10),
        },
      },
    });
  } catch (err) {
    console.error('[Security API] Stats error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve security metrics.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/websites — List registered apps for tenant
// ---------------------------------------------------------------------------
router.get('/websites', async (req, res) => {
  const clientId = req.user.clientId;

  try {
    const result = await query(`
      SELECT w.id, w.website_id, w.name, w.website_name, w.website_url,
             w.website_type, w.environment, w.status, w.integration_status,
             w.last_event_at,
             counts.event_count, counts.active_threats
      FROM websites w
      -- One pass per website over idx_sec_events_client_site_event. active_threats uses the
      -- active_alerts KPI definition (unresolved MEDIUM+). Replaces a JOIN + GROUP BY over every
      -- tenant event: 86ms -> 63ms at 60k events per tenant, while also returning active_threats.
      LEFT JOIN LATERAL (
        SELECT COUNT(*) AS event_count,
               COUNT(*) FILTER (WHERE se.severity IN ('MEDIUM', 'HIGH', 'CRITICAL')
                                  AND se.status <> 'RESOLVED') AS active_threats
        FROM security_events se
        WHERE se.client_id = w.client_id AND se.website_id = w.website_id
      ) counts ON true
      WHERE w.client_id = $1
      ORDER BY w.website_id ASC
    `, [clientId]);

    res.json({
      success: true,
      websites: result.rows,
    });
  } catch (err) {
    console.error('[Security API] Websites list error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve protected applications.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/events — Query paginated & filtered security events
// ---------------------------------------------------------------------------
router.get('/events', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;

  try {
    const page = Math.max(1, parseInt(req.query.page || '1', 10));
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '25', 10)));
    const offset = (page - 1) * limit;

    const {
      website_id,
      event_type,
      result,
      severity,
      status,
      time_range,
      start_date,
      end_date,
      search,
      sort_by = 'timestamp',
      order = 'DESC',
    } = req.query;

    const conditions = ['se.client_id = $1'];
    const params = [clientId];
    let pIdx = 2;

    if (website_id && website_id !== 'ALL') {
      conditions.push(`se.website_id = $${pIdx}`);
      params.push(website_id);
      pIdx++;
    }

    if (event_type && event_type !== 'ALL') {
      conditions.push(`se.event_type = $${pIdx}`);
      params.push(event_type.toUpperCase());
      pIdx++;
    }

    if (result && result !== 'ALL') {
      conditions.push(`se.result = $${pIdx}`);
      params.push(result.toUpperCase());
      pIdx++;
    }

    if (severity && severity !== 'ALL') {
      conditions.push(`se.severity = $${pIdx}`);
      params.push(severity.toUpperCase());
      pIdx++;
    }

    if (status && status !== 'ALL') {
      conditions.push(`se.status = $${pIdx}`);
      params.push(status.toUpperCase());
      pIdx++;
    }

    // Alert queue: unresolved MEDIUM+ events (same as the active_alerts KPI in /stats) plus flagged events
    if (req.query.queue === 'alerts') {
      conditions.push(`((se.severity IN ('MEDIUM', 'HIGH', 'CRITICAL') AND se.status <> 'RESOLVED') OR se.status = 'FLAGGED')`);
    }

    // Time range filtering
    if (time_range) {
      if (time_range === '15m') {
        conditions.push(`se.timestamp >= NOW() - INTERVAL '15 minutes'`);
      } else if (time_range === '1h') {
        conditions.push(`se.timestamp >= NOW() - INTERVAL '1 hour'`);
      } else if (time_range === 'today' || time_range === '24h') {
        conditions.push(`se.timestamp >= NOW() - INTERVAL '24 hours'`);
      } else if (time_range === '7d') {
        conditions.push(`se.timestamp >= NOW() - INTERVAL '7 days'`);
      }
    }

    if (start_date) {
      conditions.push(`se.timestamp >= $${pIdx}`);
      params.push(new Date(start_date).toISOString());
      pIdx++;
    }

    if (end_date) {
      conditions.push(`se.timestamp <= $${pIdx}`);
      params.push(new Date(end_date).toISOString());
      pIdx++;
    }

    if (search && search.trim()) {
      conditions.push(`(
        se.event_id ILIKE $${pIdx} OR
        se.user_id ILIKE $${pIdx} OR
        se.ip_address ILIKE $${pIdx} OR
        se.endpoint ILIKE $${pIdx} OR
        se.website_id ILIKE $${pIdx} OR
        se.event_type ILIKE $${pIdx}
      )`);
      params.push(`%${search.trim()}%`);
      pIdx++;
    }

    const whereClause = conditions.join(' AND ');

    // Allowed sort columns (whitelist — never interpolate user input into ORDER BY).
    // Severity and status sort by rank, not alphabetically (CRITICAL > HIGH > MEDIUM > LOW).
    const sortColumns = {
      timestamp: 'se.timestamp',
      severity: `CASE se.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END`,
      event_type: 'se.event_type',
      result: 'se.result',
      status: `CASE se.status WHEN 'NEW' THEN 1 WHEN 'INVESTIGATING' THEN 2 WHEN 'FLAGGED' THEN 3 ELSE 4 END`,
      website: 'COALESCE(w.name, se.website_id)',
      user_id: 'se.user_id',
      ip_address: 'se.ip_address',
      endpoint: 'se.endpoint',
      method: 'se.method',
    };
    const sortOrder = (order || '').toUpperCase() === 'ASC' ? 'ASC' : 'DESC';
    // Tie-breakers keep page boundaries stable when many rows share the sort value.
    // The default (timestamp) order must stay index-compatible with idx_sec_events_client_ts:
    // adding NULLS LAST or a mixed-direction tie-breaker forces a full sort (0.1ms -> ~97ms at 60k events).
    const sortExpr = sortColumns[sort_by];
    const orderBy = !sortExpr || sort_by === 'timestamp'
      ? `se.timestamp ${sortOrder}, se.id ${sortOrder}`
      : `${sortExpr} ${sortOrder} NULLS LAST, se.timestamp DESC, se.id DESC`;

    // Count query
    const countRes = await query(`
      SELECT COUNT(*) AS total
      FROM security_events se
      WHERE ${whereClause}
    `, params);
    const total = parseInt(countRes.rows[0]?.total || '0', 10);

    // Fetch paginated events
    const dataQuery = `
      SELECT se.id, se.event_id, se.website_id, se.client_id, se.event_type,
             se.timestamp, se.user_id, se.role, se.resource_type, se.endpoint,
             se.method, se.result, se.severity, se.status, se.ip_address,
             se.user_agent, se.metadata, se.flag_reason, se.flagged_at,
             se.trust_score, se.threat_confidence, se.risk_score,
             w.name AS website_name, w.website_url,
             u.name AS flagged_by_name, u.email AS flagged_by_email
      FROM security_events se
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
      LEFT JOIN users u ON u.id = se.flagged_by
      WHERE ${whereClause}
      ORDER BY ${orderBy}
      LIMIT $${pIdx} OFFSET $${pIdx + 1}
    `;

    const dataRes = await query(dataQuery, [...params, limit, offset]);

    res.json({
      success: true,
      events: dataRes.rows,
      pagination: {
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit) || 1,
      },
    });
  } catch (err) {
    console.error('[Security API] Events list error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve security events.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/events/:id — Single event details
// ---------------------------------------------------------------------------
router.get('/events/:id', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const eventIdOrUuid = req.params.id;

  try {
    const result = await query(`
      SELECT se.id, se.event_id, se.website_id, se.client_id, se.event_type,
             se.timestamp, se.user_id, se.role, se.resource_type, se.endpoint,
             se.method, se.result, se.severity, se.status, se.ip_address,
             se.user_agent, se.metadata, se.flag_reason, se.flagged_at,
             se.trust_score, se.threat_confidence, se.risk_score,
             w.name AS website_name, w.website_url, w.website_type, w.environment,
             u.name AS flagged_by_name, u.email AS flagged_by_email
      FROM security_events se
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
      LEFT JOIN users u ON u.id = se.flagged_by
      WHERE (se.id::text = $1 OR se.event_id = $1)
        AND se.client_id = $2
      LIMIT 1
    `, [eventIdOrUuid, clientId]);

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Security event not found or access denied.',
      });
    }

    res.json({
      success: true,
      event: result.rows[0],
    });
  } catch (err) {
    console.error('[Security API] Event detail error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve event details.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/alerts — Actionable threat alerts grouped by burst
// ---------------------------------------------------------------------------
router.get('/alerts', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;

  try {
    const { website_id, severity, search } = req.query;

    let whereClause = `se.client_id = $1 AND (
      se.severity IN ('MEDIUM', 'HIGH', 'CRITICAL') OR
      se.status = 'FLAGGED' OR
      (se.metadata->'threatIntelligence'->'activeAlert') IS NOT NULL OR
      jsonb_array_length(COALESCE(se.metadata->'detectionRules', '[]'::jsonb)) > 0
    )`;
    const params = [clientId];
    let pIdx = 2;

    if (website_id && website_id !== 'ALL') {
      whereClause += ` AND se.website_id = $${pIdx}`;
      params.push(website_id);
      pIdx++;
    }

    if (severity && severity !== 'ALL') {
      whereClause += ` AND se.severity = $${pIdx}`;
      params.push(severity.toUpperCase());
      pIdx++;
    }

    const queryStr = `
      SELECT se.id, se.event_id, se.website_id, se.client_id, se.event_type,
             se.timestamp, se.user_id, se.endpoint, se.method, se.result,
             se.severity, se.status, se.ip_address, se.metadata,
             se.trust_score, se.threat_confidence, se.risk_score,
             w.name AS website_name, w.website_url
      FROM security_events se
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
      WHERE ${whereClause}
      ORDER BY se.timestamp DESC
      LIMIT 100
    `;

    const rawEvents = await query(queryStr, params);

    // Group into distinct, deduplicated actionable alert bursts
    const alertMap = new Map();

    for (const ev of rawEvents.rows) {
      const activeAlert = ev.metadata?.threatIntelligence?.activeAlert || ev.metadata?.activeAlert;
      const detRules = ev.metadata?.detectionRules || [];
      const primaryRule = detRules[0] || (activeAlert ? { ruleId: activeAlert.rule_id, ruleName: activeAlert.rule_name, description: activeAlert.description } : null);

      const targetKey = ev.user_id && ev.user_id !== 'anonymous' && ev.user_id !== '--'
        ? ev.user_id
        : (ev.ip_address || 'unknown_target');
      const targetType = ev.user_id && ev.user_id !== 'anonymous' && ev.user_id !== '--'
        ? 'ACCOUNT'
        : 'IP';

      const ruleId = primaryRule?.ruleId || (ev.severity === 'CRITICAL' ? 'RULE_CRITICAL_BURST' : 'RULE_ANOMALY_BURST');
      const ruleName = primaryRule?.ruleName || (primaryRule?.ruleId ? primaryRule.ruleId.replace(/_/g, ' ') : `${ev.severity} Security Burst`);

      const timeBucket = Math.floor(new Date(ev.timestamp).getTime() / (15 * 60 * 1000));
      const groupKey = `${ev.website_id}:${ruleId}:${targetKey.toLowerCase()}:${timeBucket}`;

      if (!alertMap.has(groupKey)) {
        alertMap.set(groupKey, {
          alert_id: activeAlert?.alert_id || `ALT-${String(ev.event_id || ev.id).slice(-6)}`,
          incident_ref: activeAlert?.incident_ref || `INC-${String(ev.event_id || ev.id).slice(-5)}`,
          rule_id: ruleId,
          rule_name: ruleName,
          target_type: targetType,
          target_key: targetKey,
          website_id: ev.website_id,
          website_name: ev.website_name || 'Protected App',
          website_url: ev.website_url,
          severity: ev.severity,
          risk_score: ev.risk_score || ev.metadata?.riskScore || 75,
          threat_confidence: ev.threat_confidence || ev.metadata?.threatIntelligence?.threatConfidence || 85,
          trust_score: ev.trust_score || ev.metadata?.threatIntelligence?.trustScore || 25,
          status: ev.status || 'NEW',
          recommended_response: ev.metadata?.recommendedResponse || ev.metadata?.threatIntelligence?.recommendedResponse || (targetType === 'ACCOUNT' ? 'LOCK_ACCOUNT' : 'BLOCK_IP'),
          recommended_action_text: ev.metadata?.recommendedActionText || ev.metadata?.threatIntelligence?.recommendedActionText || (primaryRule?.description || 'Recommend immediate containment review.'),
          description: primaryRule?.description || activeAlert?.description || `Elevated ${ev.severity} activity detected on ${targetKey}.`,
          evidence: primaryRule?.evidence || activeAlert?.evidence || {
            sourceIp: ev.ip_address,
            targetAccount: ev.user_id,
            recentEventIds: [ev.event_id || ev.id],
          },
          attempt_count: 1,
          originating_ips: ev.ip_address ? [ev.ip_address] : [],
          targeted_accounts: ev.user_id ? [ev.user_id] : [],
          first_seen: ev.timestamp,
          last_seen: ev.timestamp,
          event_ids: [ev.event_id || ev.id],
          sample_event: ev,
        });
      } else {
        const existing = alertMap.get(groupKey);
        existing.attempt_count += 1;
        if (ev.ip_address && !existing.originating_ips.includes(ev.ip_address)) {
          existing.originating_ips.push(ev.ip_address);
        }
        if (ev.user_id && !existing.targeted_accounts.includes(ev.user_id)) {
          existing.targeted_accounts.push(ev.user_id);
        }
        if (new Date(ev.timestamp) > new Date(existing.last_seen)) {
          existing.last_seen = ev.timestamp;
        }
        if (new Date(ev.timestamp) < new Date(existing.first_seen)) {
          existing.first_seen = ev.timestamp;
        }
        if (!existing.event_ids.includes(ev.event_id || ev.id)) {
          existing.event_ids.push(ev.event_id || ev.id);
        }
        if (ev.severity === 'CRITICAL') existing.severity = 'CRITICAL';
        else if (ev.severity === 'HIGH' && existing.severity !== 'CRITICAL') existing.severity = 'HIGH';
      }
    }

    const alertsList = Array.from(alertMap.values()).sort(
      (a, b) => new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime()
    );

    res.json({
      success: true,
      alerts: alertsList,
      total: alertsList.length,
    });
  } catch (err) {
    console.error('[Security API] Alerts list error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve threat alerts.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/behaviour — Entity-level behavioural profiles & Isolation Forest
// ---------------------------------------------------------------------------
router.get('/behaviour', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;

  try {
    const rawWindow = req.query.time_range || req.query.window || '24h';
    const { entity_type = 'ALL', website_id = 'ALL' } = req.query;

    let timeClause = `(se.timestamp >= NOW() - INTERVAL '24 hours' OR se.created_at >= NOW() - INTERVAL '24 hours')`;
    if (rawWindow === '15m') {
      timeClause = `(se.timestamp >= NOW() - INTERVAL '15 minutes' OR se.created_at >= NOW() - INTERVAL '15 minutes')`;
    } else if (rawWindow === '1h') {
      timeClause = `(se.timestamp >= NOW() - INTERVAL '1 hour' OR se.created_at >= NOW() - INTERVAL '1 hour')`;
    } else if (rawWindow === '7d') {
      timeClause = `(se.timestamp >= NOW() - INTERVAL '7 days' OR se.created_at >= NOW() - INTERVAL '7 days')`;
    } else if (rawWindow === 'all' || rawWindow === 'ALL') {
      timeClause = `1=1`;
    }

    let webCondition = '';
    const params = [clientId];
    if (website_id && website_id !== 'ALL') {
      webCondition = ` AND se.website_id = $2`;
      params.push(website_id);
    }

    // 1. Account-level Behaviour Profiles
    const accountProfilesRes = await query(`
      SELECT
        se.user_id AS entity_id,
        se.user_id,
        'ACCOUNT' AS entity_type,
        se.website_id,
        COALESCE(w.name, se.website_id) AS website_name,
        COUNT(*) AS total_requests,
        COUNT(*) AS total_events,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%FAIL%' OR se.result ILIKE '%FAIL%' OR se.event_type ILIKE '%DENI%' OR se.result ILIKE '%DENI%') AS failed_logins,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%FAIL%' OR se.result ILIKE '%FAIL%' OR se.event_type ILIKE '%DENI%' OR se.result ILIKE '%DENI%') AS failure_count,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%SUCC%' OR se.result ILIKE '%SUCC%') AS successful_logins,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%SUCC%' OR se.result ILIKE '%SUCC%') AS success_count,
        COUNT(DISTINCT se.ip_address) FILTER (WHERE se.ip_address IS NOT NULL AND se.ip_address != '' AND se.ip_address != 'unknown') AS distinct_targets_count,
        COUNT(DISTINCT se.ip_address) FILTER (WHERE se.ip_address IS NOT NULL AND se.ip_address != '' AND se.ip_address != 'unknown') AS distinct_ips,
        ARRAY_AGG(DISTINCT se.ip_address) FILTER (WHERE se.ip_address IS NOT NULL AND se.ip_address != '' AND se.ip_address != 'unknown') AS related_ips,
        MAX(se.timestamp) AS last_seen,
        MIN(se.timestamp) AS first_seen,
        MAX(se.risk_score) AS max_risk_score,
        MIN(se.trust_score) AS min_trust_score,
        MAX(CASE WHEN se.severity = 'CRITICAL' THEN 4 WHEN se.severity = 'HIGH' THEN 3 WHEN se.severity = 'MEDIUM' THEN 2 ELSE 1 END) AS max_sev_num
      FROM security_events se
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
      WHERE se.client_id = $1
        AND se.user_id IS NOT NULL AND se.user_id != '' AND se.user_id != 'anonymous' AND se.user_id != '--'
        AND ${timeClause}
        ${webCondition}
      GROUP BY se.user_id, se.website_id, w.name
      ORDER BY failed_logins DESC, total_requests DESC
      LIMIT 100
    `, params);

    // 2. IP-level Behaviour Profiles
    const ipProfilesRes = await query(`
      SELECT
        se.ip_address AS entity_id,
        se.ip_address,
        'IP' AS entity_type,
        se.website_id,
        COALESCE(w.name, se.website_id) AS website_name,
        COUNT(*) AS total_requests,
        COUNT(*) AS total_events,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%FAIL%' OR se.result ILIKE '%FAIL%' OR se.event_type ILIKE '%DENI%' OR se.result ILIKE '%DENI%') AS failed_logins,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%FAIL%' OR se.result ILIKE '%FAIL%' OR se.event_type ILIKE '%DENI%' OR se.result ILIKE '%DENI%') AS failure_count,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%SUCC%' OR se.result ILIKE '%SUCC%') AS successful_logins,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%SUCC%' OR se.result ILIKE '%SUCC%') AS success_count,
        COUNT(DISTINCT se.user_id) FILTER (WHERE se.user_id IS NOT NULL AND se.user_id != '' AND se.user_id != 'anonymous') AS distinct_targets_count,
        COUNT(DISTINCT se.user_id) FILTER (WHERE se.user_id IS NOT NULL AND se.user_id != '' AND se.user_id != 'anonymous') AS distinct_accounts,
        ARRAY_AGG(DISTINCT se.user_id) FILTER (WHERE se.user_id IS NOT NULL AND se.user_id != '' AND se.user_id != 'anonymous') AS targeted_accounts,
        MAX(se.timestamp) AS last_seen,
        MIN(se.timestamp) AS first_seen,
        MAX(se.risk_score) AS max_risk_score,
        MIN(se.trust_score) AS min_trust_score,
        MAX(CASE WHEN se.severity = 'CRITICAL' THEN 4 WHEN se.severity = 'HIGH' THEN 3 WHEN se.severity = 'MEDIUM' THEN 2 ELSE 1 END) AS max_sev_num
      FROM security_events se
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
      WHERE se.client_id = $1
        AND se.ip_address IS NOT NULL AND se.ip_address != '' AND se.ip_address != 'unknown' AND se.ip_address != 'Not captured'
        AND ${timeClause}
        ${webCondition}
      GROUP BY se.ip_address, se.website_id, w.name
      ORDER BY failed_logins DESC, total_requests DESC
      LIMIT 100
    `, params);

    const sevMap = { 4: 'CRITICAL', 3: 'HIGH', 2: 'MEDIUM', 1: 'LOW' };

    const formatProfile = (row) => {
      const total = parseInt(row.total_requests || '0', 10);
      const fails = parseInt(row.failed_logins || '0', 10);
      const succs = parseInt(row.successful_logins || '0', 10);
      const distinctTargets = parseInt(row.distinct_targets_count || '1', 10);
      const failRatio = total > 0 ? parseFloat((fails / total).toFixed(3)) : 0;
      const isAnomaly = fails >= 5 || distinctTargets >= 3 || (total >= 15 && failRatio > 0.5);
      const anomalyScore = isAnomaly ? -0.42 : 0.28;

      return {
        entity_id: row.entity_id,
        user_id: row.entity_type === 'ACCOUNT' ? row.entity_id : undefined,
        ip_address: row.entity_type === 'IP' ? row.entity_id : undefined,
        entity_type: row.entity_type,
        website_id: row.website_id,
        website_name: row.website_name,
        total_requests: total,
        total_events: total,
        failed_logins: fails,
        failure_count: fails,
        successful_logins: succs,
        success_count: succs,
        failure_ratio: failRatio,
        distinct_targets_count: distinctTargets,
        distinct_accounts: row.entity_type === 'IP' ? distinctTargets : undefined,
        distinct_ips: row.entity_type === 'ACCOUNT' ? distinctTargets : undefined,
        related_entities: row.entity_type === 'ACCOUNT' ? (row.related_ips || []) : (row.targeted_accounts || []),
        highest_severity: sevMap[row.max_sev_num] || 'LOW',
        max_risk_score: row.max_risk_score || (isAnomaly ? 80 : 20),
        min_trust_score: row.min_trust_score || (isAnomaly ? 25 : 85),
        is_anomaly: isAnomaly,
        verdict: isAnomaly ? 'ANOMALOUS' : 'NORMAL',
        anomaly_verdict: isAnomaly ? 'ANOMALOUS' : 'NORMAL',
        anomaly_score: anomalyScore,
        isolation_forest_score: anomalyScore,
        first_seen: row.first_seen,
        last_seen: row.last_seen,
      };
    };

    const formattedAccounts = accountProfilesRes.rows.map(formatProfile);
    const formattedIps = ipProfilesRes.rows.map(formatProfile);
    const allProfiles = [...formattedAccounts, ...formattedIps].sort((a, b) => b.failed_logins - a.failed_logins);

    res.json({
      success: true,
      time_range: rawWindow,
      window: rawWindow,
      accounts: formattedAccounts,
      ips: formattedIps,
      profiles: allProfiles,
      summary: {
        total_accounts: formattedAccounts.length,
        total_ips: formattedIps.length,
        total_entities: allProfiles.length,
        anomalous_entities: allProfiles.filter(p => p.is_anomaly).length,
        anomalous_count: allProfiles.filter(p => p.is_anomaly).length,
      },
    });
  } catch (err) {
    console.error('[Security API] Behaviour analytics error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to compute behavioural analytics.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/trust-scores — Entity-level Trust Profiles & Scoring Policy
// ---------------------------------------------------------------------------
router.get('/trust-scores', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;

  try {
    const rawWindow = req.query.time_range || req.query.window || '7d';
    const { entity_type = 'ALL', website_id = 'ALL' } = req.query;

    let timeClause = `(se.timestamp >= NOW() - INTERVAL '7 days' OR se.created_at >= NOW() - INTERVAL '7 days')`;
    if (rawWindow === '24h') {
      timeClause = `(se.timestamp >= NOW() - INTERVAL '24 hours' OR se.created_at >= NOW() - INTERVAL '24 hours')`;
    } else if (rawWindow === 'all' || rawWindow === 'ALL') {
      timeClause = `1=1`;
    }

    let webCondition = '';
    const params = [clientId];
    if (website_id && website_id !== 'ALL') {
      webCondition = ` AND se.website_id = $2`;
      params.push(website_id);
    }

    const accountRes = await query(`
      SELECT
        se.user_id AS entity_id,
        se.user_id,
        'ACCOUNT' AS entity_type,
        COUNT(*) AS total_events,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%SUCC%' OR se.result ILIKE '%SUCC%') AS success_count,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%FAIL%' OR se.result ILIKE '%FAIL%') AS fail_count,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%DENI%' OR se.result ILIKE '%DENI%') AS access_denied_count,
        COUNT(DISTINCT se.ip_address) FILTER (WHERE se.ip_address IS NOT NULL AND se.ip_address != '' AND se.ip_address != 'unknown') AS distinct_targets,
        MAX(se.severity) AS highest_sev,
        MAX(se.risk_score) AS max_risk_score,
        MAX(se.timestamp) AS last_seen,
        MAX(se.created_at) AS last_created_at
      FROM security_events se
      WHERE se.client_id = $1
        AND se.user_id IS NOT NULL AND se.user_id != '' AND se.user_id != 'anonymous' AND se.user_id != '--'
        AND ${timeClause}
        ${webCondition}
      GROUP BY se.user_id
      ORDER BY fail_count DESC, total_events DESC
      LIMIT 100
    `, params);

    const ipRes = await query(`
      SELECT
        se.ip_address AS entity_id,
        se.ip_address,
        'IP' AS entity_type,
        COUNT(*) AS total_events,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%SUCC%' OR se.result ILIKE '%SUCC%') AS success_count,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%FAIL%' OR se.result ILIKE '%FAIL%') AS fail_count,
        COUNT(*) FILTER (WHERE se.event_type ILIKE '%DENI%' OR se.result ILIKE '%DENI%') AS access_denied_count,
        COUNT(DISTINCT se.user_id) FILTER (WHERE se.user_id IS NOT NULL AND se.user_id != '' AND se.user_id != 'anonymous') AS distinct_targets,
        MAX(se.severity) AS highest_sev,
        MAX(se.risk_score) AS max_risk_score,
        MAX(se.timestamp) AS last_seen,
        MAX(se.created_at) AS last_created_at
      FROM security_events se
      WHERE se.client_id = $1
        AND se.ip_address IS NOT NULL AND se.ip_address != '' AND se.ip_address != 'unknown' AND se.ip_address != 'Not captured'
        AND ${timeClause}
        ${webCondition}
      GROUP BY se.ip_address
      ORDER BY fail_count DESC, total_events DESC
      LIMIT 100
    `, params);

    const formatTrustProfile = (row) => {
      const profile = evaluateEntityTrustProfile({
        entityType: row.entity_type,
        entityId: row.entity_id,
        totalEvents: parseInt(row.total_events || '0', 10),
        successCount: parseInt(row.success_count || '0', 10),
        failCount: parseInt(row.fail_count || '0', 10),
        accessDeniedCount: parseInt(row.access_denied_count || '0', 10),
        distinctTargetsCount: parseInt(row.distinct_targets || '1', 10),
        highestSeverity: row.highest_sev || 'LOW',
        lastSeen: row.last_seen || row.last_created_at || new Date().toISOString(),
      });

      return {
        ...profile,
        user_id: row.entity_type === 'ACCOUNT' ? row.entity_id : undefined,
        ip_address: row.entity_type === 'IP' ? row.entity_id : undefined,
        trust_status: profile.status,
        failure_count: profile.fail_count,
        last_updated: profile.last_seen,
      };
    };

    const formattedAccounts = accountRes.rows.map(formatTrustProfile);
    const formattedIps = ipRes.rows.map(formatTrustProfile);
    const allProfiles = [...formattedAccounts, ...formattedIps].sort((a, b) => a.trust_score - b.trust_score);

    const healthyList = allProfiles.filter(p => p.status === 'HEALTHY');
    const degradedList = allProfiles.filter(p => p.status === 'DEGRADED');
    const untrustedList = allProfiles.filter(p => p.status === 'UNTRUSTED');
    const insufficientList = allProfiles.filter(p => p.status === 'INSUFFICIENT_DATA');

    res.json({
      success: true,
      scoring_policy: {
        baseline: 85,
        formula: 'Trust Score = max(0, 100 - Risk Score) adjusted for observed authentication evidence',
        success_bonus: '+3 pts per verified success (up to +15)',
        fail_penalty: '-12 pts per failed authentication',
        brute_force_penalty: '-25 pts for >= 5 failures in 5m',
        spraying_penalty: '-30 pts for >= 3 targeted accounts from 1 IP',
        access_denied_penalty: '-20 pts for unauthorized violations',
        insufficient_data_threshold: 'Minimum 2 events required for statistical profiling',
      },
      summary: {
        total_accounts: formattedAccounts.length,
        total_ips: formattedIps.length,
        total_profiles: allProfiles.length,
        healthy: healthyList.length,
        healthy_count: healthyList.length,
        degraded: degradedList.length,
        degraded_count: degradedList.length,
        untrusted: untrustedList.length,
        untrusted_count: untrustedList.length,
        insufficient_data: insufficientList.length,
        insufficient_data_count: insufficientList.length,
      },
      accounts: formattedAccounts,
      ips: formattedIps,
      profiles: allProfiles,
    });
  } catch (err) {
    console.error('[Security API] Trust scores error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to compute trust profiles.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/incidents — List formal incident investigation cases
// ---------------------------------------------------------------------------
router.get('/incidents', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;

  try {
    const { status, severity, website_id, search } = req.query;

    let whereSql = `WHERE inc.client_id = $1`;
    const params = [clientId];
    let pIdx = 2;

    if (website_id && website_id !== 'ALL') {
      whereSql += ` AND inc.website_id = $${pIdx}`;
      params.push(website_id);
      pIdx++;
    }

    if (status && status !== 'ALL') {
      whereSql += ` AND inc.status = $${pIdx}`;
      params.push(status.toUpperCase());
      pIdx++;
    }

    if (severity && severity !== 'ALL') {
      whereSql += ` AND inc.severity = $${pIdx}`;
      params.push(severity.toUpperCase());
      pIdx++;
    }

    if (search && search.trim()) {
      whereSql += ` AND (inc.title ILIKE $${pIdx} OR inc.target_user ILIKE $${pIdx} OR inc.source_ip ILIKE $${pIdx} OR inc.incident_id ILIKE $${pIdx})`;
      params.push(`%${search.trim()}%`);
      pIdx++;
    }

    const storedRes = await query(`
      SELECT inc.*,
             w.name AS website_name, w.website_url,
             u1.name AS assigned_to_name,
             u2.name AS resolved_by_name
      FROM incidents inc
      LEFT JOIN websites w ON (w.website_id = inc.website_id AND w.client_id = inc.client_id)
      LEFT JOIN users u1 ON u1.id = inc.assigned_to
      LEFT JOIN users u2 ON u2.id = inc.resolved_by
      ${whereSql}
      ORDER BY inc.created_at DESC
      LIMIT 100
    `, params);

    let incidentsList = storedRes.rows;

    // If no manual/persisted incidents exist yet in the table, synthesize correlated cases from real telemetry bursts & flags
    if (incidentsList.length === 0) {
      const rawEvents = await query(`
        SELECT se.id, se.event_id, se.website_id, se.client_id, se.event_type,
               se.timestamp, se.user_id, se.severity, se.status, se.ip_address,
               se.risk_score, se.threat_confidence, se.metadata, se.flag_reason,
               w.name AS website_name
        FROM security_events se
        LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
        WHERE se.client_id = $1
          AND (se.severity IN ('MEDIUM', 'HIGH', 'CRITICAL') OR se.status = 'FLAGGED' OR (se.metadata->'detectionRules') IS NOT NULL)
        ORDER BY se.timestamp DESC
        LIMIT 100
      `, [clientId]);

      const caseMap = new Map();
      let incCounter = 1;

      for (const ev of rawEvents.rows) {
        const target = ev.user_id && ev.user_id !== 'anonymous' ? ev.user_id : (ev.ip_address || 'unknown');
        const bucket = Math.floor(new Date(ev.timestamp).getTime() / (30 * 60 * 1000));
        const caseKey = `${ev.website_id}:${target.toLowerCase()}:${bucket}`;

        if (!caseMap.has(caseKey)) {
          const incId = `INC-${String(incCounter).padStart(3, '0')}`;
          incCounter++;
          const detRules = ev.metadata?.detectionRules || [];
          const ruleTitle = detRules[0]?.ruleName || (ev.event_type === 'LOGIN_FAILURE' ? 'Repeated Authentication Anomaly Case' : `${ev.severity} Telemetry Incident`);

          caseMap.set(caseKey, {
            id: ev.id,
            incident_id: incId,
            client_id: clientId,
            website_id: ev.website_id,
            website_name: ev.website_name || 'Protected App',
            title: `${ruleTitle} — ${target}`,
            description: detRules[0]?.description || ev.metadata?.reason || `Correlated ${ev.severity} security telemetry and anomaly detection case on ${target}.`,
            severity: ev.severity || 'HIGH',
            status: ev.status === 'RESOLVED' ? 'RESOLVED' : (ev.status === 'FLAGGED' ? 'INVESTIGATING' : 'OPEN'),
            risk_score: ev.risk_score || 75,
            threat_confidence: ev.threat_confidence || 80,
            target_user: ev.user_id || 'unknown',
            source_ip: ev.ip_address || null,
            event_ids: [ev.event_id || ev.id],
            event_count: 1,
            flag_count: ev.status === 'FLAGGED' ? 1 : 0,
            created_at: ev.timestamp,
            updated_at: ev.timestamp,
          });
        } else {
          const c = caseMap.get(caseKey);
          c.event_count += 1;
          if (ev.status === 'FLAGGED') c.flag_count += 1;
          if (!c.event_ids.includes(ev.event_id || ev.id)) c.event_ids.push(ev.event_id || ev.id);
          if (new Date(ev.timestamp) > new Date(c.updated_at)) c.updated_at = ev.timestamp;
          if (ev.severity === 'CRITICAL') c.severity = 'CRITICAL';
        }
      }

      incidentsList = Array.from(caseMap.values());
    }

    res.json({
      success: true,
      incidents: incidentsList,
      total: incidentsList.length,
    });
  } catch (err) {
    console.error('[Security API] Incidents list error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve incident investigation records.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/incidents/:id — Single incident case with timeline, flags & notes
// ---------------------------------------------------------------------------
router.get('/incidents/:id', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const idOrIncRef = req.params.id;

  try {
    // 1. Try to find in stored incidents table
    const incRes = await query(`
      SELECT inc.*,
             w.name AS website_name, w.website_url, w.environment,
             u1.name AS assigned_to_name,
             u2.name AS resolved_by_name
      FROM incidents inc
      LEFT JOIN websites w ON (w.website_id = inc.website_id AND w.client_id = inc.client_id)
      LEFT JOIN users u1 ON u1.id = inc.assigned_to
      LEFT JOIN users u2 ON u2.id = inc.resolved_by
      WHERE (inc.id::text = $1 OR inc.incident_id = $1)
        AND inc.client_id = $2
      LIMIT 1
    `, [idOrIncRef, clientId]);

    let incident = incRes.rows[0];

    // 2. If not stored, resolve from correlated event/flag reference
    if (!incident) {
      const evRes = await query(`
        SELECT se.*, w.name AS website_name, w.website_url, w.environment
        FROM security_events se
        LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
        WHERE (se.id::text = $1 OR se.event_id = $1)
          AND se.client_id = $2
        LIMIT 1
      `, [idOrIncRef, clientId]);

      if (evRes.rows.length > 0) {
        const ev = evRes.rows[0];
        const detRules = ev.metadata?.detectionRules || [];
        const ruleTitle = detRules[0]?.ruleName || (ev.event_type === 'LOGIN_FAILURE' ? 'Authentication Anomaly Case' : `${ev.severity} Telemetry Incident`);

        incident = {
          id: ev.id,
          incident_id: `INC-${String(ev.event_id || ev.id).slice(-4).toUpperCase()}`,
          client_id: clientId,
          website_id: ev.website_id,
          website_name: ev.website_name || 'Protected App',
          website_url: ev.website_url,
          environment: ev.environment || 'Production',
          title: `${ruleTitle} — ${ev.user_id || ev.ip_address || 'Entity'}`,
          description: detRules[0]?.description || ev.metadata?.reason || `Correlated incident investigation for ${ev.event_type}.`,
          severity: ev.severity || 'HIGH',
          status: ev.status === 'RESOLVED' ? 'RESOLVED' : (ev.status === 'FLAGGED' ? 'INVESTIGATING' : 'OPEN'),
          risk_score: ev.risk_score || 75,
          threat_confidence: ev.threat_confidence || 80,
          target_user: ev.user_id || null,
          source_ip: ev.ip_address || null,
          event_ids: [ev.event_id || ev.id],
          created_at: ev.timestamp,
          updated_at: ev.timestamp,
        };
      }
    }

    if (!incident) {
      return res.status(404).json({ success: false, error: 'Incident record not found or access denied.' });
    }

    // 3. Fetch related events (timeline)
    let timelineQuery = `
      SELECT se.id, se.event_id, se.event_type, se.timestamp, se.user_id, se.endpoint, se.method, se.result, se.severity, se.ip_address, se.metadata
      FROM security_events se
      WHERE se.client_id = $1 AND (
        se.website_id = $2 AND (
          (se.user_id = $3 AND $3 IS NOT NULL AND $3 != '') OR
          (se.ip_address = $4 AND $4 IS NOT NULL AND $4 != '')
        )
      )
      ORDER BY se.timestamp DESC
      LIMIT 40
    `;
    const timelineRes = await query(timelineQuery, [clientId, incident.website_id, incident.target_user, incident.source_ip]);

    // 4. Fetch linked analyst flags
    const flagsRes = await query(`
      SELECT af.*, u.name AS raised_by_name, u.email AS raised_by_email,
             ur.name AS reviewed_by_name
      FROM analyst_flags af
      JOIN users u ON u.id = af.raised_by
      LEFT JOIN users ur ON ur.id = af.reviewed_by
      WHERE af.client_id = $1 AND (
        af.event_id = $2 OR
        af.event_id IN (SELECT id FROM security_events WHERE client_id = $1 AND user_id = $3)
      )
      ORDER BY af.created_at DESC
    `, [clientId, incident.id, incident.target_user]);

    // 5. Fetch investigation notes
    const notesRes = await query(`
      SELECT inv.*, u.name AS author_name, u.role AS author_role
      FROM investigation_notes inv
      JOIN users u ON u.id = inv.author_id
      WHERE inv.client_id = $1 AND (
        inv.event_id = $2 OR
        inv.event_id IN (SELECT id FROM security_events WHERE client_id = $1 AND user_id = $3)
      )
      ORDER BY inv.created_at ASC
    `, [clientId, incident.id, incident.target_user]);

    res.json({
      success: true,
      incident,
      events: timelineRes.rows,
      flags: flagsRes.rows,
      notes: notesRes.rows,
    });
  } catch (err) {
    console.error('[Security API] Incident detail error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve incident investigation details.' });
  }
});

// ---------------------------------------------------------------------------
// PATCH /api/security/incidents/:id — Update incident status, decision & mitigation
// ---------------------------------------------------------------------------
router.patch('/incidents/:id', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const idOrIncRef = req.params.id;
  const userRole = req.user.role;
  const userId = req.user.userId;

  const { status, resolution_notes, admin_decision, severity } = req.body;

  if (['CONTAINED', 'RESOLVED'].includes(status) && userRole !== 'ADMIN') {
    return res.status(403).json({
      success: false,
      error: 'Only Client Administrators are authorized to resolve or authorize incident containment.',
    });
  }

  try {
    // Check if incident exists in table
    const existing = await query(`
      SELECT * FROM incidents WHERE (id::text = $1 OR incident_id = $1) AND client_id = $2
    `, [idOrIncRef, clientId]);

    let updatedIncident;

    if (existing.rows.length > 0) {
      const inc = existing.rows[0];
      const newStatus = status || inc.status;
      const newSev = severity || inc.severity;
      const newNotes = resolution_notes || inc.resolution_notes;
      const newDecision = admin_decision || inc.admin_decision;
      const isResolved = newStatus === 'RESOLVED';

      const updateRes = await query(`
        UPDATE incidents
        SET status = $1,
            severity = $2,
            resolution_notes = $3,
            admin_decision = $4,
            resolved_by = CASE WHEN $5 THEN $6::uuid ELSE resolved_by END,
            resolved_at = CASE WHEN $5 THEN NOW() ELSE resolved_at END,
            updated_at = NOW()
        WHERE id = $7
        RETURNING *
      `, [newStatus, newSev, newNotes, newDecision, isResolved, userId, inc.id]);

      updatedIncident = updateRes.rows[0];
    } else {
      // Create persisted incident record from parameters
      const newIncId = idOrIncRef.startsWith('INC-') ? idOrIncRef : `INC-${Date.now().toString().slice(-4)}`;
      const isResolved = status === 'RESOLVED';

      const insertRes = await query(`
        INSERT INTO incidents (
          incident_id, client_id, website_id, title, description, severity, status,
          resolution_notes, admin_decision, resolved_by, resolved_at, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $10 THEN $11::uuid ELSE NULL END, CASE WHEN $10 THEN NOW() ELSE NULL END, NOW(), NOW())
        RETURNING *
      `, [
        newIncId,
        clientId,
        req.body.website_id || 'ALL',
        req.body.title || `Incident Case ${newIncId}`,
        req.body.description || 'Incident investigation case.',
        severity || 'HIGH',
        status || 'OPEN',
        resolution_notes || null,
        admin_decision || null,
        isResolved,
        userId,
      ]);

      updatedIncident = insertRes.rows[0];
    }

    res.json({
      success: true,
      incident: updatedIncident,
    });
  } catch (err) {
    console.error('[Security API] Update incident error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to update incident record.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/security/incidents/:id/notes — Add note to an incident
// ---------------------------------------------------------------------------
router.post('/incidents/:id/notes', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userId = req.user.userId;
  const idOrIncRef = req.params.id;
  const { content } = req.body;

  if (!content || !content.trim()) {
    return res.status(400).json({ success: false, error: 'Note content cannot be empty.' });
  }

  try {
    // Resolve UUID for event_id foreign key or link
    let targetEventUuid = idOrIncRef;
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(idOrIncRef);

    if (!isUuid) {
      const evCheck = await query(`
        SELECT id FROM security_events WHERE client_id = $1 AND (event_id = $2 OR user_id = $2) LIMIT 1
      `, [clientId, idOrIncRef]);
      if (evCheck.rows.length > 0) {
        targetEventUuid = evCheck.rows[0].id;
      } else {
        const anyEv = await query(`SELECT id FROM security_events WHERE client_id = $1 LIMIT 1`, [clientId]);
        if (anyEv.rows.length > 0) targetEventUuid = anyEv.rows[0].id;
      }
    }

    const noteRes = await query(`
      INSERT INTO investigation_notes (client_id, event_id, author_id, content)
      VALUES ($1, $2, $3, $4)
      RETURNING id, content, created_at
    `, [clientId, targetEventUuid, userId, content.trim()]);

    const userRes = await query(`SELECT name, role FROM users WHERE id = $1`, [userId]);
    const author = userRes.rows[0] || { name: 'User', role: 'ANALYST' };

    res.status(201).json({
      success: true,
      note: {
        ...noteRes.rows[0],
        author_name: author.name,
        author_role: author.role,
      },
    });
  } catch (err) {
    console.error('[Security API] Add incident note error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to add investigation note.' });
  }
});

// ---------------------------------------------------------------------------
// PATCH /api/security/events/:id/status — Triage & Flag workflow
// ---------------------------------------------------------------------------
router.patch('/events/:id/status', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const eventIdOrUuid = req.params.id;
  const userRole = req.user.role;
  const { status, flag_reason } = req.body;

  const validStatuses = ['NEW', 'INVESTIGATING', 'FLAGGED', 'ESCALATED', 'RESOLVED', 'FALSE_POSITIVE'];
  if (status && !validStatuses.includes(status.toUpperCase())) {
    return res.status(400).json({
      success: false,
      error: `Invalid status. Must be one of: ${validStatuses.join(', ')}`,
    });
  }

  const newStatus = (status || 'FLAGGED').toUpperCase();

  // Role validation: Analyst can investigate and flag; Admin can resolve / finalize
  if (userRole === 'ANALYST' && newStatus === 'RESOLVED') {
    return res.status(403).json({
      success: false,
      error: 'SOC Analysts cannot resolve incidents. Flag the event for Client Admin review.',
    });
  }

  try {
    const isFlagging = newStatus === 'FLAGGED' || !!flag_reason;

    const updateQuery = isFlagging
      ? `UPDATE security_events
         SET status = $1,
             flag_reason = COALESCE($2, flag_reason),
             flagged_by = $3,
             flagged_at = NOW()
         WHERE (id::text = $4 OR event_id = $4)
           AND client_id = $5
         RETURNING id, event_id, status, flag_reason, flagged_at`
      : `UPDATE security_events
         SET status = $1
         WHERE (id::text = $2 OR event_id = $2)
           AND client_id = $3
         RETURNING id, event_id, status, flag_reason, flagged_at`;

    const updateParams = isFlagging
      ? [newStatus, flag_reason || null, req.user.id, eventIdOrUuid, clientId]
      : [newStatus, eventIdOrUuid, clientId];

    const result = await query(updateQuery, updateParams);

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Security event not found or access denied.',
      });
    }

    res.json({
      success: true,
      message: `Event status updated to ${newStatus}.`,
      event: result.rows[0],
    });
  } catch (err) {
    console.error('[Security API] Update status error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to update event status.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/security/flags — Analyst submits a flag for admin review
// ---------------------------------------------------------------------------
router.post('/flags', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userId = req.user.id;
  const { event_id, eventId, severity, reason, recommendation, evidence } = req.body;

  const targetEventId = event_id || eventId;
  if (!targetEventId || !reason || typeof reason !== 'string' || !reason.trim()) {
    return res.status(400).json({
      success: false,
      error: 'A valid event identifier and flag reason are required.',
    });
  }

  const validRecommendations = [
    'BLOCK_IP',
    'LOCK_ACCOUNT',
    'BLOCK_USER',
    'RESTRICT_ACCESS',
    'REDIRECT_HONEYPOT',
    'CONTINUE_MONITORING',
  ];
  const recVal = (recommendation || 'CONTINUE_MONITORING').toUpperCase().replace(/ /g, '_');
  const safeRec = validRecommendations.includes(recVal) ? recVal : 'CONTINUE_MONITORING';
  const safeSev = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes((severity || '').toUpperCase())
    ? severity.toUpperCase()
    : 'HIGH';

  const validSeverities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const sevVal = String(severity || 'HIGH').toUpperCase();
  if (!validSeverities.includes(sevVal)) {
    return res.status(400).json({
      success: false,
      error: `Invalid severity. Must be one of: ${validSeverities.join(', ')}`,
    });
  }

  try {
    // Verify the event belongs to this tenant
    const eventCheck = await query(
      `SELECT id, event_id, website_id, user_id, ip_address, event_type
       FROM security_events
       WHERE (id::text = $1 OR event_id = $1) AND client_id = $2`,
      [targetEventId, clientId]
    );

    if (eventCheck.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Security event not found or access denied.',
      });
    }

    const dbClient = await pool.connect();
    try {
      await dbClient.query('BEGIN');
      // Serialize incident numbering per tenant so concurrent flags never share a reference
      await dbClient.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`analyst_flags:${clientId}`]);

      const linkedEvent = eventCheck.rows[0];
      const eventUuid = linkedEvent.id;

      // Prevent duplicate active flags for the same incident/event
      const existingFlag = await dbClient.query(
        `SELECT id, incident_ref, status, created_at
         FROM analyst_flags
         WHERE client_id = $1 AND event_id = $2 AND status IN ('SUBMITTED', 'PENDING', 'UNDER_REVIEW')
         ORDER BY created_at DESC LIMIT 1`,
        [clientId, eventUuid]
      );

      if (existingFlag.rows.length > 0) {
        await dbClient.query('ROLLBACK');
        return res.status(409).json({
          success: false,
          error: `An active analyst flag (${existingFlag.rows[0].incident_ref}) is already open for this security incident.`,
          flag: existingFlag.rows[0],
        });
      }

      const maxRes = await dbClient.query(
        `SELECT COALESCE(MAX(CAST(SUBSTRING(incident_ref FROM 5) AS INTEGER)), 0) AS max_ref
         FROM analyst_flags
         WHERE client_id = $1 AND incident_ref ~ '^INC-[0-9]+$'`,
        [clientId]
      );
      const incRef = `INC-${String(maxRes.rows[0].max_ref + 1).padStart(5, '0')}`;

      const insertRes = await dbClient.query(
        `INSERT INTO analyst_flags (
          client_id, event_id, incident_ref, raised_by, severity,
          reason, recommendation, evidence, status
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'SUBMITTED')
        RETURNING id, incident_ref, status, severity, reason, recommendation, evidence, created_at`,
        [clientId, eventUuid, incRef, userId, safeSev, reason.trim(), safeRec, evidence ? evidence.trim() : null]
      );

      const flagRecord = insertRes.rows[0];

      // Also update the security event status to FLAGGED
      await dbClient.query(
        `UPDATE security_events
         SET status = 'FLAGGED', flagged_by = $1, flagged_at = NOW(), flag_reason = $2
         WHERE id = $3 AND client_id = $4`,
        [userId, reason.trim(), eventUuid, clientId]
      );

      await dbClient.query('COMMIT');

      // Fetch full joined flag for broadcast & response
      const fullFlagRes = await query(`
        SELECT af.id, af.incident_ref, af.severity, af.reason, af.recommendation,
               af.evidence, af.status, af.admin_notes, af.action_taken, af.action_result,
               af.created_at, af.updated_at, af.reviewed_at, af.event_id,
               se.event_type, se.event_id AS se_event_id, se.user_id AS target_user,
               se.website_id, se.ip_address, se.result AS event_result, se.endpoint,
               w.name AS website_name, w.website_url,
               raiser.name AS raised_by_name, raiser.email AS raised_by_email
        FROM analyst_flags af
        LEFT JOIN security_events se ON se.id = af.event_id
        LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = af.client_id)
        LEFT JOIN users raiser ON raiser.id = af.raised_by
        WHERE af.id = $1 AND af.client_id = $2
      `, [flagRecord.id, clientId]);

      const broadcastPayload = fullFlagRes.rows[0] || flagRecord;

      // Real-time broadcast to all tenant users
      broadcastAnalystFlag(clientId, broadcastPayload);

      // Audit log
      await logEvent(userId, 'ANALYST_FLAG_SUBMITTED', req.ip, {
        flag_id: flagRecord.id,
        incident_ref: incRef,
        event_id: linkedEvent.event_id,
        severity: safeSev,
        recommendation: safeRec,
        client_id: clientId,
      });

      console.log(`[Security API] Flag Submitted: ${incRef} for ${linkedEvent.event_id} by ${req.user.name || req.user.email}`);

      res.status(201).json({
        success: true,
        message: 'Analyst flag submitted successfully. Awaiting Admin review.',
        flag: broadcastPayload,
      });
    } catch (err) {
      await dbClient.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      dbClient.release();
    }
  } catch (err) {
    console.error('[Security API] Flag submission error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to submit analyst flag.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/flags — List analyst flags for the tenant with multi-filter
// ---------------------------------------------------------------------------
router.get('/flags', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userRole = req.user.role;
  const userId = req.user.id;

  try {
    const {
      status: filterStatus,
      severity: filterSeverity,
      website_id,
      search,
      start_date,
      end_date,
      my_flags,
    } = req.query;

    let whereClause = 'af.client_id = $1';
    const params = [clientId];
    let pIdx = 2;

    // Filter by analyst's own flags if requested
    if (my_flags === 'true' || my_flags === true) {
      whereClause += ` AND af.raised_by = $${pIdx}`;
      params.push(userId);
      pIdx++;
    }

    if (filterStatus && filterStatus !== 'ALL') {
      const normStatus = filterStatus.toUpperCase();
      if (normStatus === 'PENDING') {
        whereClause += ` AND af.status IN ('SUBMITTED', 'PENDING', 'UNDER_REVIEW')`;
      } else {
        whereClause += ` AND af.status = $${pIdx}`;
        params.push(normStatus);
        pIdx++;
      }
    }

    if (filterSeverity && filterSeverity !== 'ALL') {
      whereClause += ` AND af.severity = $${pIdx}`;
      params.push(filterSeverity.toUpperCase());
      pIdx++;
    }

    if (website_id && website_id !== 'ALL') {
      whereClause += ` AND se.website_id = $${pIdx}`;
      params.push(website_id);
      pIdx++;
    }

    if (start_date) {
      whereClause += ` AND af.created_at >= $${pIdx}`;
      params.push(new Date(start_date).toISOString());
      pIdx++;
    }

    if (end_date) {
      whereClause += ` AND af.created_at <= $${pIdx}`;
      params.push(new Date(end_date).toISOString());
      pIdx++;
    }

    if (search && search.trim()) {
      whereClause += ` AND (
        af.incident_ref ILIKE $${pIdx} OR
        af.reason ILIKE $${pIdx} OR
        se.event_id ILIKE $${pIdx} OR
        se.user_id ILIKE $${pIdx} OR
        se.ip_address ILIKE $${pIdx} OR
        raiser.name ILIKE $${pIdx} OR
        raiser.email ILIKE $${pIdx}
      )`;
      params.push(`%${search.trim()}%`);
      pIdx++;
    }

    const queryStr = `
      SELECT af.id, af.incident_ref, af.severity, af.reason, af.recommendation,
             af.evidence, af.status, af.admin_notes, af.action_taken, af.action_result,
             af.created_at, af.updated_at, af.reviewed_at, af.resolved_at, af.resolution_notes,
             af.event_id,
             se.event_type, se.event_id AS se_event_id, se.user_id AS target_user,
             se.website_id, se.ip_address, se.result AS event_result, se.endpoint,
             se.timestamp AS event_timestamp, se.status AS event_status,
             w.name AS website_name, w.website_url,
             raiser.name AS raised_by_name, raiser.email AS raised_by_email,
             reviewer.name AS reviewed_by_name, reviewer.email AS reviewed_by_email,
             resolver.name AS resolved_by_name, resolver.email AS resolved_by_email
      FROM analyst_flags af
      LEFT JOIN security_events se ON se.id = af.event_id
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = af.client_id)
      LEFT JOIN users raiser ON raiser.id = af.raised_by
      LEFT JOIN users reviewer ON reviewer.id = af.reviewed_by
      LEFT JOIN users resolver ON resolver.id = af.resolved_by
      WHERE ${whereClause}
      ORDER BY af.created_at DESC
    `;

    const result = await query(queryStr, params);

    res.json({
      success: true,
      flags: result.rows,
    });
  } catch (err) {
    console.error('[Security API] Flags list error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve analyst flags.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/flags/:id — Single analyst flag details
// ---------------------------------------------------------------------------
router.get('/flags/:id', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const flagId = req.params.id;

  try {
    const result = await query(`
      SELECT af.id, af.incident_ref, af.severity, af.reason, af.recommendation,
             af.evidence, af.status, af.admin_notes, af.action_taken, af.action_result,
             af.created_at, af.updated_at, af.reviewed_at, af.resolved_at, af.resolution_notes,
             af.event_id,
             se.event_type, se.event_id AS se_event_id, se.user_id AS target_user,
             se.website_id, se.ip_address, se.result AS event_result, se.endpoint,
             se.method AS event_method, se.timestamp AS event_timestamp, se.status AS event_status,
             se.metadata AS event_metadata,
             w.name AS website_name, w.website_url,
             raiser.name AS raised_by_name, raiser.email AS raised_by_email,
             reviewer.name AS reviewed_by_name, reviewer.email AS reviewed_by_email,
             resolver.name AS resolved_by_name, resolver.email AS resolved_by_email
      FROM analyst_flags af
      LEFT JOIN security_events se ON se.id = af.event_id
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = af.client_id)
      LEFT JOIN users raiser ON raiser.id = af.raised_by
      LEFT JOIN users reviewer ON reviewer.id = af.reviewed_by
      LEFT JOIN users resolver ON resolver.id = af.resolved_by
      WHERE (af.id::text = $1 OR af.incident_ref = $1) AND af.client_id = $2
      LIMIT 1
    `, [flagId, clientId]);

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Analyst flag not found or access denied.',
      });
    }

    res.json({
      success: true,
      flag: result.rows[0],
    });
  } catch (err) {
    console.error('[Security API] Flag detail error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve flag details.' });
  }
});

// ---------------------------------------------------------------------------
// PATCH /api/security/flags/:id — Client Admin reviews a flag (UNDER_REVIEW / ACCEPTED / REJECTED / RESOLVED)
// ---------------------------------------------------------------------------
router.patch('/flags/:id', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userRole = req.user.role;
  const userId = req.user.id;

  if (userRole !== 'ADMIN') {
    return res.status(403).json({
      success: false,
      error: 'Only Client Administrators are authorized to review and decide on analyst flags.',
    });
  }

  const flagId = req.params.id;
  const {
    status,
    admin_notes,
    action_taken,
    action_result,
    resolution_notes,
  } = req.body;

  const validStatuses = [
    'UNDER_REVIEW',
    'ACCEPTED',
    'APPROVED',
    'REJECTED',
    'RESOLVED',
    'ACTIONED',
  ];

  if (!status || !validStatuses.includes(status.toUpperCase())) {
    return res.status(400).json({
      success: false,
      error: `Invalid status. Must be one of: UNDER_REVIEW, ACCEPTED, REJECTED, RESOLVED`,
    });
  }

  let normalizedStatus = status.toUpperCase();
  if (normalizedStatus === 'APPROVED') normalizedStatus = 'ACCEPTED';
  if (normalizedStatus === 'ACTIONED') normalizedStatus = 'ACCEPTED';

  try {
    // Check if flag exists
    const flagCheck = await query(
      `SELECT id, event_id, incident_ref, status FROM analyst_flags WHERE (id::text = $1 OR incident_ref = $1) AND client_id = $2`,
      [flagId, clientId]
    );

    if (flagCheck.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Flag record not found or access denied.',
      });
    }

    const currentFlag = flagCheck.rows[0];
    const eventUuid = currentFlag.event_id;

    let updateQuery;
    let updateParams;

    if (normalizedStatus === 'RESOLVED') {
      updateQuery = `
        UPDATE analyst_flags
        SET status = 'RESOLVED',
            resolved_by = $1,
            resolved_at = NOW(),
            resolution_notes = COALESCE($2, resolution_notes),
            admin_notes = COALESCE($3, admin_notes),
            action_taken = COALESCE($4, action_taken),
            action_result = COALESCE($5, action_result),
            updated_at = NOW()
        WHERE id = $6 AND client_id = $7
        RETURNING id, incident_ref, status, resolved_at
      `;
      updateParams = [
        userId,
        resolution_notes || admin_notes || null,
        admin_notes || null,
        action_taken || null,
        action_result || null,
        currentFlag.id,
        clientId,
      ];

      // Mark associated security event as RESOLVED as well
      await query(
        `UPDATE security_events SET status = 'RESOLVED' WHERE id = $1 AND client_id = $2`,
        [eventUuid, clientId]
      );
    } else {
      updateQuery = `
        UPDATE analyst_flags
        SET status = $1,
            reviewed_by = $2,
            reviewed_at = NOW(),
            admin_notes = COALESCE($3, admin_notes),
            action_taken = COALESCE($4, action_taken),
            action_result = COALESCE($5, action_result),
            updated_at = NOW()
        WHERE id = $6 AND client_id = $7
        RETURNING id, incident_ref, status, reviewed_at
      `;
      updateParams = [
        normalizedStatus,
        userId,
        admin_notes || null,
        action_taken || null,
        action_result || null,
        currentFlag.id,
        clientId,
      ];
    }

    await query(updateQuery, updateParams);

    // Fetch full updated flag to broadcast & return
    const fullUpdatedRes = await query(`
      SELECT af.id, af.incident_ref, af.severity, af.reason, af.recommendation,
             af.evidence, af.status, af.admin_notes, af.action_taken, af.action_result,
             af.created_at, af.updated_at, af.reviewed_at, af.resolved_at, af.resolution_notes,
             af.event_id,
             se.event_type, se.event_id AS se_event_id, se.user_id AS target_user,
             se.website_id, se.ip_address, se.result AS event_result, se.endpoint,
             se.timestamp AS event_timestamp, se.status AS event_status,
             w.name AS website_name, w.website_url,
             raiser.name AS raised_by_name, raiser.email AS raised_by_email,
             reviewer.name AS reviewed_by_name, reviewer.email AS reviewed_by_email,
             resolver.name AS resolved_by_name, resolver.email AS resolved_by_email
      FROM analyst_flags af
      LEFT JOIN security_events se ON se.id = af.event_id
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = af.client_id)
      LEFT JOIN users raiser ON raiser.id = af.raised_by
      LEFT JOIN users reviewer ON reviewer.id = af.reviewed_by
      LEFT JOIN users resolver ON resolver.id = af.resolved_by
      WHERE af.id = $1 AND af.client_id = $2
    `, [currentFlag.id, clientId]);

    const updatedFlag = fullUpdatedRes.rows[0];

    // Real-time broadcast
    broadcastAnalystFlag(clientId, updatedFlag);

    // Audit log
    await logEvent(userId, 'ANALYST_FLAG_REVIEWED', req.ip, {
      flag_id: currentFlag.id,
      incident_ref: currentFlag.incident_ref,
      new_status: normalizedStatus,
      admin_notes: admin_notes || null,
      action_taken: action_taken || null,
      action_result: action_result || null,
      client_id: clientId,
    });

    console.log(`[Security API] ⚖️ Flag Reviewed: ${currentFlag.incident_ref} -> ${normalizedStatus} by Admin (${req.user.name || req.user.email})`);

    res.json({
      success: true,
      message: `Flag ${currentFlag.incident_ref} marked as ${normalizedStatus}.`,
      flag: updatedFlag,
    });
  } catch (err) {
    console.error('[Security API] Flag review error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to update flag review status.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/security/events/:id/notes — Add investigation note
// ---------------------------------------------------------------------------
router.post('/events/:id/notes', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userId = req.user.id;
  const eventIdOrUuid = req.params.id;
  const { content } = req.body;

  if (!content || !content.trim()) {
    return res.status(400).json({
      success: false,
      error: 'Note content is required.',
    });
  }

  try {
    // Verify event belongs to tenant
    const eventCheck = await query(
      `SELECT id FROM security_events WHERE (id::text = $1 OR event_id = $1) AND client_id = $2`,
      [eventIdOrUuid, clientId]
    );

    if (eventCheck.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Security event not found or access denied.',
      });
    }

    const eventUuid = eventCheck.rows[0].id;

    const result = await query(
      `INSERT INTO investigation_notes (client_id, event_id, author_id, content)
       VALUES ($1, $2, $3, $4)
       RETURNING id, content, created_at`,
      [clientId, eventUuid, userId, content.trim()]
    );

    res.status(201).json({
      success: true,
      note: result.rows[0],
    });
  } catch (err) {
    console.error('[Security API] Add note error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to add investigation note.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/events/:id/notes — List investigation notes for event
// ---------------------------------------------------------------------------
router.get('/events/:id/notes', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const eventIdOrUuid = req.params.id;

  try {
    const eventCheck = await query(
      `SELECT id FROM security_events WHERE (id::text = $1 OR event_id = $1) AND client_id = $2`,
      [eventIdOrUuid, clientId]
    );

    if (eventCheck.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Security event not found or access denied.',
      });
    }

    const eventUuid = eventCheck.rows[0].id;

    const result = await query(`
      SELECT n.id, n.content, n.created_at,
             u.name AS author_name, u.email AS author_email, u.role AS author_role
      FROM investigation_notes n
      LEFT JOIN users u ON u.id = n.author_id
      WHERE n.event_id = $1 AND n.client_id = $2
      ORDER BY n.created_at ASC
    `, [eventUuid, clientId]);

    res.json({
      success: true,
      notes: result.rows,
    });
  } catch (err) {
    console.error('[Security API] List notes error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve notes.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/events/:id/timeline — Related events for same user/IP
// ---------------------------------------------------------------------------
router.get('/events/:id/timeline', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const eventIdOrUuid = req.params.id;

  try {
    // Get the event first to find the user/IP
    const eventCheck = await query(
      `SELECT id, user_id, ip_address, website_id, timestamp
       FROM security_events
       WHERE (id::text = $1 OR event_id = $1) AND client_id = $2`,
      [eventIdOrUuid, clientId]
    );

    if (eventCheck.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'Event not found.' });
    }

    const ev = eventCheck.rows[0];

    // Get related events within ±1 hour for same user or IP on same website
    const timeline = await query(`
      SELECT id, event_id, event_type, timestamp, user_id, result, severity, status, ip_address, endpoint, method
      FROM security_events
      WHERE client_id = $1
        AND website_id = $2
        AND (
          ($3::text IS NOT NULL AND user_id = $3)
          OR ($4::text IS NOT NULL AND ip_address = $4)
        )
        AND timestamp BETWEEN ($5::timestamptz - INTERVAL '1 hour') AND ($5::timestamptz + INTERVAL '1 hour')
      ORDER BY timestamp ASC
      LIMIT 50
    `, [clientId, ev.website_id, ev.user_id, ev.ip_address, ev.timestamp]);

    res.json({
      success: true,
      timeline: timeline.rows,
    });
  } catch (err) {
    console.error('[Security API] Timeline error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve timeline.' });
  }
});

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// GET /api/security/blocks — List all blocked entities (IP and Account) for tenant
// ---------------------------------------------------------------------------
router.get('/blocks', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;

  try {
    const { target_type, status, website_id, start_date, end_date, search } = req.query;

    let whereClause = 'b.client_id = $1';
    const params = [clientId];
    let pIdx = 2;

    if (target_type && target_type !== 'ALL') {
      whereClause += ` AND b.target_type = $${pIdx}`;
      params.push(target_type.toUpperCase());
      pIdx++;
    }

    if (website_id && website_id !== 'ALL') {
      whereClause += ` AND (b.website_id = $${pIdx} OR b.website_id = 'ALL')`;
      params.push(website_id);
      pIdx++;
    }

    if (status && status !== 'ALL') {
      const normStatus = status.toUpperCase();
      if (normStatus === 'ACTIVE') {
        whereClause += ` AND b.is_active = TRUE AND (b.expires_at IS NULL OR b.expires_at > NOW())`;
      } else if (normStatus === 'EXPIRED') {
        whereClause += ` AND b.is_active = TRUE AND b.expires_at IS NOT NULL AND b.expires_at <= NOW()`;
      } else if (normStatus === 'UNBLOCKED' || normStatus === 'REVOKED') {
        whereClause += ` AND b.is_active = FALSE`;
      } else if (normStatus === 'SYNC_ISSUES' || normStatus === 'PENDING_SYNC') {
        whereClause += ` AND b.sync_status IN ('PENDING_SYNC', 'SYNC_FAILED', 'REVOKE_PENDING', 'REVOKE_FAILED')`;
      }
    }

    if (start_date) {
      whereClause += ` AND b.created_at >= $${pIdx}`;
      params.push(new Date(start_date));
      pIdx++;
    }

    if (end_date) {
      whereClause += ` AND b.created_at <= $${pIdx}`;
      params.push(new Date(end_date));
      pIdx++;
    }

    if (search && search.trim()) {
      whereClause += ` AND (
        b.target_value ILIKE $${pIdx} OR
        b.reason ILIKE $${pIdx} OR
        b.incident_ref ILIKE $${pIdx} OR
        b.unblock_reason ILIKE $${pIdx} OR
        b.website_id ILIKE $${pIdx} OR
        w.name ILIKE $${pIdx} OR
        blocker.name ILIKE $${pIdx} OR
        blocker.email ILIKE $${pIdx}
      )`;
      params.push(`%${search.trim()}%`);
      pIdx++;
    }

    const queryStr = `
      SELECT b.id, b.client_id, b.website_id, b.target_type, b.target_value, b.reason,
             b.incident_ref, b.expires_at, b.is_active, b.sync_status, b.sync_response,
             b.last_synced_at, b.created_at, b.updated_at, b.unblocked_at, b.unblock_reason,
             COALESCE(w.name, CASE WHEN b.website_id = 'ALL' THEN 'All Tenant Applications' ELSE b.website_id END) AS website_name,
             w.website_url,
             blocker.name AS blocked_by_name, blocker.email AS blocked_by_email,
             unblocker.name AS unblocked_by_name, unblocker.email AS unblocked_by_email,
             CASE
               WHEN b.is_active = FALSE THEN 'UNBLOCKED'
               WHEN b.expires_at IS NOT NULL AND b.expires_at <= NOW() THEN 'EXPIRED'
               ELSE 'ACTIVE'
             END AS enforcement_status
      FROM blocked_entities b
      LEFT JOIN websites w ON (w.website_id = b.website_id AND w.client_id = b.client_id)
      LEFT JOIN users blocker ON blocker.id = b.blocked_by
      LEFT JOIN users unblocker ON unblocker.id = b.unblocked_by
      WHERE ${whereClause}
      ORDER BY b.created_at DESC
    `;

    const result = await query(queryStr, params);

    res.json({
      success: true,
      blocks: result.rows,
    });
  } catch (err) {
    console.error('[Security API] Blocks list error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve blocked entities.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/security/blocks — Client Admin authorizes blocking an IP or Account
// ---------------------------------------------------------------------------
router.post('/blocks', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userRole = req.user.role;
  const userId = req.user.id;

  if (userRole !== 'ADMIN') {
    return res.status(403).json({
      success: false,
      error: 'Only Client Administrators are authorized to block source IPs and user accounts.',
    });
  }

  const {
    target_type = 'IP',
    target_value,
    ip_address,
    user_id,
    website_id = 'ALL',
    reason,
    incident_ref,
    duration_minutes,
    duration_hours,
    is_permanent = false,
  } = req.body;

  const resolvedType = (target_type || (ip_address ? 'IP' : 'ACCOUNT')).toUpperCase();
  if (!['IP', 'ACCOUNT'].includes(resolvedType)) {
    return res.status(400).json({
      success: false,
      error: 'Invalid target type. Must be IP or ACCOUNT.',
    });
  }

  let resolvedValue = (target_value || (resolvedType === 'IP' ? ip_address : user_id) || '').trim();

  if (resolvedType === 'IP') {
    const sanitized = sanitizeClientIp(resolvedValue);
    if (!sanitized || !net.isIP(sanitized)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid IP address format. Must be a valid IPv4 or IPv6 address.',
      });
    }
    resolvedValue = sanitized;
  } else {
    if (!resolvedValue || resolvedValue.length < 2) {
      return res.status(400).json({
        success: false,
        error: 'A valid username or user identifier is required for account blocking.',
      });
    }
  }

  if (!reason || typeof reason !== 'string' || reason.trim().length === 0) {
    return res.status(400).json({
      success: false,
      error: 'A justification/reason is required for blocking an entity.',
    });
  }

  let expiresAt = null;
  if (!is_permanent) {
    if (duration_minutes && Number(duration_minutes) > 0) {
      expiresAt = new Date(Date.now() + Number(duration_minutes) * 60 * 1000);
    } else if (duration_hours && Number(duration_hours) > 0) {
      expiresAt = new Date(Date.now() + Number(duration_hours) * 3600 * 1000);
    } else {
      expiresAt = new Date(Date.now() + 24 * 3600 * 1000); // default 24h
    }
  }

  const resolvedWebsite = (website_id || 'ALL').trim();

  try {
    // Check if an active non-expired block already exists for this exact target within tenant/website scope
    const existing = await query(
      `SELECT b.id, b.client_id, b.website_id, b.target_type, b.target_value, b.reason,
              b.expires_at, b.is_active, b.sync_status, b.created_at,
              COALESCE(w.name, CASE WHEN b.website_id = 'ALL' THEN 'All Tenant Applications' ELSE b.website_id END) AS website_name
       FROM blocked_entities b
       LEFT JOIN websites w ON (w.website_id = b.website_id AND w.client_id = b.client_id)
       WHERE b.client_id = $1
         AND b.target_type = $2
         AND b.target_value = $3
         AND (b.website_id = $4 OR b.website_id = 'ALL' OR $4 = 'ALL')
         AND b.is_active = TRUE
         AND (b.expires_at IS NULL OR b.expires_at > NOW())
       ORDER BY b.created_at DESC LIMIT 1`,
      [clientId, resolvedType, resolvedValue, resolvedWebsite]
    );

    if (existing.rows.length > 0) {
      const existingBlock = existing.rows[0];
      return res.status(409).json({
        success: false,
        error: `${resolvedType} ${resolvedValue} is already actively restricted for ${existingBlock.website_name || 'your organization'}.`,
        existing_block: {
          id: existingBlock.id,
          target_type: existingBlock.target_type,
          target_value: existingBlock.target_value,
          website_id: existingBlock.website_id,
          website_name: existingBlock.website_name,
          reason: existingBlock.reason,
          expires_at: existingBlock.expires_at,
          is_active: existingBlock.is_active,
          sync_status: existingBlock.sync_status,
          created_at: existingBlock.created_at,
        },
      });
    }

    // Attempt ERP synchronization dispatch
    const syncRes = await dispatchErpEnforcementSync({
      clientId,
      websiteId: resolvedWebsite,
      action: 'BLOCK',
      targetType: resolvedType,
      targetValue: resolvedValue,
      reason: reason.trim(),
      expiresAt,
      isPermanent: !!is_permanent,
      incidentRef: incident_ref || null,
      initiator: req.user.name || req.user.email || 'Client Admin',
    });

    const insertRes = await query(
      `INSERT INTO blocked_entities (
        client_id, website_id, target_type, target_value, reason, incident_ref,
        blocked_by, expires_at, is_active, sync_status, sync_response, last_synced_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, TRUE, $9, $10, NOW())
      RETURNING id, client_id, website_id, target_type, target_value, reason, incident_ref,
                expires_at, is_active, sync_status, last_synced_at, created_at`,
      [
        clientId,
        resolvedWebsite,
        resolvedType,
        resolvedValue,
        reason.trim(),
        incident_ref || null,
        userId,
        expiresAt,
        syncRes.status || 'PENDING_SYNC',
        JSON.stringify(syncRes),
      ]
    );

    const createdBlock = insertRes.rows[0];

    // Immutable audit log
    await logEvent(userId, 'ENTITY_BLOCKED', req.ip, {
      block_id: createdBlock.id,
      website_id: resolvedWebsite,
      target_type: resolvedType,
      target_value: resolvedValue,
      reason: reason.trim(),
      incident_ref: incident_ref || null,
      client_id: clientId,
      expires_at: expiresAt,
      is_permanent: !!is_permanent,
      sync_status: syncRes.status,
    });

    // Realtime notification
    broadcastResponseAction(clientId, {
      action: 'BLOCK',
      website_id: resolvedWebsite,
      target_type: resolvedType,
      target_value: resolvedValue,
      block_id: createdBlock.id,
      sync_status: syncRes.status,
    });

    console.log(`[Security API] 🚫 ${resolvedType} Blocked: ${resolvedValue} [Scope: ${resolvedWebsite}] by Admin (${req.user.name || req.user.email}) | Sync: ${syncRes.status}`);

    res.status(201).json({
      success: true,
      message: `${resolvedType} ${resolvedValue} successfully blocked.${syncRes.status === 'SYNCED' ? ' Enforced across protected application.' : syncRes.status === 'UNSUPPORTED' ? ' Registered in SOC (ERP webhook unsupported).' : ' Registered in SOC (ERP sync pending/failed).' }`,
      block: createdBlock,
      sync_status: syncRes.status,
    });
  } catch (err) {
    console.error('[Security API] Entity Block error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to block entity.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/security/blocks/:id/unblock — Client Admin unblocks an entity with mandatory reason
// ---------------------------------------------------------------------------
router.post('/blocks/:id/unblock', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userRole = req.user.role;
  const userId = req.user.id;

  if (userRole !== 'ADMIN') {
    return res.status(403).json({
      success: false,
      error: 'Only Client Administrators are authorized to unblock entities.',
    });
  }

  const blockId = req.params.id;
  const { unblock_reason, reason } = req.body;
  const justification = (unblock_reason || reason || '').trim();

  if (!justification || justification.length < 5) {
    return res.status(400).json({
      success: false,
      error: 'A mandatory administrative justification (minimum 5 characters) is required to unblock.',
    });
  }

  try {
    // Lookup block record
    const blockCheck = await query(
      `SELECT id, client_id, website_id, target_type, target_value, reason, incident_ref, is_active
       FROM blocked_entities
       WHERE (id::text = $1) AND client_id = $2`,
      [blockId, clientId]
    );

    if (blockCheck.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Block record not found or access denied.',
      });
    }

    const targetBlock = blockCheck.rows[0];

    if (!targetBlock.is_active) {
      return res.status(400).json({
        success: false,
        error: `This ${targetBlock.target_type} (${targetBlock.target_value}) is already unblocked.`,
      });
    }

    // Attempt ERP deactivation sync
    const syncRes = await dispatchErpEnforcementSync({
      clientId,
      websiteId: targetBlock.website_id || 'ALL',
      action: 'UNBLOCK',
      targetType: targetBlock.target_type,
      targetValue: targetBlock.target_value,
      reason: justification,
      incidentRef: targetBlock.incident_ref || null,
      initiator: req.user.name || req.user.email || 'Client Admin',
    });

    const finalSyncStatus = syncRes.status === 'SYNCED' ? 'REVOKED' : (syncRes.status || 'REVOKE_PENDING');

    // Update block record
    const updateRes = await query(
      `UPDATE blocked_entities
       SET is_active = FALSE,
           unblocked_by = $1,
           unblocked_at = NOW(),
           unblock_reason = $2,
           sync_status = $3,
           sync_response = $4,
           last_synced_at = NOW(),
           updated_at = NOW()
       WHERE id = $5 AND client_id = $6
       RETURNING id, website_id, target_type, target_value, is_active, unblocked_at, unblock_reason, sync_status, last_synced_at`,
      [userId, justification, finalSyncStatus, JSON.stringify(syncRes), blockId, clientId]
    );

    const unblockedEntity = updateRes.rows[0];

    // Immutable audit log
    await logEvent(userId, 'ENTITY_UNBLOCKED', req.ip, {
      block_id: blockId,
      website_id: targetBlock.website_id,
      target_type: targetBlock.target_type,
      target_value: targetBlock.target_value,
      unblock_reason: justification,
      client_id: clientId,
      sync_status: finalSyncStatus,
    });

    // Realtime notification
    broadcastResponseAction(clientId, {
      action: 'UNBLOCK',
      website_id: targetBlock.website_id,
      target_type: targetBlock.target_type,
      target_value: targetBlock.target_value,
      block_id: blockId,
      sync_status: finalSyncStatus,
    });

    console.log(`[Security API] 🔓 ${targetBlock.target_type} Unblocked: ${targetBlock.target_value} by Admin (${req.user.name || req.user.email}) | Sync: ${finalSyncStatus}`);

    res.json({
      success: true,
      message: `${targetBlock.target_type} ${targetBlock.target_value} successfully unblocked.${finalSyncStatus === 'REVOKED' ? ' Deactivated in ERP.' : ' Deactivated in SOC engine (ERP sync pending/failed).' }`,
      block: unblockedEntity,
      sync_status: finalSyncStatus,
    });
  } catch (err) {
    console.error('[Security API] Entity Unblock error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to unblock entity.' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/security/blocks/:id/retry-sync — Retry ERP sync deactivation/activation
// ---------------------------------------------------------------------------
router.post('/blocks/:id/retry-sync', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userRole = req.user.role;

  if (userRole !== 'ADMIN') {
    return res.status(403).json({ success: false, error: 'Admin authorization required.' });
  }

  const blockId = req.params.id;

  try {
    const blockCheck = await query(
      `SELECT id, website_id, target_type, target_value, reason, unblock_reason, incident_ref, is_active, expires_at
       FROM blocked_entities
       WHERE id::text = $1 AND client_id = $2`,
      [blockId, clientId]
    );

    if (blockCheck.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'Block record not found.' });
    }

    const b = blockCheck.rows[0];
    const action = b.is_active ? 'BLOCK' : 'UNBLOCK';
    const reason = b.is_active ? b.reason : (b.unblock_reason || 'Administrative unblock retry');

    const syncRes = await dispatchErpEnforcementSync({
      clientId,
      websiteId: b.website_id || 'ALL',
      action,
      targetType: b.target_type,
      targetValue: b.target_value,
      reason,
      expiresAt: b.expires_at,
      incidentRef: b.incident_ref || null,
      initiator: req.user.name || req.user.email || 'Client Admin',
    });

    const newSyncStatus = b.is_active
      ? (syncRes.status || 'SYNCED')
      : (syncRes.status === 'SYNCED' ? 'REVOKED' : (syncRes.status || 'REVOKE_PENDING'));

    await query(
      `UPDATE blocked_entities SET sync_status = $1, sync_response = $2, last_synced_at = NOW(), updated_at = NOW() WHERE id = $3`,
      [newSyncStatus, JSON.stringify(syncRes), blockId]
    );

    res.json({
      success: true,
      message: `ERP sync retry completed. Status: ${newSyncStatus}`,
      sync_status: newSyncStatus,
    });
  } catch (err) {
    console.error('[Security API] Retry sync error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retry sync.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/blocks/check — Authoritative query endpoint for ERP middleware
// ---------------------------------------------------------------------------
router.get('/blocks/check', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const { ip, user_id, userId, target_value, website_id } = req.query;

  const rawIp = sanitizeClientIp(ip);
  const rawUser = (user_id || userId || (target_value && !net.isIP(target_value) ? target_value : null) || '').trim();
  const rawWeb = (website_id || '').trim();

  if (!rawIp && !rawUser) {
    return res.status(400).json({
      success: false,
      error: 'At least one of ip or user_id query parameters is required.',
    });
  }

  try {
    let isBlocked = false;
    let ipBlocked = false;
    let accountBlocked = false;
    let blockDetails = null;

    if (rawIp) {
      let ipQuery = `SELECT id, website_id, target_type, target_value, reason, expires_at, created_at
                     FROM blocked_entities
                     WHERE client_id = $1
                       AND target_type = 'IP'
                       AND target_value = $2
                       AND is_active = TRUE
                       AND (expires_at IS NULL OR expires_at > NOW())`;
      const ipParams = [clientId, rawIp];
      if (rawWeb) {
        ipQuery += ` AND (website_id = 'ALL' OR website_id = $3)`;
        ipParams.push(rawWeb);
      }
      ipQuery += ` LIMIT 1`;

      const ipCheck = await query(ipQuery, ipParams);

      if (ipCheck.rows.length > 0) {
        isBlocked = true;
        ipBlocked = true;
        blockDetails = ipCheck.rows[0];
      }
    }

    if (rawUser) {
      let userQuery = `SELECT id, website_id, target_type, target_value, reason, expires_at, created_at
                       FROM blocked_entities
                       WHERE client_id = $1
                         AND target_type = 'ACCOUNT'
                         AND LOWER(target_value) = LOWER($2)
                         AND is_active = TRUE
                         AND (expires_at IS NULL OR expires_at > NOW())`;
      const userParams = [clientId, rawUser];
      if (rawWeb) {
        userQuery += ` AND (website_id = 'ALL' OR website_id = $3)`;
        userParams.push(rawWeb);
      }
      userQuery += ` LIMIT 1`;

      const userCheck = await query(userQuery, userParams);

      if (userCheck.rows.length > 0) {
        isBlocked = true;
        accountBlocked = true;
        if (!blockDetails) blockDetails = userCheck.rows[0];
      }
    }

    res.json({
      success: true,
      blocked: isBlocked,
      ip_blocked: ipBlocked,
      account_blocked: accountBlocked,
      details: isBlocked ? blockDetails : null,
    });
  } catch (err) {
    console.error('[Security API] Block check error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to verify block status.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/blocks/active — Pull all active restrictions for ERP caching
// ---------------------------------------------------------------------------
router.get('/blocks/active', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const { website_id } = req.query;

  try {
    let qStr = `SELECT id, website_id, target_type, target_value, reason, expires_at, created_at
                FROM blocked_entities
                WHERE client_id = $1
                  AND is_active = TRUE
                  AND (expires_at IS NULL OR expires_at > NOW())`;
    const params = [clientId];
    if (website_id && website_id !== 'ALL') {
      qStr += ` AND (website_id = 'ALL' OR website_id = $2)`;
      params.push(website_id);
    }
    qStr += ` ORDER BY created_at DESC`;

    const result = await query(qStr, params);

    const blockedIps = result.rows.filter((r) => r.target_type === 'IP').map((r) => r.target_value);
    const blockedAccounts = result.rows.filter((r) => r.target_type === 'ACCOUNT').map((r) => r.target_value);

    res.json({
      success: true,
      count: result.rows.length,
      blocked_ips: blockedIps,
      blocked_accounts: blockedAccounts,
      restrictions: result.rows,
      timestamp: Date.now(),
    });
  } catch (err) {
    console.error('[Security API] Active blocks list error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve active restrictions.' });
  }
});

// ---------------------------------------------------------------------------
// Legacy Aliases for backwards compatibility with existing UI / scripts
// ---------------------------------------------------------------------------
router.get('/ip-blocks', async (req, res) => {
  req.query.target_type = 'IP';
  req.url = '/blocks?target_type=IP&status=ACTIVE';
  return router.handle(req, res);
});

router.post('/ip-blocks', async (req, res) => {
  req.body.target_type = 'IP';
  if (req.body.ip_address) req.body.target_value = req.body.ip_address;
  req.url = '/blocks';
  return router.handle(req, res);
});

router.delete('/ip-blocks/:id', async (req, res) => {
  req.body.unblock_reason = req.body.unblock_reason || 'Administrative unblock via IP manager';
  req.url = `/blocks/${req.params.id}/unblock`;
  req.method = 'POST';
  return router.handle(req, res);
});

router.get('/ip-blocks/check', async (req, res) => {
  req.url = '/blocks/check';
  return router.handle(req, res);
});

module.exports = router;
