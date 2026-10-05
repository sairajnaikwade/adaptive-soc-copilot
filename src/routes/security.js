'use strict';
/**
 * security.js — Client Admin & Analyst Security Telemetry API
 *
 * Exclusively guarded by authenticateToken + requireRole('ADMIN', 'ANALYST').
 * Enforces strict multi-tenant isolation on every query via req.user.clientId.
 * Super Admins are platform administrators and do not access tenant security logs.
 */
const express = require('express');
const { query } = require('../db/pool');
const { authenticateToken, requireRole } = require('../middleware/auth');
const { ensureSecurityEventsSchema, sanitizeMetadata } = require('../services/securityEventService');

const router = express.Router();

// Role Guard: Only Client ADMIN and SOC ANALYST
router.use(authenticateToken, requireRole('ADMIN', 'ANALYST'));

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
             COUNT(se.id) AS event_count
      FROM websites w
      LEFT JOIN security_events se ON (se.website_id = w.website_id AND se.client_id = w.client_id)
      WHERE w.client_id = $1
      GROUP BY w.id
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

    // Allowed sort columns
    const sortColumns = {
      timestamp: 'se.timestamp',
      severity: 'se.severity',
      event_type: 'se.event_type',
      result: 'se.result',
      status: 'se.status',
    };
    const sortCol = sortColumns[sort_by] || 'se.timestamp';
    const sortOrder = (order || '').toUpperCase() === 'ASC' ? 'ASC' : 'DESC';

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
             w.name AS website_name, w.website_url,
             u.name AS flagged_by_name, u.email AS flagged_by_email
      FROM security_events se
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = se.client_id)
      LEFT JOIN users u ON u.id = se.flagged_by
      WHERE ${whereClause}
      ORDER BY ${sortCol} ${sortOrder}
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
// PATCH /api/security/events/:id/status — Triage & Flag workflow
// ---------------------------------------------------------------------------
router.patch('/events/:id/status', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const eventIdOrUuid = req.params.id;
  const userRole = req.user.role;
  const { status, flag_reason } = req.body;

  const validStatuses = ['NEW', 'INVESTIGATING', 'FLAGGED', 'RESOLVED'];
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
  const { event_id, severity, reason, recommendation, evidence } = req.body;

  if (!event_id || !reason) {
    return res.status(400).json({
      success: false,
      error: 'event_id and reason are required.',
    });
  }

  const validRecommendations = ['BLOCK_USER', 'LOCK_ACCOUNT', 'RESTRICT_ACCESS', 'REDIRECT_HONEYPOT', 'CONTINUE_MONITORING'];
  const recVal = (recommendation || 'CONTINUE_MONITORING').toUpperCase().replace(/ /g, '_');
  if (!validRecommendations.includes(recVal)) {
    return res.status(400).json({
      success: false,
      error: `Invalid recommendation. Must be one of: ${validRecommendations.join(', ')}`,
    });
  }

  try {
    // Verify the event belongs to this tenant
    const eventCheck = await query(
      `SELECT id, event_id FROM security_events WHERE id::text = $1 AND client_id = $2`,
      [event_id, clientId]
    );

    if (eventCheck.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Security event not found or access denied.',
      });
    }

    // Generate incident reference
    const countRes = await query(
      `SELECT COUNT(*) AS cnt FROM analyst_flags WHERE client_id = $1`,
      [clientId]
    );
    const incRef = `INC-${String(parseInt(countRes.rows[0].cnt || '0', 10) + 1).padStart(5, '0')}`;

    const insertRes = await query(
      `INSERT INTO analyst_flags (client_id, event_id, incident_ref, raised_by, severity, reason, recommendation, evidence)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING id, incident_ref, status, created_at`,
      [clientId, event_id, incRef, userId, (severity || 'HIGH').toUpperCase(), reason, recVal, evidence || null]
    );

    // Also update the security event status to FLAGGED
    await query(
      `UPDATE security_events SET status = 'FLAGGED', flagged_by = $1, flagged_at = NOW(), flag_reason = $2
       WHERE id::text = $3 AND client_id = $4`,
      [userId, reason, event_id, clientId]
    );

    res.status(201).json({
      success: true,
      message: 'Flag submitted successfully. Awaiting admin review.',
      flag: insertRes.rows[0],
    });
  } catch (err) {
    console.error('[Security API] Flag submission error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to submit flag.' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/security/flags — List analyst flags for the tenant
// ---------------------------------------------------------------------------
router.get('/flags', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userRole = req.user.role;
  const userId = req.user.id;

  try {
    const { status: filterStatus } = req.query;

    let whereClause = 'af.client_id = $1';
    const params = [clientId];
    let pIdx = 2;

    // Analysts see only their own flags; Admins see all
    if (userRole === 'ANALYST') {
      whereClause += ` AND af.raised_by = $${pIdx}`;
      params.push(userId);
      pIdx++;
    }

    if (filterStatus && filterStatus !== 'ALL') {
      whereClause += ` AND af.status = $${pIdx}`;
      params.push(filterStatus.toUpperCase());
      pIdx++;
    }

    const result = await query(`
      SELECT af.id, af.incident_ref, af.severity, af.reason, af.recommendation,
             af.evidence, af.status, af.admin_notes, af.created_at, af.updated_at,
             af.reviewed_at, af.event_id,
             se.event_type, se.event_id AS se_event_id, se.user_id AS target_user,
             se.website_id, se.ip_address, se.result AS event_result,
             w.name AS website_name, w.website_url,
             raiser.name AS raised_by_name, raiser.email AS raised_by_email,
             reviewer.name AS reviewed_by_name
      FROM analyst_flags af
      LEFT JOIN security_events se ON se.id = af.event_id
      LEFT JOIN websites w ON (w.website_id = se.website_id AND w.client_id = af.client_id)
      LEFT JOIN users raiser ON raiser.id = af.raised_by
      LEFT JOIN users reviewer ON reviewer.id = af.reviewed_by
      WHERE ${whereClause}
      ORDER BY af.created_at DESC
    `, params);

    res.json({
      success: true,
      flags: result.rows,
    });
  } catch (err) {
    console.error('[Security API] Flags list error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to retrieve flags.' });
  }
});

// ---------------------------------------------------------------------------
// PATCH /api/security/flags/:id — Admin reviews/approves/rejects a flag
// ---------------------------------------------------------------------------
router.patch('/flags/:id', async (req, res) => {
  await ensureSecurityEventsSchema();
  const clientId = req.user.clientId;
  const userRole = req.user.role;

  if (userRole !== 'ADMIN') {
    return res.status(403).json({
      success: false,
      error: 'Only Client Admins can review analyst flags.',
    });
  }

  const flagId = req.params.id;
  const { status, admin_notes } = req.body;

  const validStatuses = ['APPROVED', 'REJECTED', 'ACTIONED'];
  if (!status || !validStatuses.includes(status.toUpperCase())) {
    return res.status(400).json({
      success: false,
      error: `Invalid status. Must be one of: ${validStatuses.join(', ')}`,
    });
  }

  try {
    const result = await query(
      `UPDATE analyst_flags
       SET status = $1, reviewed_by = $2, reviewed_at = NOW(), admin_notes = COALESCE($3, admin_notes), updated_at = NOW()
       WHERE id = $4 AND client_id = $5
       RETURNING id, incident_ref, status, reviewed_at`,
      [status.toUpperCase(), req.user.id, admin_notes || null, flagId, clientId]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: 'Flag not found or access denied.',
      });
    }

    res.json({
      success: true,
      message: `Flag ${status.toLowerCase()}.`,
      flag: result.rows[0],
    });
  } catch (err) {
    console.error('[Security API] Flag review error:', err.message);
    res.status(500).json({ success: false, error: 'Failed to review flag.' });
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

module.exports = router;
