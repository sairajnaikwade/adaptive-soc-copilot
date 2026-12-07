'use strict';
/**
 * realtimeService.js — SOC CoPilot Real-Time Event Streaming Service
 *
 * Provides authenticated, multi-tenant Server-Sent Events (SSE) streaming for
 * Client Admins and SOC Analysts.
 *
 * Architecture & Guarantees:
 * 1. Strict Tenant Isolation: Connections are strictly keyed by clientId.
 *    Client A dashboards NEVER receive Client B events.
 * 2. Role Isolation: Exclusively available to authenticated ADMIN & ANALYST users.
 *    SUPER_ADMIN does not receive client security streams.
 * 3. 24/7 Autonomous Ingestion: Ingestion and threat processing succeed regardless of
 *    whether 0, 1, or 100 client dashboard tabs are connected.
 * 4. Zero Sensitive Data Exposure: Never broadcasts passwords, tokens, or secret keys.
 * 5. Reverse Proxy & Tunnel Friendly: Sends periodic keepalive heartbeats and no-buffer headers.
 */
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { query } = require('../db/pool');
const { sanitizeMetadata } = require('./securityEventService');

// Map of clientId -> Set of active Express response objects
const tenantClients = new Map();

// Map of connectionId -> metadata
let connectionCounter = 0;

/**
 * Handle incoming SSE connection request: GET /api/security/stream (Requires Authorization: Bearer <JWT>)
 */
async function handleSseConnection(req, res) {
  // 1. Extract and verify JWT exclusively via Authorization: Bearer header.
  // Query-string token authentication (?token=...) is strictly rejected to prevent
  // access-token leakage into web proxy, CDN, and server access logs.
  const authHeader = req.headers['authorization'];
  const queryToken = req.query?.token;

  if (queryToken && (!authHeader || !authHeader.startsWith('Bearer '))) {
    return res.status(401).json({
      success: false,
      error: 'Query-string token authentication is disabled for security. Telemetry stream requires Authorization: Bearer <token> header.',
    });
  }

  let token = null;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  }

  if (!token) {
    return res.status(401).json({
      success: false,
      error: 'Authentication required for real-time security stream. Please provide an Authorization: Bearer token.',
    });
  }

  let payload;
  try {
    payload = jwt.verify(token, process.env.JWT_SECRET);
  } catch (err) {
    return res.status(401).json({
      success: false,
      error: err.name === 'TokenExpiredError' ? 'Session expired.' : 'Invalid authentication token.',
    });
  }

  // 2. Lookup user and verify tenant membership
  try {
    const userRes = await query(
      `SELECT u.id, u.client_id, u.name, u.email, u.role, u.is_active,
              c.is_active AS client_is_active
       FROM users u
       LEFT JOIN clients c ON c.id = u.client_id
       WHERE u.id = $1 LIMIT 1`,
      [payload.userId]
    );

    if (userRes.rows.length === 0 || !userRes.rows[0].is_active) {
      return res.status(401).json({
        success: false,
        error: 'User account disabled or not found.',
      });
    }

    const user = userRes.rows[0];

    // Role guard: Only Client ADMIN and SOC ANALYST
    if (user.role !== 'ADMIN' && user.role !== 'ANALYST') {
      return res.status(403).json({
        success: false,
        error: 'Real-time telemetry stream is reserved for Client Admins and SOC Analysts.',
      });
    }

    if (!user.client_id) {
      return res.status(403).json({
        success: false,
        error: 'Tenant context missing. Cannot establish stream.',
      });
    }

    if (user.client_is_active === false) {
      return res.status(403).json({
        success: false,
        error: 'Your organization has been deactivated. Please contact the platform administrator.',
      });
    }

    const clientId = user.client_id;
    const connId = `conn_${++connectionCounter}_${user.id}`;

    // 3. Set SSE HTTP Headers
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no', // Disable buffering on Nginx/Cloudflare
      'Access-Control-Allow-Origin': req.headers.origin || '*',
      'Access-Control-Allow-Credentials': 'true',
    });

    res.flushHeaders?.();

    // 4. Register connection in tenant pool
    if (!tenantClients.has(clientId)) {
      tenantClients.set(clientId, new Set());
    }
    const clientSet = tenantClients.get(clientId);
    clientSet.add(res);

    console.log(`[Realtime SSE] Client connected | Tenant: ${clientId} | User: ${user.name} (${user.role}) | Active for tenant: ${clientSet.size}`);

    // 5. Send initial handshake packet
    const handshakeData = {
      status: 'LIVE',
      clientId: clientId,
      role: user.role,
      connectedAt: new Date().toISOString(),
      server: 'SOC CoPilot 24/7 Security Engine',
    };
    res.write(`event: SYSTEM_STATUS\ndata: ${JSON.stringify(handshakeData)}\n\n`);

    // 6. Keepalive heartbeat interval (every 15s to keep tunnels and proxies alive)
    const heartbeatTimer = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        clearInterval(heartbeatTimer);
      }
    }, 15000);

    // 7. Cleanup on client disconnect
    req.on('close', () => {
      clearInterval(heartbeatTimer);
      if (tenantClients.has(clientId)) {
        const set = tenantClients.get(clientId);
        set.delete(res);
        if (set.size === 0) {
          tenantClients.delete(clientId);
        }
      }
      console.log(`[Realtime SSE] Client disconnected | Tenant: ${clientId} | Remaining: ${tenantClients.get(clientId)?.size || 0}`);
    });

  } catch (err) {
    console.error('[Realtime SSE] Connection error:', err.message);
    if (!res.headersSent) {
      res.status(500).json({ success: false, error: 'Failed to establish security stream.' });
    }
  }
}

/**
 * Sanitize broadcast payload to ensure no sensitive credential leaks
 */
function sanitizeBroadcastPayload(data) {
  if (!data || typeof data !== 'object') return {};
  return sanitizeMetadata(data);
}

/**
 * Core broadcast function: sends message ONLY to authorized connections of the specified tenant.
 *
 * @param {string} clientId - Target tenant UUID
 * @param {string} eventType - SSE event name (SECURITY_EVENT, THREAT_ALERT, etc.)
 * @param {object} data - Event payload
 * @param {string} [websiteId] - Optional website filter
 */
function broadcastToTenant(clientId, eventType, data, websiteId = null) {
  if (!clientId) return;

  const clientSet = tenantClients.get(clientId);
  if (!clientSet || clientSet.size === 0) {
    // 24/7 backend operates autonomously even when no dashboards are open
    return;
  }

  const sanitized = sanitizeBroadcastPayload(data);
  const broadcastId = `bcast_${crypto.randomUUID()}`;
  const payloadString = `event: ${eventType}\ndata: ${JSON.stringify({
    ...sanitized,
    _broadcastId: broadcastId,
    _broadcastAt: new Date().toISOString(),
  })}\n\n`;

  for (const clientRes of clientSet) {
    if (clientRes.destroyed || clientRes.writableEnded) {
      clientSet.delete(clientRes);
      continue;
    }
    try {
      clientRes.write(payloadString);
    } catch (err) {
      console.warn(`[Realtime SSE] Error writing to client for tenant ${clientId}:`, err.message);
      clientSet.delete(clientRes);
    }
  }

  if (clientSet.size === 0) {
    tenantClients.delete(clientId);
  }
}

/**
 * High-level dispatch helpers for SOC event types
 */
function broadcastSecurityEvent(clientId, event) {
  broadcastToTenant(clientId, 'SECURITY_EVENT', {
    type: 'SECURITY_EVENT',
    event,
  }, event.website_id);
}

function broadcastThreatAlert(clientId, alert) {
  broadcastToTenant(clientId, 'THREAT_ALERT', {
    type: 'THREAT_ALERT',
    alert,
  }, alert.website_id);
}

function broadcastIncidentCreated(clientId, incident) {
  broadcastToTenant(clientId, 'INCIDENT_CREATED', {
    type: 'INCIDENT_CREATED',
    incident,
  }, incident.website_id);
}

function broadcastIncidentUpdated(clientId, incident) {
  broadcastToTenant(clientId, 'INCIDENT_UPDATED', {
    type: 'INCIDENT_UPDATED',
    incident,
  }, incident.website_id);
}

function broadcastTrustScoreUpdated(clientId, trustScoreData) {
  broadcastToTenant(clientId, 'TRUST_SCORE_UPDATED', {
    type: 'TRUST_SCORE_UPDATED',
    ...trustScoreData,
  }, trustScoreData.website_id);
}

function broadcastThreatConfidenceUpdated(clientId, threatData) {
  broadcastToTenant(clientId, 'THREAT_CONFIDENCE_UPDATED', {
    type: 'THREAT_CONFIDENCE_UPDATED',
    ...threatData,
  }, threatData.website_id);
}

function broadcastAnalystFlag(clientId, flag) {
  broadcastToTenant(clientId, 'ANALYST_FLAG', {
    type: 'ANALYST_FLAG',
    flag,
  }, flag.website_id);
}

function broadcastResponseAction(clientId, action) {
  broadcastToTenant(clientId, 'RESPONSE_ACTION', {
    type: 'RESPONSE_ACTION',
    action,
  }, action.website_id);
}

function broadcastCriticalIncident(clientId, incident) {
  broadcastToTenant(clientId, 'CRITICAL_INCIDENT_CREATED', {
    type: 'CRITICAL_INCIDENT_CREATED',
    incident,
  }, incident.website_id);
}

function broadcastCriticalIncidentAcknowledged(clientId, incident) {
  broadcastToTenant(clientId, 'CRITICAL_INCIDENT_ACKNOWLEDGED', {
    type: 'CRITICAL_INCIDENT_ACKNOWLEDGED',
    incident,
  }, incident.website_id);
}

function broadcastCriticalIncidentBlocked(clientId, incident) {
  broadcastToTenant(clientId, 'CRITICAL_INCIDENT_BLOCKED', {
    type: 'CRITICAL_INCIDENT_BLOCKED',
    incident,
  }, incident.website_id);
}

/**
 * Health check stats for realtime subsystem
 */
function getRealtimeHealth() {
  let totalActive = 0;
  tenantClients.forEach((set) => {
    totalActive += set.size;
  });

  return {
    status: 'healthy',
    activeTenants: tenantClients.size,
    activeConnections: totalActive,
    technology: 'Server-Sent Events (SSE) Stream',
  };
}

module.exports = {
  handleSseConnection,
  broadcastToTenant,
  broadcastSecurityEvent,
  broadcastThreatAlert,
  broadcastIncidentCreated,
  broadcastIncidentUpdated,
  broadcastTrustScoreUpdated,
  broadcastThreatConfidenceUpdated,
  broadcastAnalystFlag,
  broadcastResponseAction,
  broadcastCriticalIncident,
  broadcastCriticalIncidentAcknowledged,
  broadcastCriticalIncidentBlocked,
  getRealtimeHealth,
};
