/**
 * securityApi.js
 * Frontend service for all /api/security/* calls.
 *
 * Used by Client Admin & SOC Analyst workspaces.
 * Strictly uses signed JWT Bearer authentication.
 */

import { getAccessToken, getValidAccessToken, refreshAccessToken, clearSession } from './authApi';

const BASE = '/api/security';

/** Generic authenticated fetch wrapper */
async function apiFetch(method, path, body, isRetry = false) {
  const token = await getValidAccessToken();
  const headers = {
    'Content-Type': 'application/json',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const opts = {
    method,
    headers,
    credentials: 'include',
  };
  if (body !== undefined) {
    opts.body = JSON.stringify(body);
  }

  try {
    let res = await fetch(`${BASE}${path}`, opts);

    // If 401 Unauthorized occurs, try silent token refresh and retry ONCE
    if (res.status === 401 && !isRetry) {
      const refreshedToken = await refreshAccessToken();
      if (refreshedToken) {
        return await apiFetch(method, path, body, true);
      }
      // If session was revoked or expired server-side, refreshAccessToken cleared the session
      if (!getAccessToken()) {
        if (typeof window !== 'undefined' && window.location && !window.location.pathname.includes('/login')) {
          const targetLogin = window.location.pathname.startsWith('/super-admin')
            ? '/super-admin/login'
            : '/client/login';
          window.location.href = `${targetLogin}?session=expired`;
        }
      }
    }

    let data;
    try {
      data = await res.json();
    } catch {
      if (res.status === 429) {
        data = { success: false, error: 'Too many requests. Please wait a moment and try again.' };
      } else {
        data = { success: false, error: 'Server returned an unexpected response.' };
      }
    }

    if (res.status === 429 && (!data || !data.error)) {
      data = { success: false, error: 'Too many requests. Please wait a moment and try again.' };
    }

    return { ok: res.ok, status: res.status, data };
  } catch {
    return {
      ok: false,
      status: 0,
      data: { success: false, error: 'Network error. Please check server connectivity.' },
    };
  }
}

/**
 * Event metadata arrives as an object, but may be a JSON string from older senders.
 * Never throws: malformed values yield an empty object.
 */
export function parseEventMetadata(metadata) {
  if (!metadata) return {};
  if (typeof metadata !== 'string') return metadata;
  try {
    const parsed = JSON.parse(metadata);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

/** GET /api/security/stats — Tenant security KPIs */
export async function fetchSecurityStats() {
  return apiFetch('GET', '/stats');
}

/** GET /api/security/websites — Tenant protected applications */
export async function fetchProtectedWebsites() {
  return apiFetch('GET', '/websites');
}

/** Alias for fetchProtectedWebsites */
export const fetchWebsites = fetchProtectedWebsites;

/**
 * GET /api/security/alerts — Grouped actionable threat detection bursts
 * @param {object} params
 */
export async function fetchThreatAlerts(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
      query.append(k, v);
    }
  });
  const qs = query.toString();
  return apiFetch('GET', `/alerts${qs ? `?${qs}` : ''}`);
}

/**
 * GET /api/security/behaviour — Entity behavioural analysis and features
 * @param {object} params
 */
export async function fetchBehaviourAnalysis(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
      query.append(k, v);
    }
  });
  const qs = query.toString();
  return apiFetch('GET', `/behaviour${qs ? `?${qs}` : ''}`);
}

/**
 * GET /api/security/explainability — AI Explainability & Feature Attribution
 * @param {object} params
 */
export async function fetchExplainabilityData(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
      query.append(k, v);
    }
  });
  const qs = query.toString();
  return apiFetch('GET', `/explainability${qs ? `?${qs}` : ''}`);
}

/**
 * GET /api/security/trust-scores — Entity-level trust profiles & scoring breakdown
 * @param {object} params
 */
export async function fetchTrustScores(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
      query.append(k, v);
    }
  });
  const qs = query.toString();
  return apiFetch('GET', `/trust-scores${qs ? `?${qs}` : ''}`);
}

/**
 * GET /api/security/incidents — List formal incident investigation cases
 * @param {object} params
 */
export async function fetchIncidents(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
      query.append(k, v);
    }
  });
  const qs = query.toString();
  return apiFetch('GET', `/incidents${qs ? `?${qs}` : ''}`);
}

/**
 * GET /api/security/incidents/:id — Single incident case details with timeline, flags & notes
 * @param {string} id
 */
export async function fetchIncidentById(id) {
  return apiFetch('GET', `/incidents/${encodeURIComponent(id)}`);
}

/**
 * PATCH /api/security/incidents/:id — Update incident status or resolution decision
 * @param {string} id
 * @param {object} data { status, severity, resolution_notes, admin_decision }
 */
export async function updateIncident(id, data = {}) {
  return apiFetch('PATCH', `/incidents/${encodeURIComponent(id)}`, data);
}

/**
 * POST /api/security/incidents/:id/notes — Add note to an incident
 * @param {string} id
 * @param {string} content
 */
export async function addIncidentNote(id, content) {
  return apiFetch('POST', `/incidents/${encodeURIComponent(id)}/notes`, { content });
}

/**
 * GET /api/security/critical-incidents/stats — Critical incident response metrics
 */
export async function fetchCriticalIncidentStats() {
  return apiFetch('GET', '/critical-incidents/stats');
}

/**
 * POST /api/security/incidents/:id/acknowledge — Acknowledge 60-second Honeypot diversion countdown
 * Stops the automatic diversion countdown immediately.
 * Authorized for Client Admin and Client Analyst.
 * @param {string} id
 */
export async function acknowledgeIncident(id) {
  return apiFetch('POST', `/incidents/${encodeURIComponent(id)}/acknowledge`);
}

/**
 * POST /api/security/incidents/:id/block-account — Manual account block
 * Authorized for Client Admin only.
 * @param {string} id
 * @param {object} payload { reason, duration_hours, is_permanent }
 */
export async function blockIncidentAccount(id, payload = {}) {
  return apiFetch('POST', `/incidents/${encodeURIComponent(id)}/block-account`, payload);
}

/**
 * POST /api/security/incidents/:id/unblock-account — Manual account unblock
 * Authorized for Client Admin only.
 * @param {string} id
 * @param {object} payload { reason }
 */
export async function unblockIncidentAccount(id, payload = {}) {
  return apiFetch('POST', `/incidents/${encodeURIComponent(id)}/unblock-account`, payload);
}

/**
 * POST /api/security/incidents/:id/divert-honeypot — Manual Honeypot Diversion
 * Authorized for Client Admin and Security Analyst.
 * @param {string} id
 * @param {object} payload { reason, session_id }
 */
export async function divertIncidentToHoneypot(id, payload = {}) {
  return apiFetch('POST', `/incidents/${encodeURIComponent(id)}/divert-honeypot`, payload);
}

/**
 * POST /api/security/incidents/:id/release-honeypot — Release target account from Honeypot
 * Authorized for Client Admin and Security Analyst.
 * @param {string} id
 * @param {object} payload { reason, session_id }
 */
export async function releaseIncidentHoneypot(id, payload = {}) {
  return apiFetch('POST', `/incidents/${encodeURIComponent(id)}/release-honeypot`, payload);
}

/**
 * GET /api/security/incidents/:id/responses — ERP response audit history
 * @param {string} id
 */
export async function fetchIncidentResponses(id) {
  return apiFetch('GET', `/incidents/${encodeURIComponent(id)}/responses`);
}

/**
 * GET /api/security/events — Query paginated & filtered security events
 * @param {object} params
 */
export async function fetchSecurityEvents(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
      query.append(k, v);
    }
  });

  const qs = query.toString();
  return apiFetch('GET', `/events${qs ? `?${qs}` : ''}`);
}

/** GET /api/security/events/:id — Single event details */
export async function fetchSecurityEventById(id) {
  return apiFetch('GET', `/events/${encodeURIComponent(id)}`);
}

/**
 * PATCH /api/security/events/:id/status — Update status or flag event
 * @param {string} id
 * @param {string} status 'NEW' | 'INVESTIGATING' | 'FLAGGED' | 'RESOLVED'
 * @param {string} flagReason
 */
export async function updateEventStatus(id, status, flagReason) {
  return apiFetch('PATCH', `/events/${encodeURIComponent(id)}/status`, {
    status,
    flag_reason: flagReason,
  });
}

// ---- Analyst Flags ----

/**
 * POST /api/security/flags — Submit an analyst flag
 * @param {object} payload { event_id, eventId, severity, reason, recommendation, evidence }
 */
export async function submitAnalystFlag(payload) {
  const { event_id, eventId, severity, reason, recommendation, evidence } = payload || {};
  return apiFetch('POST', '/flags', {
    event_id: event_id || eventId,
    severity: severity || 'HIGH',
    reason,
    recommendation,
    evidence,
  });
}

/**
 * GET /api/security/flags — List analyst flags with filters
 * @param {object|string} filterOptions
 */
export async function fetchAnalystFlags(filterOptions = {}) {
  if (typeof filterOptions === 'string') {
    const qs = filterOptions && filterOptions !== 'ALL' ? `?status=${encodeURIComponent(filterOptions)}` : '';
    return apiFetch('GET', `/flags${qs}`);
  }

  const query = new URLSearchParams();
  Object.entries(filterOptions).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
      query.append(k, v);
    }
  });
  const qs = query.toString();
  return apiFetch('GET', `/flags${qs ? `?${qs}` : ''}`);
}

/** GET /api/security/flags/:id — Single flag details */
export async function fetchAnalystFlagById(id) {
  return apiFetch('GET', `/flags/${encodeURIComponent(id)}`);
}

/**
 * PATCH /api/security/flags/:id — Admin reviews a flag
 * @param {string} flagId
 * @param {object|string} reviewData
 * @param {string} [legacyNotes]
 */
export async function reviewAnalystFlag(flagId, reviewData, legacyNotes) {
  let body = {};
  if (typeof reviewData === 'string') {
    body = { status: reviewData, admin_notes: legacyNotes };
  } else if (typeof reviewData === 'object' && reviewData !== null) {
    body = { ...reviewData };
  }

  return apiFetch('PATCH', `/flags/${encodeURIComponent(flagId)}`, body);
}

// ---- Blocked Entities & Unblocking Workflow (Client Admin Authorized) ----

/**
 * GET /api/security/blocks — List blocked entities (IP and Account)
 * @param {object} params { target_type, status, search }
 */
export async function fetchBlockedEntities(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
      query.append(k, v);
    }
  });
  const qs = query.toString();
  return apiFetch('GET', `/blocks${qs ? `?${qs}` : ''}`);
}

/**
 * POST /api/security/blocks — Admin blocks an IP or Account
 * @param {object} payload { target_type, target_value, reason, incident_ref, duration_hours, is_permanent }
 */
export async function blockEntity(payload) {
  return apiFetch('POST', '/blocks', payload);
}

/**
 * POST /api/security/blocks/:id/unblock — Admin unblocks an entity with mandatory justification
 * @param {string} id
 * @param {object} param1 { unblock_reason }
 */
export async function unblockEntity(id, { unblock_reason }) {
  return apiFetch('POST', `/blocks/${encodeURIComponent(id)}/unblock`, { unblock_reason });
}

/**
 * POST /api/security/blocks/:id/retry-sync — Admin retries ERP sync dispatch
 * @param {string} id
 */
export async function retryBlockSync(id) {
  return apiFetch('POST', `/blocks/${encodeURIComponent(id)}/retry-sync`);
}

/**
 * GET /api/security/blocks/active — Pull all active restrictions for caching/inspection
 * @param {string} [websiteId]
 */
export async function fetchActiveRestrictions(websiteId) {
  const qs = websiteId && websiteId !== 'ALL' ? `?website_id=${encodeURIComponent(websiteId)}` : '';
  return apiFetch('GET', `/blocks/active${qs}`);
}

/**
 * GET /api/security/blocks/check — Check if an IP or Account is currently blocked
 * @param {object} param0 { ip, user_id, website_id }
 */
export async function checkBlockStatus({ ip, user_id, website_id }) {
  const query = new URLSearchParams();
  if (ip) query.append('ip', ip);
  if (user_id) query.append('user_id', user_id);
  if (website_id) query.append('website_id', website_id);
  return apiFetch('GET', `/blocks/check?${query.toString()}`);
}

/**
 * POST /api/security/ip-blocks — Admin authorizes blocking an IP address (legacy wrapper)
 * @param {object} param0 { ip_address, reason, duration_hours }
 */
export async function blockIpAddress({ ip_address, reason, duration_hours, is_permanent }) {
  return blockEntity({
    target_type: 'IP',
    target_value: ip_address,
    reason,
    duration_hours,
    is_permanent,
  });
}

/** GET /api/security/ip-blocks — List active blocked IPs (legacy wrapper) */
export async function fetchBlockedIps() {
  return fetchBlockedEntities({ target_type: 'IP', status: 'ACTIVE' });
}

/**
 * DELETE /api/security/ip-blocks/:id — Admin unblocks an IP address (legacy wrapper)
 * @param {string} id
 * @param {string} unblock_reason
 */
export async function unblockIpAddress(id, unblock_reason = 'Administrative unblock via IP manager') {
  return unblockEntity(id, { unblock_reason });
}

/**
 * GET /api/security/ip-blocks/check?ip=... — Query whether IP is blocked
 * @param {string} ip
 */
export async function checkIpBlocked(ip) {
  return checkBlockStatus({ ip });
}

// ---- Investigation Notes ----

/** POST /api/security/events/:id/notes — Add a note */
export async function addInvestigationNote(eventId, content) {
  return apiFetch('POST', `/events/${encodeURIComponent(eventId)}/notes`, { content });
}

/** GET /api/security/events/:id/notes — List notes */
export async function fetchInvestigationNotes(eventId) {
  return apiFetch('GET', `/events/${encodeURIComponent(eventId)}/notes`);
}

// ---- Timeline ----

/** GET /api/security/events/:id/timeline — Related events */
export async function fetchEventTimeline(eventId) {
  return apiFetch('GET', `/events/${encodeURIComponent(eventId)}/timeline`);
}

// ===========================================================================
// PHASE 3: SOC OPERATIONS, COLLABORATION & GOVERNANCE APIS
// ===========================================================================

// ---- 1. Analyst Feedback ----
export async function submitAnalystFeedback(payload) {
  return apiFetch('POST', '/feedback', payload);
}

export async function fetchAnalystFeedback(params = {}) {
  const query = new URLSearchParams();
  if (params.verdict) query.set('verdict', params.verdict);
  if (params.limit) query.set('limit', params.limit);
  const qStr = query.toString();
  return apiFetch('GET', `/feedback${qStr ? `?${qStr}` : ''}`);
}

// ---- 2. Global Attack Timeline ----
export async function fetchGlobalTimeline(params = {}) {
  const query = new URLSearchParams();
  if (params.website_id) query.set('website_id', params.website_id);
  if (params.severity) query.set('severity', params.severity);
  if (params.event_type) query.set('event_type', params.event_type);
  if (params.date_from) query.set('date_from', params.date_from);
  if (params.date_to) query.set('date_to', params.date_to);
  if (params.limit) query.set('limit', params.limit);
  const qStr = query.toString();
  return apiFetch('GET', `/timeline${qStr ? `?${qStr}` : ''}`);
}

// ---- 3. Security Reports ----
export async function fetchReportSummary(params = {}) {
  const query = new URLSearchParams();
  if (params.time_window) query.set('time_window', params.time_window);
  const qStr = query.toString();
  return apiFetch('GET', `/reports/summary${qStr ? `?${qStr}` : ''}`);
}

// ---- 4. Threat Notifications ----
export async function fetchThreatNotifications(params = {}) {
  const query = new URLSearchParams();
  if (params.unread_only) query.set('unread_only', params.unread_only);
  if (params.limit) query.set('limit', params.limit);
  const qStr = query.toString();
  return apiFetch('GET', `/notifications${qStr ? `?${qStr}` : ''}`);
}

export async function markNotificationRead(id) {
  return apiFetch('PATCH', `/notifications/${encodeURIComponent(id)}/read`);
}

// ---- 5. Security Policies ----
export async function fetchSecurityPolicies() {
  return apiFetch('GET', '/policies');
}

export async function updateSecurityPolicies(policies) {
  return apiFetch('PUT', '/policies', policies);
}

// ===========================================================================
// PHASE 4: HONEYPOT DECEPTION & ENTITY RISK APIS
// ===========================================================================

// ---- 1. Honeypot Deception & Management ----
export async function fetchHoneypotDecoys() {
  return apiFetch('GET', '/honeypot/decoys');
}

export async function fetchHoneypotStatus() {
  return apiFetch('GET', '/honeypot/status');
}

export async function fetchHoneypotSessions(params = {}) {
  const query = new URLSearchParams();
  if (params.status) query.set('status', params.status);
  if (params.website_id) query.set('website_id', params.website_id);
  if (params.search) query.set('search', params.search);
  if (params.limit) query.set('limit', params.limit);
  if (params.offset) query.set('offset', params.offset);
  const qStr = query.toString();
  return apiFetch('GET', `/honeypot/sessions${qStr ? `?${qStr}` : ''}`);
}

export async function fetchHoneypotSessionDetail(sessionId) {
  return apiFetch('GET', `/honeypot/sessions/${encodeURIComponent(sessionId)}`);
}

export async function createHoneypotSession(payload = {}) {
  return apiFetch('POST', '/honeypot/sessions', payload);
}

export async function terminateHoneypotSession(sessionId, payload = {}) {
  return apiFetch('POST', `/honeypot/sessions/${encodeURIComponent(sessionId)}/terminate`, payload);
}

export async function releaseHoneypotSession(sessionId, payload = {}) {
  return apiFetch('POST', `/honeypot/sessions/${encodeURIComponent(sessionId)}/release`, payload);
}

export async function recordHoneypotActivity(payload = {}) {
  return apiFetch('POST', '/honeypot/activities', payload);
}

export async function fetchHoneypotConfig() {
  return apiFetch('GET', '/honeypot/config');
}

export async function updateHoneypotConfig(payload = {}) {
  return apiFetch('PUT', '/honeypot/config', payload);
}

export async function exportHoneypotEvidence(sessionId) {
  return apiFetch('GET', `/honeypot/sessions/${encodeURIComponent(sessionId)}/export`);
}

export async function fetchDecoyData(moduleName) {
  const query = moduleName ? `?module=${encodeURIComponent(moduleName)}` : '';
  return apiFetch('GET', `/honeypot/decoy/data${query}`);
}

export async function simulateDecoyAction(payload = {}) {
  return apiFetch('POST', '/honeypot/decoy/action', payload);
}

export async function fetchHoneypotInteractions(params = {}) {
  const query = new URLSearchParams();
  if (params.limit) query.set('limit', params.limit);
  const qStr = query.toString();
  return apiFetch('GET', `/honeypot/interactions${qStr ? `?${qStr}` : ''}`);
}

export async function simulateHoneypotHit(payload = {}) {
  return apiFetch('POST', '/honeypot/simulate-hit', payload);
}

// ---- 2. Entity Risk Profiling ----
export async function fetchEntityRiskProfiles(params = {}) {
  const query = new URLSearchParams();
  if (params.entity_type) query.set('entity_type', params.entity_type);
  if (params.search) query.set('search', params.search);
  if (params.risk_level) query.set('risk_level', params.risk_level);
  if (params.limit) query.set('limit', params.limit);
  const qStr = query.toString();
  return apiFetch('GET', `/entity-profiles${qStr ? `?${qStr}` : ''}`);
}

export async function fetchEntityHistory(entityIdentifier) {
  return apiFetch('GET', `/entity-profiles/${encodeURIComponent(entityIdentifier)}/history`);
}

// ===========================================================================
// PHASE 5: AUTOMATED DECISION & RESPONSE APIS
// ===========================================================================

export async function fetchResponseActions(params = {}) {
  const query = new URLSearchParams();
  if (params.status) query.set('status', params.status);
  if (params.action_type) query.set('action_type', params.action_type);
  if (params.limit) query.set('limit', params.limit);
  const qStr = query.toString();
  return apiFetch('GET', `/response-actions${qStr ? `?${qStr}` : ''}`);
}

export async function submitResponseAction(payload) {
  return apiFetch('POST', '/response-actions', payload);
}

export async function reviewResponseAction(id, { decision, admin_notes }) {
  return apiFetch('POST', `/response-actions/${encodeURIComponent(id)}/review`, { decision, admin_notes });
}




