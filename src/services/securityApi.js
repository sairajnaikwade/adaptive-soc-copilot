/**
 * securityApi.js
 * Frontend service for all /api/security/* calls.
 *
 * Used by Client Admin & SOC Analyst workspaces.
 * Strictly uses signed JWT Bearer authentication.
 */

import { getAccessToken } from './authApi';

const BASE = '/api/security';

/** Generic authenticated fetch wrapper */
async function apiFetch(method, path, body) {
  const token = getAccessToken();
  const headers = {
    'Content-Type': 'application/json',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const opts = { method, headers };
  if (body !== undefined) {
    opts.body = JSON.stringify(body);
  }

  try {
    const res = await fetch(`${BASE}${path}`, opts);
    let data;
    try {
      data = await res.json();
    } catch {
      data = { success: false, error: 'Server returned an unexpected response.' };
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

/** GET /api/security/stats — Tenant security KPIs */
export async function fetchSecurityStats() {
  return apiFetch('GET', '/stats');
}

/** GET /api/security/websites — Tenant protected applications */
export async function fetchProtectedWebsites() {
  return apiFetch('GET', '/websites');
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

/** POST /api/security/flags — Submit an analyst flag */
export async function submitAnalystFlag({ event_id, severity, reason, recommendation, evidence }) {
  return apiFetch('POST', '/flags', { event_id, severity, reason, recommendation, evidence });
}

/** GET /api/security/flags — List analyst flags */
export async function fetchAnalystFlags(filterStatus) {
  const qs = filterStatus && filterStatus !== 'ALL' ? `?status=${filterStatus}` : '';
  return apiFetch('GET', `/flags${qs}`);
}

/** PATCH /api/security/flags/:id — Admin reviews a flag */
export async function reviewAnalystFlag(flagId, status, adminNotes) {
  return apiFetch('PATCH', `/flags/${encodeURIComponent(flagId)}`, {
    status,
    admin_notes: adminNotes,
  });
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
