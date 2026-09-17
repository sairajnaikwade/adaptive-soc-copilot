/**
 * superAdminApi.js
 * Frontend service for all /api/super-admin/* calls.
 *
 * Keeps API logic completely out of React components.
 * All functions return { ok, status, data } consistent with authApi.js.
 *
 * Currently these endpoints are NOT yet implemented on the backend.
 * Each function returns a well-structured stub so the UI can be built
 * without fake data — it will return empty arrays and zero counts.
 *
 * When the backend routes are added, replace the stub bodies with:
 *   return apiFetch('GET', '/clients');
 */

import { getAccessToken } from './authApi';

const BASE = '/api/super-admin';

// ---------------------------------------------------------------------------
// Generic authenticated fetch wrapper
// ---------------------------------------------------------------------------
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

  const res = await fetch(`${BASE}${path}`, opts);

  let data;
  try {
    data = await res.json();
  } catch {
    data = { success: false, error: 'Server returned an unexpected response.' };
  }

  return { ok: res.ok, status: res.status, data };
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------
/** GET /api/super-admin/dashboard — platform overview metrics */
export async function fetchDashboardMetrics() {
  // Stub: backend not yet implemented
  return {
    ok: true,
    status: 200,
    data: {
      success: true,
      metrics: {
        totalClients:   0,
        totalWebsites:  0,
        totalAdmins:    0,
        totalAnalysts:  0,
        activeThreats:  0,
        criticalIncidents: 0,
        flaggedAlerts:  0,
        platformTrust: '--',
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------
/** GET /api/super-admin/clients */
export async function fetchClients() {
  // Stub: backend not yet implemented
  return {
    ok: true,
    status: 200,
    data: { success: true, clients: [] },
  };
}

/** POST /api/super-admin/clients */
export async function createClient(payload) {
  return apiFetch('POST', '/clients', payload);
}

// ---------------------------------------------------------------------------
// Websites
// ---------------------------------------------------------------------------
/** GET /api/super-admin/websites */
export async function fetchWebsites() {
  return {
    ok: true,
    status: 200,
    data: { success: true, websites: [] },
  };
}

/** POST /api/super-admin/websites */
export async function createWebsite(payload) {
  return apiFetch('POST', '/websites', payload);
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------
/** GET /api/super-admin/users */
export async function fetchUsers() {
  return {
    ok: true,
    status: 200,
    data: { success: true, users: [] },
  };
}

/** POST /api/super-admin/users */
export async function createUser(payload) {
  return apiFetch('POST', '/users', payload);
}

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------
/** GET /api/super-admin/security */
export async function fetchSecurityOverview() {
  return {
    ok: true,
    status: 200,
    data: {
      success: true,
      overview: {
        activeThreats: 0,
        criticalIncidents: 0,
        flaggedAlerts: 0,
        platformStatus: '--',
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Audit Logs
// ---------------------------------------------------------------------------
/** GET /api/super-admin/audit-logs */
export async function fetchAuditLogs({ page = 1, limit = 50 } = {}) {
  return {
    ok: true,
    status: 200,
    data: { success: true, logs: [], total: 0, page, limit },
  };
}
