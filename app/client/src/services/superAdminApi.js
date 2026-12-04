/**
 * superAdminApi.js
 * Frontend service for all /api/super-admin/* calls.
 *
 * Keeps API logic completely out of React components.
 * All functions return { ok, status, data } consistent with authApi.js.
 */

import { getAccessToken, getValidAccessToken, refreshAccessToken, clearSession } from './authApi';

const BASE = '/api/super-admin';

// ---------------------------------------------------------------------------
// Generic authenticated fetch wrapper
// ---------------------------------------------------------------------------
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
          window.location.href = `/super-admin/login?session=expired`;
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

    if (!res.ok) {
      console.warn(`[SuperAdmin API] ${method} ${BASE}${path} | Status: ${res.status} | ${data?.error || 'Unknown error'}`);
    }

    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    console.warn(`[SuperAdmin API] ${method} ${BASE}${path} | Network Error: ${err.message}`);
    return {
      ok: false,
      status: 0,
      data: { success: false, error: 'Network error. Please check server connectivity.' },
    };
  }
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------
/** GET /api/super-admin/dashboard/stats — platform real-time overview metrics */
export async function fetchDashboardMetrics() {
  return apiFetch('GET', '/dashboard/stats');
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------
/** GET /api/super-admin/clients */
export async function fetchClients() {
  return apiFetch('GET', '/clients');
}

/** POST /api/super-admin/clients */
export async function createClient(payload) {
  return apiFetch('POST', '/clients', payload);
}

/** PATCH /api/super-admin/clients/:id/activate */
export async function activateClient(id) {
  return apiFetch('PATCH', `/clients/${id}/activate`);
}

/** PATCH /api/super-admin/clients/:id/deactivate */
export async function deactivateClient(id) {
  return apiFetch('PATCH', `/clients/${id}/deactivate`);
}

// ---------------------------------------------------------------------------
// Websites & Applications
// ---------------------------------------------------------------------------
/** GET /api/super-admin/websites */
export async function fetchWebsites() {
  return apiFetch('GET', '/websites');
}

/** POST /api/super-admin/websites — Register website & generate credentials */
export async function registerWebsite(payload) {
  return apiFetch('POST', '/websites', payload);
}

/** Alias for createWebsite */
export const createWebsite = registerWebsite;

/** GET /api/super-admin/websites/:id */
export async function getWebsite(id) {
  return apiFetch('GET', `/websites/${id}`);
}

/** PUT /api/super-admin/websites/:id */
export async function updateWebsite(id, payload) {
  return apiFetch('PUT', `/websites/${id}`, payload);
}

/** DELETE /api/super-admin/websites/:id */
export async function deleteWebsite(id) {
  return apiFetch('DELETE', `/websites/${id}`);
}

/** POST /api/super-admin/websites/:id/regenerate-credentials */
export async function regenerateCredentials(id) {
  return apiFetch('POST', `/websites/${id}/regenerate-credentials`);
}

/** POST /api/super-admin/websites/:id/revoke-credentials */
export async function revokeCredentials(id) {
  return apiFetch('POST', `/websites/${id}/revoke-credentials`);
}

/** POST /api/super-admin/websites/:id/enable */
export async function enableWebsite(id) {
  return apiFetch('POST', `/websites/${id}/enable`);
}

/** POST /api/super-admin/websites/:id/disable */
export async function disableWebsite(id) {
  return apiFetch('POST', `/websites/${id}/disable`);
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------
/** GET /api/super-admin/users */
export async function fetchUsers(role) {
  const query = role ? `?role=${encodeURIComponent(role)}` : '';
  return apiFetch('GET', `/users${query}`);
}

/** POST /api/super-admin/users */
export async function createUser(payload) {
  return apiFetch('POST', '/users', payload);
}

/** POST /api/super-admin/users/:id/enable */
export async function enableUser(id) {
  return apiFetch('POST', `/users/${id}/enable`);
}

/** POST /api/super-admin/users/:id/disable */
export async function disableUser(id) {
  return apiFetch('POST', `/users/${id}/disable`);
}

/** DELETE /api/super-admin/users/:id */
export async function deleteUser(id) {
  return apiFetch('DELETE', `/users/${id}`);
}

/** DELETE /api/super-admin/websites/:websiteId/users/:userId */
export async function deleteWebsiteUser(websiteId, userId) {
  return apiFetch('DELETE', `/websites/${websiteId}/users/${userId}`);
}

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------
/** GET /api/super-admin/security */
export async function fetchSecurityOverview() {
  return apiFetch('GET', '/security');
}

// ---------------------------------------------------------------------------
// Audit Logs
// ---------------------------------------------------------------------------
/** GET /api/super-admin/audit-logs */
export async function fetchAuditLogs({ page = 1, limit = 50, sortBy, order, search } = {}) {
  const query = new URLSearchParams({ page: String(page), limit: String(limit) });
  if (sortBy) query.append('sort_by', sortBy);
  if (order) query.append('order', order);
  if (search && search.trim()) query.append('search', search.trim());
  return apiFetch('GET', `/audit-logs?${query.toString()}`);
}

// ===========================================================================
// PHASE 6: PLATFORM HEALTH, SUPPORT, INTEGRATIONS, & SETTINGS APIS
// ===========================================================================

export async function fetchPlatformHealth() {
  return apiFetch('GET', '/platform-health');
}

export async function fetchSupportRequests(params = {}) {
  const query = new URLSearchParams();
  if (params.status) query.set('status', params.status);
  if (params.category) query.set('category', params.category);
  if (params.priority) query.set('priority', params.priority);
  const qStr = query.toString();
  return apiFetch('GET', `/support-requests${qStr ? `?${qStr}` : ''}`);
}

export async function createSupportRequest(payload) {
  return apiFetch('POST', '/support-requests', payload);
}

export async function updateSupportRequest(id, payload) {
  return apiFetch('PATCH', `/support-requests/${encodeURIComponent(id)}`, payload);
}

export async function fetchPlatformIntegrations() {
  return apiFetch('GET', '/integrations');
}

export async function fetchPlatformSettings() {
  return apiFetch('GET', '/platform-settings');
}

export async function savePlatformSettings(category, settings) {
  return apiFetch('PUT', `/platform-settings/${encodeURIComponent(category)}`, { settings });
}

export async function fetchEmailStatus() {
  return apiFetch('GET', '/email-status');
}

