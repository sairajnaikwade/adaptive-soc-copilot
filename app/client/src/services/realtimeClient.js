/**
 * realtimeClient.js — SOC CoPilot Real-Time Security Stream Client
 *
 * Frontend service that manages the authenticated Server-Sent Events (SSE) connection.
 *
 * Security Architecture & Guarantees:
 * - Uses fetch() with ReadableStream and Authorization: Bearer <token> header.
 * - Zero query-string token exposure (eliminates access token leakage into proxy/access logs).
 * - Singleton connection lifecycle per authenticated session.
 * - Live connection status tracking (LIVE, CONNECTING, RECONNECTING, OFFLINE).
 * - Automatic token refresh on HTTP 401 without infinite loops.
 * - Exponential backoff auto-reconnection and tab visibility / network resilience.
 * - Clean cancellation via AbortController on component unmount or logout.
 * - Event-driven pub/sub architecture for React components with zero external dependencies.
 */
import { getValidAccessToken, getAccessToken, getSessionUser, parseJwtPayload, refreshAccessToken } from './authApi';

let abortController = null;
let connectionStatus = 'OFFLINE'; // 'LIVE' | 'CONNECTING' | 'RECONNECTING' | 'OFFLINE'
let retryCount = 0;
let reconnectTimer = null;
let explicitClose = false;
let isRefreshing = false;

// Subscriptions map: eventType -> Set of callback functions
const subscribers = new Map();

// Status change subscribers
const statusSubscribers = new Set();

/**
 * Check if the currently authenticated user is authorized to subscribe to
 * the tenant-specific real-time telemetry stream (/api/security/stream).
 *
 * The telemetry stream is strictly reserved for Client Admins ('ADMIN') and SOC Analysts ('ANALYST')
 * associated with a client organization tenant. Super Admins are platform
 * administrators and do not subscribe to tenant telemetry streams.
 */
function isStreamSupported() {
  const token = getAccessToken();
  if (!token) return false;
  const user = getSessionUser();
  const payload = parseJwtPayload(token);
  const role = user?.role || payload?.role;
  const clientId = user?.clientId || user?.client_id || payload?.clientId;

  if (role === 'SUPER_ADMIN') {
    return false;
  }
  if (role !== 'ADMIN' && role !== 'ANALYST') {
    return false;
  }
  if (!clientId) {
    return false;
  }
  return true;
}

/**
 * Notify all status subscribers
 */
function setStatus(newStatus) {
  if (connectionStatus !== newStatus) {
    connectionStatus = newStatus;
    statusSubscribers.forEach((cb) => {
      try {
        cb(newStatus);
      } catch (err) {
        console.warn('[Realtime Client] Status listener error:', err);
      }
    });
  }
}

/**
 * Dispatch an incoming event to registered callbacks
 */
function dispatchEvent(eventType, data) {
  const cbs = subscribers.get(eventType);
  if (cbs && cbs.size > 0) {
    cbs.forEach((cb) => {
      try {
        cb(data);
      } catch (err) {
        console.warn(`[Realtime Client] Error executing handler for ${eventType}:`, err);
      }
    });
  }

  // Also dispatch to wildcard listeners ('*')
  const wildcardCbs = subscribers.get('*');
  if (wildcardCbs && wildcardCbs.size > 0) {
    wildcardCbs.forEach((cb) => {
      try {
        cb(eventType, data);
      } catch (err) {
        console.warn('[Realtime Client] Wildcard handler error:', err);
      }
    });
  }
}

/**
 * Schedule reconnect with exponential backoff
 */
function scheduleReconnect() {
  if (explicitClose) return;

  if (!isStreamSupported()) {
    explicitClose = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    setStatus('OFFLINE');
    return;
  }

  if (reconnectTimer) clearTimeout(reconnectTimer);

  // Cease repeated reconnects after max attempts
  if (retryCount >= 10) {
    console.warn('[Realtime Client] Maximum reconnect attempts reached (10). Halting auto-reconnect.');
    setStatus('OFFLINE');
    return;
  }

  setStatus('RECONNECTING');
  retryCount++;

  const delayMs = Math.min(1000 * Math.pow(1.5, retryCount), 15000);
  console.log(`[Realtime Client] Reconnecting in ${Math.round(delayMs / 1000)}s (attempt ${retryCount})...`);

  reconnectTimer = setTimeout(() => {
    initRealtimeConnection();
  }, delayMs);
}

/**
 * Parse an SSE block into event type and data payload.
 * Correctly handles multiline data fields, comments, and heartbeats.
 */
function parseAndDispatchSseBlock(block) {
  const lines = block.split('\n');
  let eventType = 'message';
  const dataLines = [];

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (!line || line.startsWith(':')) {
      // Empty line or comment/heartbeat line — keep connection alive and ignore payload
      continue;
    }
    if (line.startsWith('event:')) {
      eventType = line.slice(6).trim();
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trim());
    }
  }

  if (dataLines.length > 0) {
    const rawData = dataLines.join('\n');
    try {
      const parsed = JSON.parse(rawData);
      if (eventType === 'SYSTEM_STATUS' && parsed.status === 'LIVE') {
        setStatus('LIVE');
      }
      dispatchEvent(eventType, parsed);
    } catch (err) {
      console.warn(`[Realtime Client] Failed to parse ${eventType} payload:`, err);
    }
  }
}

/**
 * Initialize authenticated real-time stream connection via fetch() ReadableStream.
 * Transmits the JWT exclusively via the Authorization: Bearer header.
 *
 * @param {boolean} [isRetry=false] - Whether this call is an immediate post-refresh retry
 */
export async function initRealtimeConnection(isRetry = false) {
  const token = await getValidAccessToken();
  if (!token) {
    setStatus('OFFLINE');
    return null;
  }

  // Gracefully handle Super Admin and unsupported roles:
  // Do not connect to tenant-specific telemetry stream and prevent 403 / reconnect loops.
  if (!isStreamSupported()) {
    if (abortController) {
      try { abortController.abort(); } catch {}
      abortController = null;
    }
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    explicitClose = true;
    setStatus('OFFLINE');
    return null;
  }

  // If already connected or connecting, do not open redundant connections
  if (abortController && (connectionStatus === 'LIVE' || connectionStatus === 'CONNECTING')) {
    return abortController;
  }

  // Cancel any existing controller before opening a new connection
  if (abortController) {
    try { abortController.abort(); } catch {}
    abortController = null;
  }

  explicitClose = false;
  setStatus(retryCount > 0 ? 'RECONNECTING' : 'CONNECTING');

  const controller = new AbortController();
  abortController = controller;
  const signal = controller.signal;

  try {
    const streamUrl = '/api/security/stream';
    const response = await fetch(streamUrl, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'text/event-stream',
      },
      signal,
    });

    // Handle token expiry on connection attempt
    if (response.status === 401) {
      if (!isRetry && !isRefreshing) {
        isRefreshing = true;
        console.warn('[Realtime Client] Stream received 401. Attempting silent token refresh...');
        try {
          const freshToken = await refreshAccessToken();
          isRefreshing = false;
          if (freshToken) {
            return initRealtimeConnection(true);
          }
        } catch {
          isRefreshing = false;
        }
      }
      console.warn('[Realtime Client] Authentication expired or refresh failed. Closing stream.');
      explicitClose = true;
      setStatus('OFFLINE');
      return null;
    }

    // Role guard or deactivated organization
    if (response.status === 403) {
      console.warn('[Realtime Client] Telemetry stream not authorized for this role or organization (403).');
      explicitClose = true;
      setStatus('OFFLINE');
      return null;
    }

    if (!response.ok) {
      throw new Error(`HTTP stream handshake failed: ${response.status} ${response.statusText}`);
    }

    if (!response.body) {
      throw new Error('ReadableStream not supported by browser response body.');
    }

    retryCount = 0;
    setStatus('LIVE');
    console.log('[Realtime Client] Connected to 24/7 SOC Security Stream via secure Bearer header.');

    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        // Normalize CRLF to LF
        buffer = buffer.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

        const parts = buffer.split('\n\n');
        // Keep the last partial chunk in buffer
        buffer = parts.pop() || '';

        for (const block of parts) {
          if (!block.trim()) continue;
          parseAndDispatchSseBlock(block);
        }
      }
    } catch (readErr) {
      if (signal.aborted) {
        // Intentional client-side disconnect
        return null;
      }
      console.warn('[Realtime Client] Stream read interrupted:', readErr.message || readErr);
    } finally {
      if (!signal.aborted && !explicitClose) {
        scheduleReconnect();
      }
    }
  } catch (err) {
    if (signal.aborted) {
      return null;
    }
    console.error('[Realtime Client] Stream connection error:', err.message || err);
    scheduleReconnect();
  }

  return abortController;
}

/**
 * Close stream cleanly (e.g. on logout or component unmount)
 */
export function closeRealtimeConnection() {
  explicitClose = true;
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (abortController) {
    try {
      abortController.abort();
    } catch {}
    abortController = null;
  }
  retryCount = 0;
  setStatus('OFFLINE');
  console.log('[Realtime Client] Disconnected from SOC stream.');
}

/**
 * Subscribe to specific real-time event type
 * @param {string} eventType - e.g. 'SECURITY_EVENT', 'THREAT_ALERT', etc.
 * @param {Function} callback - (data) => void
 * @returns {Function} unsubscribe function
 */
export function subscribeToRealtimeEvent(eventType, callback) {
  if (!subscribers.has(eventType)) {
    subscribers.set(eventType, new Set());
  }
  subscribers.get(eventType).add(callback);

  // Auto-connect only if stream is supported for this role
  if (isStreamSupported() && (!abortController || connectionStatus === 'OFFLINE')) {
    initRealtimeConnection();
  }

  return () => {
    const cbs = subscribers.get(eventType);
    if (cbs) {
      cbs.delete(callback);
      if (cbs.size === 0) {
        subscribers.delete(eventType);
      }
    }
  };
}

/**
 * Subscribe to connection status changes (LIVE, CONNECTING, RECONNECTING, OFFLINE)
 * @param {Function} callback - (status) => void
 * @returns {Function} unsubscribe function
 */
export function subscribeToConnectionStatus(callback) {
  statusSubscribers.add(callback);
  callback(connectionStatus); // Initial notification

  return () => {
    statusSubscribers.delete(callback);
  };
}

/**
 * Get current status synchronously
 */
export function getConnectionStatus() {
  return connectionStatus;
}

// Window lifecycle listeners for network online and tab refocus
if (typeof window !== 'undefined') {
  window.addEventListener('online', () => {
    if (isStreamSupported() && connectionStatus !== 'LIVE') {
      console.log('[Realtime Client] Network online restored. Checking stream connection...');
      initRealtimeConnection();
    }
  });

  window.addEventListener('offline', () => {
    console.log('[Realtime Client] Network offline.');
    setStatus('OFFLINE');
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && connectionStatus !== 'LIVE' && !explicitClose && isStreamSupported()) {
      console.log('[Realtime Client] Tab focused. Restoring stream...');
      initRealtimeConnection();
    }
  });
}
