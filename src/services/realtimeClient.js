/**
 * realtimeClient.js — SOC CoPilot Real-Time Security Stream Client
 *
 * Frontend service that manages the authenticated Server-Sent Events (SSE) connection.
 *
 * Features:
 * - Singleton connection lifecycle per authenticated session
 * - Live connection status tracking (LIVE, CONNECTING, RECONNECTING, OFFLINE)
 * - Exponential backoff auto-reconnection
 * - Tab visibility and browser network online/offline resilience
 * - Event-driven pub/sub architecture for React components
 * - Zero external dependencies (pure browser EventSource API)
 */
import { getValidAccessToken, getAccessToken, getSessionUser, parseJwtPayload } from './authApi';

let eventSource = null;
let connectionStatus = 'OFFLINE'; // 'LIVE' | 'CONNECTING' | 'RECONNECTING' | 'OFFLINE'
let retryCount = 0;
let reconnectTimer = null;
let explicitClose = false;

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
 * Initialize authenticated real-time stream connection
 */
export async function initRealtimeConnection() {
  const token = await getValidAccessToken();
  if (!token) {
    setStatus('OFFLINE');
    return null;
  }

  // Gracefully handle Super Admin and unsupported roles:
  // Do not connect to tenant-specific telemetry stream and prevent 403 / reconnect loops.
  if (!isStreamSupported()) {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    explicitClose = true;
    setStatus('OFFLINE');
    return null;
  }

  if (eventSource && (eventSource.readyState === EventSource.OPEN || eventSource.readyState === EventSource.CONNECTING)) {
    return eventSource;
  }

  explicitClose = false;
  setStatus(retryCount > 0 ? 'RECONNECTING' : 'CONNECTING');

  try {
    if (eventSource) {
      eventSource.close();
    }

    const streamUrl = `/api/security/stream?token=${encodeURIComponent(token)}`;
    eventSource = new EventSource(streamUrl);

    eventSource.onopen = () => {
      retryCount = 0;
      setStatus('LIVE');
      console.log('[Realtime Client] ✅ Connected to 24/7 SOC Security Stream.');
    };

    eventSource.onerror = (err) => {
      console.warn('[Realtime Client] Stream connection interrupted:', err);
      if (eventSource) {
        eventSource.close();
        eventSource = null;
      }

      if (!isStreamSupported()) {
        explicitClose = true;
        setStatus('OFFLINE');
        return;
      }

      scheduleReconnect();
    };

    // Standard SOC Event Handlers
    const supportedEvents = [
      'SYSTEM_STATUS',
      'SECURITY_EVENT',
      'THREAT_ALERT',
      'INCIDENT_CREATED',
      'INCIDENT_UPDATED',
      'TRUST_SCORE_UPDATED',
      'THREAT_CONFIDENCE_UPDATED',
      'ANALYST_FLAG',
      'RESPONSE_ACTION',
    ];

    supportedEvents.forEach((eventType) => {
      eventSource.addEventListener(eventType, (e) => {
        try {
          const parsed = JSON.parse(e.data);
          if (eventType === 'SYSTEM_STATUS' && parsed.status === 'LIVE') {
            setStatus('LIVE');
          }
          dispatchEvent(eventType, parsed);
        } catch (err) {
          console.warn(`[Realtime Client] Failed to parse ${eventType} payload:`, err);
        }
      });
    });

  } catch (err) {
    console.error('[Realtime Client] Initialization error:', err);
    scheduleReconnect();
  }

  return eventSource;
}

/**
 * Close stream cleanly (e.g. on logout)
 */
export function closeRealtimeConnection() {
  explicitClose = true;
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (eventSource) {
    eventSource.close();
    eventSource = null;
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
  if (isStreamSupported() && (!eventSource || eventSource.readyState === EventSource.CLOSED)) {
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
