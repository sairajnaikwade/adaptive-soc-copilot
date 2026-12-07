/**
 * authApi.js — Frontend service for all /api/auth/* calls.
 *
 * Keeps API logic out of React components.
 * Never stores or logs passwords or OTPs.
 */

const BASE = '/api/auth';

/** Generic JSON fetch wrapper */
async function apiFetch(path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify(body),
  });

  let data;
  try {
    data = await res.json();
  } catch {
    if (res.status === 429) {
      data = { success: false, error: 'Too many attempts. Please wait a moment and try again.' };
    } else {
      data = { success: false, error: 'Server returned an unexpected response.' };
    }
  }

  if (res.status === 429 && (!data || !data.error)) {
    data = { success: false, error: 'Too many attempts. Please wait a moment and try again.' };
  }

  return { ok: res.ok, status: res.status, data };
}

/**
 * Step 1 — Submit email + password.
 * Backend verifies credentials and either:
 * - returns requiresAccountSelection: true with candidate accounts (if multiple match), OR
 * - sends a 4-digit LOGIN OTP (if exactly one account matches).
 * @param {string} email
 * @param {string} password
 * @param {string} [loginType] - 'super-admin' | 'client'
 * @param {string} [role] - optional role hint
 * @param {string} [accountId] - optional explicit accountId selected by user
 */
export async function loginRequest(email, password, loginType, role, accountId) {
  return apiFetch('/login', { email, password, loginType, role, accountId });
}

/**
 * Step 2 — Submit the 4-digit LOGIN OTP to complete authentication.
 * On success the response contains { accessToken, user }.
 * @param {string} email
 * @param {string} otp
 * @param {string} [accountId] - optional explicit accountId
 * @param {boolean} [rememberMe] - whether Remember Me was requested
 */
export async function verifyOtpRequest(email, otp, accountId, rememberMe = true) {
  return apiFetch('/verify-otp', { email, otp, accountId, rememberMe });
}

/**
 * Resend OTP (subject to 60s cooldown enforced server-side).
 * @param {string} email
 * @param {'LOGIN'|'PASSWORD_RESET'} purpose
 * @param {string} [accountId]
 */
export async function resendOtpRequest(email, purpose = 'LOGIN', accountId) {
  return apiFetch('/resend-otp', { email, purpose, accountId });
}

/**
 * Forgot password — Step 1.
 * Sends a 4-digit PASSWORD_RESET OTP to the registered email.
 * Always returns a generic message (prevents account enumeration).
 */
export async function forgotPasswordRequest(email, accountId) {
  return apiFetch('/forgot-password', { email, accountId });
}

/**
 * Forgot password — Step 2.
 * Verify the 4-digit PASSWORD_RESET OTP.
 * On success, the caller may advance to the new-password form.
 */
export async function verifyResetOtpRequest(email, otp, accountId) {
  return apiFetch('/verify-reset-otp', { email, otp, accountId });
}

/**
 * Forgot password — Step 3.
 * Apply the new password. The backend re-verifies the OTP before committing.
 * @param {string} email
 * @param {string} otp          The same 4-digit code the user entered in Step 2
 * @param {string} newPassword
 * @param {string} confirmPassword
 * @param {string} [accountId]
 */
export async function resetPasswordRequest(email, otp, newPassword, confirmPassword, accountId) {
  return apiFetch('/reset-password', { email, otp, newPassword, confirmPassword, accountId });
}

/** ---- Session helpers ---- */

const TOKEN_KEY    = 'soc_access_token';
const USER_KEY     = 'soc_user';
const REMEMBER_KEY = 'soc_remembered_email';

/**
 * Safely parse a JWT payload without external dependencies.
 */
export function parseJwtPayload(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    let base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    while (base64.length % 4 !== 0) {
      base64 += '=';
    }
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const decoded = new TextDecoder().decode(bytes);
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

/**
 * Check if a JWT access token is expired using its exp payload claim.
 * Returns true if token is missing, malformed, or past its expiration timestamp.
 */
export function isTokenExpired(token) {
  if (!token || typeof token !== 'string') return true;
  if (token === 'null' || token === 'undefined' || !token.includes('.')) return true;
  const payload = parseJwtPayload(token);
  if (!payload || typeof payload !== 'object') return true;
  if (!payload.exp || typeof payload.exp !== 'number') return true;
  return (Date.now() / 1000) >= payload.exp;
}

/** Single-flight token refresh mutex to prevent concurrent refresh storms */
let refreshPromise = null;
let heartbeatInterval = null;
let listenersAttached = false;

function handleVisibilityOrFocus() {
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
    return;
  }
  const token = getAccessToken();
  if (!token) return;
  const payload = parseJwtPayload(token);
  const now = Math.floor(Date.now() / 1000);
  // If expiring within 3 minutes (180s) or already expired, silently refresh proactively
  if (!payload?.exp || (payload.exp - now < 180)) {
    refreshAccessToken().catch(() => {});
  }
}

/**
 * Start proactive silent heartbeat to prevent session expiration during inactivity.
 * Periodically checks token expiration and silently refreshes before it runs out.
 */
export function startProactiveHeartbeat() {
  if (typeof window === 'undefined') return;

  if (!listenersAttached) {
    window.addEventListener('focus', handleVisibilityOrFocus);
    document.addEventListener('visibilitychange', handleVisibilityOrFocus);
    listenersAttached = true;
  }

  if (heartbeatInterval) return;

  // Run every 2 minutes: if access token has < 4 minutes remaining, refresh silently
  heartbeatInterval = setInterval(() => {
    const token = getAccessToken();
    if (!token) {
      stopProactiveHeartbeat();
      return;
    }
    const payload = parseJwtPayload(token);
    const now = Math.floor(Date.now() / 1000);
    if (!payload?.exp || (payload.exp - now < 240)) {
      refreshAccessToken().catch(() => {});
    }
  }, 120000);
}

/** Stop proactive silent heartbeat and remove listeners. */
export function stopProactiveHeartbeat() {
  if (heartbeatInterval) {
    clearInterval(heartbeatInterval);
    heartbeatInterval = null;
  }
  if (listenersAttached && typeof window !== 'undefined') {
    window.removeEventListener('focus', handleVisibilityOrFocus);
    document.removeEventListener('visibilitychange', handleVisibilityOrFocus);
    listenersAttached = false;
  }
}

/**
 * Save authenticated session to storage.
 * Saves to both sessionStorage and localStorage to support session persistence
 * across page reloads, tab navigation, and browser restarts until manual logout.
 * Remember Me persists the email address to localStorage.
 */
export function saveSession(accessToken, user, rememberEmail = false) {
  if (accessToken) {
    try {
      sessionStorage.setItem(TOKEN_KEY, accessToken);
      localStorage.setItem(TOKEN_KEY, accessToken);
    } catch {}
  }
  if (user) {
    try {
      sessionStorage.setItem(USER_KEY, JSON.stringify(user));
      localStorage.setItem(USER_KEY, JSON.stringify(user));
    } catch {}
  }
  if (rememberEmail && user?.email) {
    try {
      localStorage.setItem(REMEMBER_KEY, user.email);
    } catch {}
  }
  startProactiveHeartbeat();
}

/** Retrieve saved access token (checks sessionStorage then localStorage). */
export function getAccessToken() {
  let token = null;
  try {
    token = sessionStorage.getItem(TOKEN_KEY) || localStorage.getItem(TOKEN_KEY);
  } catch {}
  if (!token || token === 'null' || token === 'undefined') {
    return null;
  }
  return token;
}

/** Retrieve saved user object from active session (checks sessionStorage then localStorage). */
export function getSessionUser() {
  let raw = null;
  try {
    raw = sessionStorage.getItem(USER_KEY) || localStorage.getItem(USER_KEY);
  } catch {}
  if (!raw || raw === 'null' || raw === 'undefined') return null;
  try {
    const user = JSON.parse(raw);
    if (!user || typeof user !== 'object' || !user.role) {
      return null;
    }
    return user;
  } catch {
    return null;
  }
}

/** Clear session across all storage and terminate active heartbeat. */
export function clearSession() {
  stopProactiveHeartbeat();
  try {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  } catch {}
}

/**
 * Silently refresh the access token via the HttpOnly refresh token cookie.
 * Deduplicates concurrent refresh attempts across simultaneous API calls.
 */
export async function refreshAccessToken() {
  if (refreshPromise) {
    return refreshPromise;
  }

  refreshPromise = (async () => {
    try {
      const res = await fetch(`${BASE}/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
      });

      let data;
      try {
        data = await res.json();
      } catch {
        data = null;
      }

      if (res.ok && data?.success && data?.accessToken) {
        const currentUser = getSessionUser();
        saveSession(data.accessToken, data.user || currentUser);
        return data.accessToken;
      }

      // Explicit 401 or 403 means the refresh token is truly expired, revoked, or account disabled
      if (res.status === 401 || res.status === 403) {
        clearSession();
      }
      return null;
    } catch (err) {
      console.warn('[authApi] Silent refresh network error:', err?.message || err);
      // Temporary network failure: do NOT destroy the valid session
      return null;
    } finally {
      refreshPromise = null;
    }
  })();

  return refreshPromise;
}

/**
 * Returns a guaranteed valid access token.
 * Proactively refreshes the token if it is expired or expiring within 120 seconds.
 */
export async function getValidAccessToken() {
  const token = getAccessToken();
  if (!token) {
    return await refreshAccessToken();
  }

  const payload = parseJwtPayload(token);
  const now = Math.floor(Date.now() / 1000);
  const isExpiringSoon = payload?.exp ? (payload.exp - now < 120) : isTokenExpired(token);

  if (isExpiringSoon) {
    const refreshedToken = await refreshAccessToken();
    return refreshedToken || (isTokenExpired(token) ? null : token);
  }

  return token;
}

/**
 * Explicit sign-out request.
 * Notifies the backend to revoke refresh token and clear HttpOnly cookie,
 * then clears all client-side session storage.
 */
export async function logoutRequest() {
  stopProactiveHeartbeat();
  try {
    await fetch(`${BASE}/logout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
    });
  } catch (err) {
    console.warn('[authApi] Logout request error:', err?.message || err);
  } finally {
    clearSession();
  }
}

/**
 * Sign out: notify the server (best effort, records the logout in the audit log)
 * and clear the local session. keepalive lets the request finish across the redirect.
 */
export function signOut() {
  stopProactiveHeartbeat();
  const token = getAccessToken();
  if (token) {
    fetch(`${BASE}/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      keepalive: true,
    }).catch(() => {});
  }
  clearSession();
}

/** Get remembered email from localStorage (set when "Remember me" is checked). */
export function getRememberedEmail() {
  return localStorage.getItem(REMEMBER_KEY) || '';
}

/** Clear remembered email. */
export function clearRememberedEmail() {
  localStorage.removeItem(REMEMBER_KEY);
}

/** Check if a valid, non-expired session exists synchronously. */
export function isAuthenticated() {
  const token = getAccessToken();
  const user = getSessionUser();
  return Boolean(token && user && !isTokenExpired(token));
}

// Auto-start heartbeat if a valid session is already present on module load
if (typeof window !== 'undefined') {
  try {
    if (getAccessToken()) {
      startProactiveHeartbeat();
    }
  } catch {}
}

