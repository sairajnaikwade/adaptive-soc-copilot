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
    body: JSON.stringify(body),
  });

  let data;
  try {
    data = await res.json();
  } catch {
    data = { success: false, error: 'Server returned an unexpected response.' };
  }

  return { ok: res.ok, status: res.status, data };
}

/**
 * Step 1 — Submit email + password.
 * Backend verifies credentials and sends a 4-digit LOGIN OTP.
 */
export async function loginRequest(email, password, loginType) {
  return apiFetch('/login', { email, password, loginType });
}

/**
 * Step 2 — Submit the 4-digit LOGIN OTP to complete authentication.
 * On success the response contains { accessToken, user }.
 */
export async function verifyOtpRequest(email, otp) {
  return apiFetch('/verify-otp', { email, otp });
}

/**
 * Resend OTP (subject to 60s cooldown enforced server-side).
 * @param {string} email
 * @param {'LOGIN'|'PASSWORD_RESET'} purpose
 */
export async function resendOtpRequest(email, purpose = 'LOGIN') {
  return apiFetch('/resend-otp', { email, purpose });
}

/**
 * Forgot password — Step 1.
 * Sends a 4-digit PASSWORD_RESET OTP to the registered email.
 * Always returns a generic message (prevents account enumeration).
 */
export async function forgotPasswordRequest(email) {
  return apiFetch('/forgot-password', { email });
}

/**
 * Forgot password — Step 2.
 * Verify the 4-digit PASSWORD_RESET OTP.
 * On success, the caller may advance to the new-password form.
 */
export async function verifyResetOtpRequest(email, otp) {
  return apiFetch('/verify-reset-otp', { email, otp });
}

/**
 * Forgot password — Step 3.
 * Apply the new password.  The backend re-verifies the OTP before committing.
 * @param {string} email
 * @param {string} otp          The same 4-digit code the user entered in Step 2
 * @param {string} newPassword
 * @param {string} confirmPassword
 */
export async function resetPasswordRequest(email, otp, newPassword, confirmPassword) {
  return apiFetch('/reset-password', { email, otp, newPassword, confirmPassword });
}

/** ---- Session helpers ---- */

const TOKEN_KEY    = 'soc_access_token';
const USER_KEY     = 'soc_user';
const REMEMBER_KEY = 'soc_remembered_email';

/**
 * Save authenticated session to sessionStorage (cleared on tab close).
 * If rememberEmail is true, also persist the email to localStorage.
 */
export function saveSession(accessToken, user, rememberEmail = false) {
  sessionStorage.setItem(TOKEN_KEY, accessToken);
  sessionStorage.setItem(USER_KEY, JSON.stringify(user));
  if (rememberEmail) {
    localStorage.setItem(REMEMBER_KEY, user.email);
  }
}

/** Retrieve saved access token. */
export function getAccessToken() {
  return sessionStorage.getItem(TOKEN_KEY);
}

/** Retrieve saved user object. */
export function getSessionUser() {
  const raw = sessionStorage.getItem(USER_KEY);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

/** Clear session (logout). */
export function clearSession() {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(USER_KEY);
}

/** Get remembered email from localStorage (set when "Remember me" is checked). */
export function getRememberedEmail() {
  return localStorage.getItem(REMEMBER_KEY) || '';
}

/** Clear remembered email. */
export function clearRememberedEmail() {
  localStorage.removeItem(REMEMBER_KEY);
}

/** Check if a session exists. */
export function isAuthenticated() {
  return !!getAccessToken();
}
