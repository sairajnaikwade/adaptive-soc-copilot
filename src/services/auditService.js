'use strict';
/**
 * auditService.js
 * Records security events to the audit_logs table.
 * Never stores passwords or raw OTPs.
 */
const { query } = require('../db/pool');

/**
 * Recognised event types:
 *   login_attempt | password_failed | otp_sent | otp_failed |
 *   otp_verified  | login_success   | logout   | account_locked |
 *   otp_expired   | otp_max_attempts| resend_otp | password_reset_requested |
 *   password_reset_completed | admin_action | analyst_flag
 */

/**
 * Log a security event.
 * @param {string|null} userId     UUID of the user (null if not yet identified)
 * @param {string}      eventType  Event identifier string
 * @param {string|null} ipAddress  Client IP address
 * @param {object}      metadata   Any extra safe data (no passwords/OTPs)
 */
async function logEvent(userId, eventType, ipAddress = null, metadata = {}) {
  try {
    await query(
      `INSERT INTO audit_logs (user_id, event_type, ip_address, metadata)
       VALUES ($1, $2, $3, $4)`,
      [userId || null, eventType, ipAddress || null, JSON.stringify(metadata)]
    );
  } catch (err) {
    // Audit logging should never crash the main request
    console.error('[Audit] Failed to log event:', eventType, err.message);
  }
}

module.exports = { logEvent };
