'use strict';
/**
 * auth.js — Express middleware for JWT authentication and role-based authorization.
 *
 * Middleware:
 *   authenticateToken   — validates JWT, attaches req.user
 *   requireRole(...roles) — factory that returns a guard middleware
 *   requireSameClient   — ensures the authenticated user's client_id
 *                         matches the resource being accessed
 *
 * SECURITY: The backend ALWAYS derives roles and client_id from the signed JWT,
 * never from the request body or URL parameters.
 */
const jwt = require('jsonwebtoken');
const { query } = require('../db/pool');

// ---------------------------------------------------------------------------
// Helper — extract token from Authorization: Bearer <token>
// ---------------------------------------------------------------------------
function extractToken(req) {
  const authHeader = req.headers['authorization'];
  if (authHeader && typeof authHeader === 'string') {
    const parts = authHeader.trim().split(/\s+/);
    if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') {
      const t = parts[1].trim();
      return (t && t !== 'null' && t !== 'undefined') ? t : null;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// authenticateToken
// ---------------------------------------------------------------------------
async function authenticateToken(req, res, next) {
  const token = extractToken(req);

  if (!token) {
    return res.status(401).json({
      success: false,
      error: 'Authentication required. Please sign in.',
    });
  }

  let payload;
  try {
    payload = jwt.verify(token, process.env.JWT_SECRET);
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({
        success: false,
        error: 'Session expired. Please sign in again.',
      });
    }
    return res.status(401).json({
      success: false,
      error: 'Invalid authentication token.',
    });
  }

  // Verify the user still exists and is active (catches deactivated accounts).
  // A database failure is a server problem, not an invalid session, so it must not return 401.
  let result;
  try {
    result = await query(
      `SELECT u.id, u.client_id, u.name, u.email, u.role, u.is_active,
              c.is_active AS client_is_active
       FROM users u
       LEFT JOIN clients c ON c.id = u.client_id
       WHERE u.id = $1 LIMIT 1`,
      [payload.userId]
    );
  } catch {
    return res.status(503).json({
      success: false,
      error: 'Service temporarily unavailable. Please try again in a moment.',
    });
  }

  if (result.rows.length === 0 || !result.rows[0].is_active) {
    return res.status(401).json({
      success: false,
      error: 'Account not found or has been disabled.',
    });
  }

  const user = result.rows[0];

  // A deactivated client organization pauses access for all of its users
  if (user.client_id && user.client_is_active === false) {
    return res.status(403).json({
      success: false,
      error: 'Your organization has been deactivated. Please contact the platform administrator.',
    });
  }

  // Attach clean user object — never expose password_hash
  req.user = {
    id: user.id,
    clientId: user.client_id,
    name: user.name,
    email: user.email,
    role: user.role,
  };

  next();
}

// ---------------------------------------------------------------------------
// requireRole — factory returning a guard for one or more allowed roles
// ---------------------------------------------------------------------------
function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        error: 'Authentication required.',
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        error: 'Access denied. Insufficient permissions.',
      });
    }

    next();
  };
}

// ---------------------------------------------------------------------------
// requireSameClient — ensures user can only access their own client's data
// SUPER_ADMIN is exempt (can access all clients)
// ---------------------------------------------------------------------------
function requireSameClient(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ success: false, error: 'Authentication required.' });
  }

  // Super admin can access everything
  if (req.user.role === 'SUPER_ADMIN') {
    return next();
  }

  // For other roles, the clientId from the JWT must be present
  if (!req.user.clientId) {
    return res.status(403).json({
      success: false,
      error: 'Access denied. No client association found.',
    });
  }

  // If the route specifies a clientId parameter, verify it matches
  const requestedClientId = req.params.clientId || req.query.clientId;
  if (requestedClientId && requestedClientId !== req.user.clientId) {
    return res.status(403).json({
      success: false,
      error: 'Access denied. Cannot access another client\'s data.',
    });
  }

  next();
}

module.exports = { authenticateToken, requireRole, requireSameClient };
