/**
 * RequireSuperAdmin.jsx
 *
 * Authentication & authorization guard for the Super Admin area.
 *
 * Checks:
 *   1. sessionStorage contains a valid access token  → else redirect to /super-admin/login
 *   2. The stored user object has role === 'SUPER_ADMIN' → else redirect to /client/login
 *
 * NOTE: The backend is the ultimate authorization authority.
 * This guard is a UX convenience only — every backend API call
 * also requires a valid JWT and enforces the SUPER_ADMIN role.
 * A tampered sessionStorage value will fail on the first API call.
 */
import React from 'react';
import { Navigate } from 'react-router-dom';
import { getAccessToken, getSessionUser } from '../../services/authApi';

export default function RequireSuperAdmin({ children }) {
  const token = getAccessToken();
  const user  = getSessionUser();

  // No session at all → go to super admin login
  if (!token || !user) {
    return <Navigate to="/super-admin/login" replace />;
  }

  // Has session but wrong role → go to client login (don't reveal SA login)
  if (user.role !== 'SUPER_ADMIN') {
    return <Navigate to="/client/login" replace />;
  }

  return children;
}
