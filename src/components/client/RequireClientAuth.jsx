/**
 * RequireClientAuth.jsx
 *
 * Authentication & authorization guard for the Client Workspace (Admin & Analyst).
 *
 * Checks:
 *   1. sessionStorage contains a valid access token -> else redirect to /client/login
 *   2. The stored user object has role === 'ADMIN' or 'ANALYST'
 *      If role is 'SUPER_ADMIN', redirect to /super-admin.
 */
import React from 'react';
import { Navigate } from 'react-router-dom';
import { getAccessToken, getSessionUser } from '../../services/authApi';

export default function RequireClientAuth({ children }) {
  const token = getAccessToken();
  const user = getSessionUser();

  if (!token || !user) {
    return <Navigate to="/client/login" replace />;
  }

  // Super Admin belongs to platform management
  if (user.role === 'SUPER_ADMIN') {
    return <Navigate to="/super-admin" replace />;
  }

  if (user.role !== 'ADMIN' && user.role !== 'ANALYST') {
    return <Navigate to="/client/login" replace />;
  }

  return children;
}
