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
import React, { useState, useEffect } from 'react';
import { Navigate } from 'react-router-dom';
import {
  getAccessToken,
  getSessionUser,
  isTokenExpired,
  refreshAccessToken,
} from '../../services/authApi';

export default function RequireSuperAdmin({ children }) {
  const token = getAccessToken();
  const user  = getSessionUser();

  const isSynchronouslyValid = Boolean(token && !isTokenExpired(token) && user?.role === 'SUPER_ADMIN');

  const [checking, setChecking] = useState(!isSynchronouslyValid);
  const [authorized, setAuthorized] = useState(isSynchronouslyValid);

  useEffect(() => {
    if (isSynchronouslyValid) {
      setAuthorized(true);
      setChecking(false);
      return;
    }

    let isMounted = true;

    async function verifyAndRestore() {
      // If user has another role (ADMIN or ANALYST), send to client workspace immediately
      if (user && user.role !== 'SUPER_ADMIN') {
        if (isMounted) {
          setAuthorized(false);
          setChecking(false);
        }
        return;
      }

      // Proactively attempt session restoration via HttpOnly refresh cookie
      const refreshedToken = await refreshAccessToken();
      const updatedUser = getSessionUser();

      if (isMounted) {
        if (refreshedToken && updatedUser?.role === 'SUPER_ADMIN') {
          setAuthorized(true);
        } else {
          setAuthorized(false);
        }
        setChecking(false);
      }
    }

    verifyAndRestore();

    return () => {
      isMounted = false;
    };
  }, [isSynchronouslyValid]);

  if (isSynchronouslyValid) {
    return children;
  }

  if (checking) {
    return (
      <div style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: '#0a0f0d',
        color: '#10b981',
        fontFamily: 'system-ui, -apple-system, sans-serif',
      }}>
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '1rem' }}>
          <div style={{
            width: '32px',
            height: '32px',
            border: '3px solid rgba(16, 185, 129, 0.2)',
            borderTopColor: '#10b981',
            borderRadius: '50%',
            animation: 'spin 0.8s linear infinite',
          }} />
          <span style={{ fontSize: '0.875rem', opacity: 0.8 }}>Verifying session security...</span>
        </div>
      </div>
    );
  }

  if (!authorized) {
    if (user && user.role !== 'SUPER_ADMIN') {
      return <Navigate to="/client/login" replace />;
    }
    const hadPreviousSession = Boolean(token || user);
    return <Navigate to={hadPreviousSession ? "/super-admin/login?session=expired" : "/super-admin/login"} replace />;
  }

  return children;
}
