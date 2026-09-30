/**
 * RegisterWebsitePage.jsx
 * Route: /super-admin/websites/new
 *
 * Redirects seamlessly to /super-admin/websites?action=register to open
 * the interactive Website Registration modal.
 */
import React from 'react';
import { Navigate } from 'react-router-dom';

export default function RegisterWebsitePage() {
  return <Navigate to="/super-admin/websites?action=register" replace />;
}
