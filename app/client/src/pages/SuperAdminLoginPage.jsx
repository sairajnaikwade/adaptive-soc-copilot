import React from 'react';
import SecurityBackground from '../components/SecurityBackground';
import LoginContainer from '../components/LoginContainer';
import { LeftSideDeco, RightSideDeco } from '../components/SideStats';

/**
 * SuperAdminLoginPage
 * Route: /super-admin/login
 *
 * Renders the full login page layout configured for the Super Admin role.
 * No role selector is shown; a Super Admin badge is displayed instead.
 */
export default function SuperAdminLoginPage() {
  return (
    <div className="login-page" id="soc-super-admin-login-page">
      {/* Animated cybersecurity background */}
      <SecurityBackground />

      {/* Outside card left decoration */}
      <LeftSideDeco />

      {/* Main login container — Super Admin mode */}
      <LoginContainer mode="super-admin" />

      {/* Outside card right decoration */}
      <RightSideDeco />
    </div>
  );
}
