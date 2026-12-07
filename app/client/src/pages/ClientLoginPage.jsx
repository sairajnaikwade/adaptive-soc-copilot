import React from 'react';
import SecurityBackground from '../components/SecurityBackground';
import LoginContainer from '../components/LoginContainer';
import { LeftSideDeco, RightSideDeco } from '../components/SideStats';

/**
 * ClientLoginPage
 * Route: /client/login
 *
 * Renders the full login page layout configured for Client users.
 * Shows Admin / Analyst role selector. Super Admin option is NOT shown.
 */
export default function ClientLoginPage() {
  return (
    <div className="login-page" id="soc-client-login-page">
      {/* Animated cybersecurity background */}
      <SecurityBackground />

      {/* Outside card left decoration */}
      <LeftSideDeco />

      {/* Main login container — Client mode */}
      <LoginContainer mode="client" />

      {/* Outside card right decoration */}
      <RightSideDeco />
    </div>
  );
}
