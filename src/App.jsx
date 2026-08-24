import React from 'react';
import './App.css';
import SecurityBackground from './components/SecurityBackground';
import LoginContainer from './components/LoginContainer';
import { LeftSideDeco, RightSideDeco } from './components/SideStats';

export default function App() {
  return (
    <div className="login-page" id="soc-login-page">
      {/* Animated cybersecurity background */}
      <SecurityBackground />

      {/* Outside card left decoration */}
      <LeftSideDeco />

      {/* Main login container */}
      <LoginContainer />

      {/* Outside card right decoration */}
      <RightSideDeco />
    </div>
  );
}
