/**
 * SuperAdminTopbar.jsx
 *
 * Top navigation bar for the Super Admin panel.
 *
 * Props:
 *   pageTitle   : string  — current page name
 *   onMenuToggle: () => void — for mobile hamburger
 */
import React from 'react';
import {
  Bell,
  Menu,
  Shield,
  CheckCircle,
} from 'lucide-react';
import { getSessionUser } from '../../services/authApi';

export default function SuperAdminTopbar({ pageTitle, onMenuToggle }) {
  const user = getSessionUser();
  const displayName = user?.name || 'Super Admin';

  return (
    <header className="sa-topbar" role="banner">
      {/* ---- Left: hamburger (mobile) + page title ---- */}
      <div className="sa-topbar-left">
        <button
          className="sa-hamburger"
          onClick={onMenuToggle}
          aria-label="Toggle navigation menu"
        >
          <Menu size={18} strokeWidth={2} />
        </button>

        <div className="sa-topbar-title-wrap">
          <h1 className="sa-topbar-title">{pageTitle}</h1>
          <span className="sa-topbar-breadcrumb">SOC CoPilot Platform</span>
        </div>
      </div>

      {/* ---- Right: status + notifications + profile ---- */}
      <div className="sa-topbar-right">
        {/* System Status */}
        <div className="sa-status-pill" title="Platform systems operational" aria-label="System status: operational">
          <CheckCircle size={11} strokeWidth={2.5} className="sa-status-icon" />
          <span>Systems Operational</span>
        </div>

        {/* Notifications */}
        <button className="sa-icon-btn" aria-label="Notifications" title="Notifications">
          <Bell size={16} strokeWidth={1.8} />
          {/* Notification dot — hidden until backend provides count */}
          {/* <span className="sa-notif-dot" /> */}
        </button>

        {/* Profile + role */}
        <div className="sa-topbar-profile" aria-label={`Signed in as ${displayName}`}>
          <div className="sa-topbar-avatar" aria-hidden="true">
            {displayName.charAt(0).toUpperCase()}
          </div>
          <div className="sa-topbar-profile-info">
            <span className="sa-topbar-name">{displayName}</span>
            <span className="sa-topbar-role">
              <Shield size={9} strokeWidth={2.5} />
              SUPER ADMIN
            </span>
          </div>
        </div>
      </div>
    </header>
  );
}
