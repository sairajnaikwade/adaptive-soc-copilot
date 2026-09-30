/**
 * SuperAdminTopbar.jsx
 *
 * Premium top header — Super Admin panel.
 * Left  : hamburger (mobile) + search with Ctrl K hint
 * Right : bell (notification badge) + help + separator + avatar profile
 */
import React from 'react';
import {
  Menu,
  Search,
  Bell,
  HelpCircle,
  ChevronDown,
} from 'lucide-react';
import { getSessionUser } from '../../services/authApi';

export default function SuperAdminTopbar({ pageTitle, onMenuToggle }) {
  const user = getSessionUser();
  const displayName = user?.name || 'Super Admin';

  return (
    <header className="sa-topbar" role="banner">

      {/* ── Left: hamburger + search ── */}
      <div className="sa-topbar-left">
        <button
          className="sa-hamburger"
          onClick={onMenuToggle}
          aria-label="Toggle navigation menu"
        >
          <Menu size={17} strokeWidth={2} />
        </button>

        <label className="sa-search-field" htmlFor="sa-global-search" aria-label="Search platform">
          <Search size={14} strokeWidth={2} className="sa-search-ico" />
          <input
            id="sa-global-search"
            type="search"
            placeholder="Search clients, websites, users, requests..."
            autoComplete="off"
            spellCheck="false"
          />
          <kbd className="sa-search-kbd" aria-label="Keyboard shortcut Control K">
            Ctrl K
          </kbd>
        </label>
      </div>

      {/* ── Right: bell + help + separator + profile ── */}
      <div className="sa-topbar-right">

        {/* Notifications with badge */}
        <button className="sa-icon-btn sa-notif-btn" aria-label="Notifications — 3 unread" title="Notifications">
          <Bell size={16} strokeWidth={1.8} />
          <span className="sa-notif-badge" aria-hidden="true">3</span>
        </button>

        {/* Help */}
        <button className="sa-icon-btn" aria-label="Help & documentation" title="Help">
          <HelpCircle size={16} strokeWidth={1.8} />
        </button>

        {/* Vertical divider */}
        <div className="sa-topbar-divider" aria-hidden="true" />

        {/* Profile */}
        <div
          className="sa-topbar-profile"
          aria-label={`Signed in as ${displayName}, Super Admin`}
          role="button"
          tabIndex={0}
        >
          <div className="sa-topbar-avatar" aria-hidden="true">SA</div>
          <div className="sa-topbar-profile-info">
            <span className="sa-topbar-name">{displayName}</span>
            <span className="sa-topbar-role">Platform Owner</span>
          </div>
          <ChevronDown
            size={13}
            strokeWidth={2}
            className="sa-topbar-chevron"
            aria-hidden="true"
          />
        </div>
      </div>
    </header>
  );
}
