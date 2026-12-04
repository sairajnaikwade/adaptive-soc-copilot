/**
 * SuperAdminTopbar.jsx
 *
 * Premium top header — Super Admin panel.
 * Left  : hamburger (mobile) + search with Ctrl K hint
 * Right : bell (recent activity) + separator + avatar profile
 */
import React, { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import GlobalSearch from '../common/GlobalSearch';
import { searchSuperAdmin } from '../../services/globalSearch';
import {
  Menu,
  Search,
  Bell,
} from 'lucide-react';
import { getSessionUser } from '../../services/authApi';

export default function SuperAdminTopbar({ onMenuToggle }) {
  const navigate = useNavigate();
  const user = getSessionUser();
  const displayName = user?.name || 'Super Admin';

  // Ctrl+K focuses the global search (as advertised by the hint)
  useEffect(() => {
    function handleKeyDown(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        document.getElementById('sa-global-search')?.focus();
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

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

        {/* Global search: live results for websites, clients, users and pages; Enter opens matching websites */}
        <GlobalSearch
          search={searchSuperAdmin}
          onSubmitAll={(term) => navigate(term ? `/super-admin/websites?q=${encodeURIComponent(term)}` : '/super-admin/websites')}
          inputId="sa-global-search"
          placeholder="Search websites, clients, users, pages…"
          formClassName="sa-search-field"
          icon={<Search size={14} strokeWidth={2} className="sa-search-ico" />}
          hint={<kbd className="sa-search-kbd" aria-label="Keyboard shortcut Control K">Ctrl K</kbd>}
        />
      </div>

      {/* ── Right: activity + separator + profile ── */}
      <div className="sa-topbar-right">

        <button
          className="sa-icon-btn sa-notif-btn"
          aria-label="Recent platform activity"
          title="Recent platform activity"
          onClick={() => navigate('/super-admin/audit-logs')}
        >
          <Bell size={16} strokeWidth={1.8} />
        </button>

        {/* Vertical divider */}
        <div className="sa-topbar-divider" aria-hidden="true" />

        {/* Profile */}
        <div className="sa-topbar-profile" aria-label={`Signed in as ${displayName}, Super Admin`}>
          <div className="sa-topbar-avatar" aria-hidden="true">SA</div>
          <div className="sa-topbar-profile-info">
            <span className="sa-topbar-name">{displayName}</span>
            <span className="sa-topbar-role">Platform Owner</span>
          </div>
        </div>
      </div>
    </header>
  );
}
