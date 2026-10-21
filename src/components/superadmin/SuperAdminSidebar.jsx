/**
 * SuperAdminSidebar.jsx
 *
 * Premium Platform Management Navigation Sidebar.
 * Restructured hierarchy:
 *   PLATFORM
 *     Dashboard
 *     Clients
 *     Websites & Applications
 *     Super Admins
 *   SUPPORT
 *     Support Requests
 *   PLATFORM MANAGEMENT
 *     Platform Health
 *     Email & Notifications
 *     Platform Settings
 *   AUDIT
 *     Management Activity
 */
import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  Building2,
  Globe,
  Shield,
  Headphones,
  Activity,
  Mail,
  Settings,
  History,
  ChevronLeft,
  ChevronRight,
  LogOut,
} from 'lucide-react';
import logoImg from '../../assets/images/soc-copilot-logo.png';
import { getSessionUser, logoutRequest } from '../../services/authApi';

/* ─────────────────────────────────────────────────────────
   Navigation definition — Website-centric platform model
   ───────────────────────────────────────────────────────── */
const NAV_GROUPS = [
  {
    id: 'platform',
    label: 'Platform',
    items: [
      { id: 'dashboard',   label: 'Dashboard',               icon: LayoutDashboard, to: '/super-admin', exact: true },
      { id: 'clients',     label: 'Clients',                 icon: Building2,       to: '/super-admin/clients' },
      { id: 'websites',    label: 'Websites & Applications', icon: Globe,           to: '/super-admin/websites' },
      { id: 'super-admins',label: 'Super Admins',            icon: Shield,          to: '/super-admin/super-admins' },
    ],
  },
  {
    id: 'support',
    label: 'Support',
    items: [
      { id: 'support-req', label: 'Support Requests',        icon: Headphones,      to: '/super-admin/support-requests' },
    ],
  },
  {
    id: 'management',
    label: 'Platform Management',
    items: [
      { id: 'health',        label: 'Platform Health',       icon: Activity,        to: '/super-admin/platform-health' },
      { id: 'email',         label: 'Email & Notifications', icon: Mail,            to: '/super-admin/email-notifications' },
      { id: 'plat-settings', label: 'Platform Settings',     icon: Settings,        to: '/super-admin/platform-settings' },
    ],
  },
  {
    id: 'audit',
    label: 'Audit',
    items: [
      { id: 'activity',      label: 'Management Activity',   icon: History,         to: '/super-admin/management-activity' },
    ],
  },
];

/* ─────────────────────────────────────────────────────────
   NavLink
   ───────────────────────────────────────────────────────── */
function NavLink({ item, collapsed, currentPath }) {
  const isActive = item.exact
    ? currentPath === item.to
    : currentPath === item.to || currentPath.startsWith(item.to + '/');

  const Icon = item.icon;

  return (
    <Link
      to={item.to}
      className={`sa-nav-item${isActive ? ' active' : ''}`}
      aria-label={item.label}
      aria-current={isActive ? 'page' : undefined}
      title={collapsed ? item.label : undefined}
    >
      <span className="sa-nav-icon">
        <Icon size={16} strokeWidth={2} />
      </span>
      {!collapsed && <span className="sa-nav-label">{item.label}</span>}
      {isActive && <span className="sa-nav-indicator" />}
    </Link>
  );
}

/* ─────────────────────────────────────────────────────────
   Sidebar Component
   ───────────────────────────────────────────────────────── */
export default function SuperAdminSidebar({ collapsed, onToggle }) {
  const { pathname } = useLocation();
  const user = getSessionUser();

  async function handleLogout() {
    await logoutRequest();
    window.location.href = '/super-admin/login';
  }

  return (
    <aside
      className={`sa-sidebar${collapsed ? ' collapsed' : ''}`}
      aria-label="Platform navigation"
    >
      {/* ── Logo Header (Fixed & Stable) ── */}
      <div className="sa-sidebar-header">
        <div className="sa-sidebar-logo-container">
          {collapsed ? (
            <div className="sa-sidebar-logo sa-sidebar-logo--sm">
              <img src={logoImg} alt="SOC CoPilot" className="sa-logo-img-sm" />
            </div>
          ) : (
            <div className="sa-sidebar-logo-wide">
              <img src={logoImg} alt="SOC CoPilot Logo" className="sa-logo-img-wide" />
            </div>
          )}
        </div>

        {/* Collapse toggle button */}
        <button
          className="sa-collapse-btn"
          onClick={onToggle}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed
            ? <ChevronRight size={13} strokeWidth={2.2} />
            : <ChevronLeft  size={13} strokeWidth={2.2} />}
        </button>
      </div>

      {/* ── Navigation ── */}
      <nav className="sa-nav" aria-label="Super Admin navigation">
        {NAV_GROUPS.map((group) => (
          <div key={group.id} className="sa-nav-group">
            {collapsed ? (
              <div className="sa-nav-section-divider" aria-hidden="true" />
            ) : (
              <div className="sa-nav-section-label">
                <span>{group.label.toUpperCase()}</span>
              </div>
            )}
            {group.items.map((item) => (
              <NavLink
                key={item.id}
                item={item}
                collapsed={collapsed}
                currentPath={pathname}
              />
            ))}
          </div>
        ))}
      </nav>

      {/* ── Bottom Branding / Platform Tag ── */}
      {!collapsed && (
        <div className="sa-sidebar-branding">
          <div className="sa-branding-lines">
            <span className="sa-branding-line sa-branding-line--primary">SOC CoPilot Enterprise</span>
            <span className="sa-branding-line">Platform Control Plane</span>
          </div>
          <span className="sa-branding-copy">v2.4.0 • Enterprise Edition</span>
        </div>
      )}

      {/* ── Footer: Profile + Logout ── */}
      <div className="sa-sidebar-footer">
        {!collapsed && user && (
          <div className="sa-sidebar-profile">
            <div className="sa-profile-avatar" aria-hidden="true">
              {(user.name || 'S').charAt(0).toUpperCase()}
            </div>
            <div className="sa-profile-info">
              <span className="sa-profile-name" title={user.name}>{user.name || 'Super Admin'}</span>
              <span className="sa-profile-role">Root Administrator</span>
            </div>
          </div>
        )}
        <button
          className="sa-logout-btn"
          onClick={handleLogout}
          aria-label="Sign out"
          title="Sign out"
        >
          <LogOut size={15} strokeWidth={1.8} />
          {!collapsed && <span>Sign Out</span>}
        </button>
      </div>
    </aside>
  );
}
