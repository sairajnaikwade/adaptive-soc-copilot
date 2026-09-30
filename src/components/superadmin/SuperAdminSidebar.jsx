/**
 * SuperAdminSidebar.jsx
 *
 * Premium Platform Management Navigation Sidebar.
 * Groups: Dashboard | Management | Support | Platform | Audit
 *
 * FIXES:
 * - Sidebar collapse button is always visible even when sidebar is collapsed.
 * - Corrected nav links point to proper dedicated routes.
 * - Proper alignment: icons fixed-width, labels consistent x-position.
 *
 * Props:
 *   collapsed : boolean
 *   onToggle  : () => void
 */
import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  Building2,
  Globe,
  UserCog,
  Users,
  Shield,
  Headphones,
  KeyRound,
  Plug,
  Settings,
  Mail,
  Activity,
  History,
  ChevronLeft,
  ChevronRight,
  LogOut,
} from 'lucide-react';
import logoImg from '../../assets/images/soc-copilot-logo.png';
import { getSessionUser, clearSession } from '../../services/authApi';

/* ─────────────────────────────────────────────────────────
   Navigation definition — all routes corrected
   ───────────────────────────────────────────────────────── */
const NAV_GROUPS = [
  {
    id: 'main',
    label: null,
    items: [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard, to: '/super-admin', exact: true },
    ],
  },
  {
    id: 'management',
    label: 'Management',
    items: [
      { id: 'clients',     label: 'Clients',                icon: Building2, to: '/super-admin/clients' },
      { id: 'websites',    label: 'Websites & Applications', icon: Globe,     to: '/super-admin/websites' },
      { id: 'admins',      label: 'Admins',                 icon: UserCog,   to: '/super-admin/users/admins' },
      { id: 'analysts',    label: 'Analysts',               icon: Users,     to: '/super-admin/users/analysts' },
      { id: 'superadmins', label: 'Super Admins',           icon: Shield,    to: '/super-admin/users' },
    ],
  },
  {
    id: 'support',
    label: 'Support',
    items: [
      { id: 'support-req', label: 'Support Requests', icon: Headphones, to: '/super-admin/support-requests' },
      { id: 'account',     label: 'Account & Access',  icon: KeyRound,   to: '/super-admin/account-access' },
    ],
  },
  {
    id: 'platform',
    label: 'Platform',
    items: [
      { id: 'integrations',  label: 'Integrations',          icon: Plug,     to: '/super-admin/integrations' },
      { id: 'plat-settings', label: 'Platform Settings',     icon: Settings, to: '/super-admin/platform-settings' },
      { id: 'email',         label: 'Email & Notifications', icon: Mail,     to: '/super-admin/email-notifications' },
      { id: 'health',        label: 'Platform Health',       icon: Activity, to: '/super-admin/platform-health' },
    ],
  },
  {
    id: 'audit',
    label: 'Audit',
    items: [
      { id: 'activity', label: 'Management Activity', icon: History, to: '/super-admin/management-activity' },
    ],
  },
];

/* ─────────────────────────────────────────────────────────
   NavLink — fixed icon width ensures alignment
   ───────────────────────────────────────────────────────── */
function NavLink({ item, collapsed, currentPath }) {
  // For /super-admin (dashboard), use exact match. For others, prefix match but avoid /super-admin/users matching /super-admin/users/admins as "super-admins"
  const isActive = item.exact
    ? currentPath === item.to
    : currentPath === item.to || (currentPath.startsWith(item.to + '/') && item.to !== '/super-admin/users');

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
        <Icon size={15} strokeWidth={1.9} />
      </span>
      {!collapsed && <span className="sa-nav-label">{item.label}</span>}
    </Link>
  );
}

/* ─────────────────────────────────────────────────────────
   Sidebar
   ───────────────────────────────────────────────────────── */
export default function SuperAdminSidebar({ collapsed, onToggle }) {
  const { pathname } = useLocation();
  const user = getSessionUser();

  function handleLogout() {
    clearSession();
    window.location.href = '/super-admin/login';
  }

  return (
    <aside
      className={`sa-sidebar${collapsed ? ' collapsed' : ''}`}
      aria-label="Platform navigation"
    >
      {/* ── Logo + Collapse button area ── */}
      <div className="sa-sidebar-header">
        {collapsed ? (
          /* Collapsed: small logo centered */
          <div className="sa-sidebar-logo sa-sidebar-logo--sm">
            <img src={logoImg} alt="SOC CoPilot" className="sa-logo-img-sm" />
          </div>
        ) : (
          /* Expanded: full-width logo */
          <div className="sa-sidebar-logo-wide">
            <img src={logoImg} alt="SOC CoPilot" className="sa-logo-img-wide" />
          </div>
        )}

        {/* Collapse toggle — always visible */}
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
          <React.Fragment key={group.id}>
            {/* Section separator line (collapsed state shows a thin line instead of label) */}
            {group.id !== 'main' && (
              collapsed
                ? <div className="sa-nav-section-divider" aria-hidden="true" />
                : <div className="sa-nav-section-label"><span>{group.label.toUpperCase()}</span></div>
            )}
            {group.items.map((item) => (
              <NavLink
                key={item.id}
                item={item}
                collapsed={collapsed}
                currentPath={pathname}
              />
            ))}
          </React.Fragment>
        ))}
      </nav>

      {/* ── Bottom branding card (expanded only) ── */}
      {!collapsed && (
        <div className="sa-sidebar-branding">
          <img src={logoImg} alt="" className="sa-branding-logo-icon" aria-hidden="true" />
          <div className="sa-branding-lines">
            <span className="sa-branding-line sa-branding-line--primary">One Platform</span>
            <span className="sa-branding-line">Multiple Organizations</span>
            <span className="sa-branding-line">A Safer Digital World</span>
          </div>
          <span className="sa-branding-copy">© 2025 SOC CoPilot</span>
        </div>
      )}

      {/* ── Footer: profile + logout ── */}
      <div className="sa-sidebar-footer">
        {!collapsed && user && (
          <div className="sa-sidebar-profile">
            <div className="sa-profile-avatar" aria-hidden="true">
              {(user.name || 'S').charAt(0).toUpperCase()}
            </div>
            <div className="sa-profile-info">
              <span className="sa-profile-name">{user.name || 'Super Admin'}</span>
              <span className="sa-profile-role">Super Admin</span>
            </div>
          </div>
        )}
        <button
          className="sa-logout-btn"
          onClick={handleLogout}
          aria-label="Sign out"
          title="Sign out"
        >
          <LogOut size={14} strokeWidth={1.8} />
          {!collapsed && <span>Sign Out</span>}
        </button>
      </div>
    </aside>
  );
}
