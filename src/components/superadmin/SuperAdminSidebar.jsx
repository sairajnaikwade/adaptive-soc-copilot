/**
 * SuperAdminSidebar.jsx
 *
 * Left navigation sidebar for the Super Admin panel.
 * Collapses to icon-only mode on narrower screens.
 *
 * Props:
 *   collapsed  : boolean
 *   onToggle   : () => void
 *   currentPath: string  (current pathname for active link highlighting)
 */
import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  Building2,
  Globe,
  Users,
  ShieldAlert,
  ScrollText,
  Settings,
  ChevronLeft,
  ChevronRight,
  UserCog,
  UserCheck,
  UserPlus,
  PlusCircle,
  ListFilter,
  LogOut,
  Shield,
} from 'lucide-react';
import logoImg from '../../assets/images/soc-copilot-logo.png';
import { getSessionUser, clearSession } from '../../services/authApi';

// ---------------------------------------------------------------------------
// Navigation tree
// ---------------------------------------------------------------------------
const NAV = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    icon: LayoutDashboard,
    to: '/super-admin',
    exact: true,
  },
  {
    id: 'clients',
    label: 'Clients',
    icon: Building2,
    children: [
      { id: 'clients-all',  label: 'All Clients',  icon: ListFilter, to: '/super-admin/clients' },
      { id: 'clients-new',  label: 'Add Client',   icon: PlusCircle, to: '/super-admin/clients/new' },
    ],
  },
  {
    id: 'websites',
    label: 'Websites',
    icon: Globe,
    children: [
      { id: 'websites-all', label: 'All Websites',       icon: ListFilter, to: '/super-admin/websites' },
      { id: 'websites-new', label: 'Register Website',   icon: PlusCircle, to: '/super-admin/websites/new' },
    ],
  },
  {
    id: 'users',
    label: 'Users',
    icon: Users,
    children: [
      { id: 'users-admins',    label: 'Admins',       icon: UserCog,   to: '/super-admin/users/admins' },
      { id: 'users-analysts',  label: 'Analysts',     icon: UserCheck, to: '/super-admin/users/analysts' },
      { id: 'users-new',       label: 'Create User',  icon: UserPlus,  to: '/super-admin/users/new' },
    ],
  },
  {
    id: 'security',
    label: 'Security Overview',
    icon: ShieldAlert,
    to: '/super-admin/security',
  },
  {
    id: 'audit',
    label: 'Audit Logs',
    icon: ScrollText,
    to: '/super-admin/audit-logs',
  },
  {
    id: 'settings',
    label: 'Settings',
    icon: Settings,
    to: '/super-admin/settings',
  },
];

// ---------------------------------------------------------------------------
// NavItem — single row (may have children)
// ---------------------------------------------------------------------------
function NavItem({ item, collapsed, currentPath }) {
  const [open, setOpen] = React.useState(() => {
    if (!item.children) return false;
    return item.children.some((c) => currentPath.startsWith(c.to));
  });

  const isActive = item.exact
    ? currentPath === item.to
    : item.to && currentPath.startsWith(item.to);

  if (item.children) {
    const Icon = item.icon;
    const anyChildActive = item.children.some((c) => currentPath.startsWith(c.to));

    return (
      <div className="sa-nav-group">
        <button
          className={`sa-nav-item sa-nav-parent${anyChildActive ? ' active' : ''}`}
          onClick={() => !collapsed && setOpen((v) => !v)}
          aria-label={item.label}
          title={collapsed ? item.label : undefined}
        >
          <span className="sa-nav-icon">
            <Icon size={16} strokeWidth={1.8} />
          </span>
          {!collapsed && (
            <>
              <span className="sa-nav-label">{item.label}</span>
              <span className={`sa-nav-chevron${open ? ' open' : ''}`}>
                <ChevronRight size={12} strokeWidth={2} />
              </span>
            </>
          )}
        </button>

        {!collapsed && open && (
          <div className="sa-nav-children">
            {item.children.map((child) => {
              const CIcon = child.icon;
              const childActive = currentPath === child.to || currentPath.startsWith(child.to + '/');
              return (
                <Link
                  key={child.id}
                  to={child.to}
                  className={`sa-nav-item sa-nav-child${childActive ? ' active' : ''}`}
                  aria-label={child.label}
                >
                  <span className="sa-nav-icon">
                    <CIcon size={13} strokeWidth={1.8} />
                  </span>
                  <span className="sa-nav-label">{child.label}</span>
                </Link>
              );
            })}
          </div>
        )}
      </div>
    );
  }

  const Icon = item.icon;
  return (
    <Link
      to={item.to}
      className={`sa-nav-item${isActive ? ' active' : ''}`}
      aria-label={item.label}
      title={collapsed ? item.label : undefined}
    >
      <span className="sa-nav-icon">
        <Icon size={16} strokeWidth={1.8} />
      </span>
      {!collapsed && <span className="sa-nav-label">{item.label}</span>}
    </Link>
  );
}

// ---------------------------------------------------------------------------
// Sidebar
// ---------------------------------------------------------------------------
export default function SuperAdminSidebar({ collapsed, onToggle }) {
  const { pathname } = useLocation();
  const user = getSessionUser();

  function handleLogout() {
    clearSession();
    window.location.href = '/super-admin/login';
  }

  return (
    <aside className={`sa-sidebar${collapsed ? ' collapsed' : ''}`} aria-label="Platform navigation">
      {/* ---- Logo + Wordmark ---- */}
      <div className="sa-sidebar-header">
        <div className="sa-sidebar-logo">
          <img src={logoImg} alt="SOC CoPilot" className="sa-logo-img" />
          {!collapsed && (
            <div className="sa-logo-text">
              <span className="sa-logo-name">SOC CoPilot</span>
              <span className="sa-logo-sub">Platform Admin</span>
            </div>
          )}
        </div>
        <button
          className="sa-collapse-btn"
          onClick={onToggle}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          title={collapsed ? 'Expand' : 'Collapse'}
        >
          {collapsed ? <ChevronRight size={14} strokeWidth={2} /> : <ChevronLeft size={14} strokeWidth={2} />}
        </button>
      </div>

      {/* ---- Section label ---- */}
      {!collapsed && (
        <div className="sa-nav-section-label">
          <Shield size={9} strokeWidth={2} />
          <span>PLATFORM ADMINISTRATION</span>
        </div>
      )}

      {/* ---- Nav items ---- */}
      <nav className="sa-nav" aria-label="Super Admin navigation">
        {NAV.map((item) => (
          <NavItem key={item.id} item={item} collapsed={collapsed} currentPath={pathname} />
        ))}
      </nav>

      {/* ---- Footer: profile + logout ---- */}
      <div className="sa-sidebar-footer">
        {!collapsed && user && (
          <div className="sa-sidebar-profile">
            <div className="sa-profile-avatar" aria-hidden="true">
              {(user.name || 'S').charAt(0).toUpperCase()}
            </div>
            <div className="sa-profile-info">
              <span className="sa-profile-name">{user.name || 'Super Admin'}</span>
              <span className="sa-profile-role">SUPER ADMIN</span>
            </div>
          </div>
        )}
        <button
          className="sa-logout-btn"
          onClick={handleLogout}
          aria-label="Sign out of Super Admin"
          title="Sign out"
        >
          <LogOut size={14} strokeWidth={1.8} />
          {!collapsed && <span>Sign Out</span>}
        </button>
      </div>
    </aside>
  );
}
