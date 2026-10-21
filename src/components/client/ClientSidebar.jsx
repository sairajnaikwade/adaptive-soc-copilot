import React from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard,
  Radio,
  Layers,
  AlertTriangle,
  ShieldAlert,
  Gauge,
  Brain,
  Sparkles,
  Users,
  GitCommit,
  Flame,
  Flag,
  Ban,
  Shield,
  MessageSquareCheck,
  FileText,
  Bell,
  Sliders,
  UserCheck,
  LogOut,
} from 'lucide-react';
import logoImg from '../../assets/images/soc-copilot-logo.png';
import { getSessionUser, logoutRequest } from '../../services/authApi';

export default function ClientSidebar({ collapsed }) {
  const location = useLocation();
  const navigate = useNavigate();
  const user = getSessionUser() || { name: 'Admin', role: 'ADMIN', email: '' };

  const isAnalyst = user.role === 'ANALYST';
  const roleLabel = isAnalyst ? 'SOC Analyst' : 'Client Admin';
  const roleBadgeClass = isAnalyst ? 'badge-analyst' : 'badge-admin';

  const navSections = [
    {
      title: 'SECURITY OPERATIONS',
      items: [
        { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, exact: true },
        { to: '/security/events', label: 'Live Events', icon: Radio },
        { to: '/security/applications', label: 'Websites', icon: Layers },
        { to: '/security/alerts', label: 'Threat Alerts', icon: AlertTriangle },
        { to: '/security/incidents', label: 'Incidents', icon: ShieldAlert },
      ],
    },
    {
      title: 'AI & THREAT INTELLIGENCE',
      items: [
        { to: '/security/behaviour', label: 'Behaviour Analysis', icon: Brain },
        { to: '/security/trust-scores', label: 'Trust Scores', icon: Gauge },
        { to: '/security/explainability', label: 'SHAP Explainability', icon: Sparkles, comingSoon: true },
        { to: '/security/users', label: 'Entity Profiles', icon: Users, comingSoon: true },
        { to: '/security/timeline', label: 'Attack Timeline', icon: GitCommit, comingSoon: true },
        { to: '/security/honeypot', label: 'Honeypot Deception', icon: Flame, comingSoon: true },
      ],
    },
    {
      title: 'COLLABORATION & MITIGATION',
      items: [
        { to: '/security/analyst-flags', label: 'Analyst Flags', icon: Flag },
        { to: '/security/blocked-entities', label: 'Blocked Entities', icon: Ban },
        { to: '/security/response-actions', label: 'Automated Response', icon: Shield, comingSoon: true },
        { to: '/security/feedback', label: 'Model Evaluation', icon: MessageSquareCheck, comingSoon: true },
      ],
    },
    {
      title: 'REPORTS & GOVERNANCE',
      items: [
        { to: '/security/reports', label: 'Security Reports', icon: FileText, comingSoon: true },
        { to: '/security/notifications', label: 'Threat Notifications', icon: Bell, comingSoon: true },
        { to: '/security/policies', label: 'Policy Automation', icon: Sliders, comingSoon: true },
      ],
    },
  ];

  async function handleLogout() {
    await logoutRequest();
    navigate('/client/login');
  }

  function isActive(item) {
    if (item.exact) {
      return location.pathname === item.to || location.pathname === '/client/dashboard';
    }
    return location.pathname.startsWith(item.to);
  }

  return (
    <aside className={`sa-sidebar client-sidebar ${collapsed ? 'collapsed' : ''}`} aria-label="Client Security Navigation">
      {/* ── Dedicated Logo Header Zone ── */}
      <div className="client-sidebar-header">
        <div className="client-sidebar-logo-container">
          {collapsed ? (
            <div className="client-sidebar-logo-sm">
              <img src={logoImg} alt="SOC CoPilot" className="client-logo-img-sm" />
            </div>
          ) : (
            <div className="client-sidebar-logo-wide">
              <img src={logoImg} alt="SOC CoPilot Logo" className="client-logo-img-wide" />
            </div>
          )}
        </div>
      </div>

      {/* ── Role Pill Banner ── */}
      {!collapsed && (
        <div className="client-role-banner">
          <div className={`client-role-pill ${roleBadgeClass}`}>
            <UserCheck size={12} />
            <span>{roleLabel}</span>
          </div>
          <span className="client-role-scope">Security Operations Center</span>
        </div>
      )}

      {/* ── Navigation Sections ── */}
      <nav className="client-sidebar-nav" role="navigation">
        {navSections.map((section, sIdx) => (
          <div key={sIdx} className="client-nav-group">
            {collapsed ? (
              <div className="sa-nav-section-divider" aria-hidden="true" />
            ) : (
              <div className="client-nav-section-label">
                <span>{section.title}</span>
              </div>
            )}
            {section.items.map((item) => {
              const Icon = item.icon;
              const active = isActive(item);
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  className={`client-nav-item ${active ? 'active' : ''} ${item.comingSoon ? 'coming-soon-nav' : ''}`}
                  title={collapsed ? `${item.label}${item.comingSoon ? ' (Coming Soon)' : ''}` : undefined}
                >
                  <span className={`sa-nav-icon ${item.comingSoon ? 'muted-nav-icon' : ''}`}>
                    <Icon size={16} strokeWidth={item.comingSoon ? 1.75 : 2} />
                  </span>
                  {!collapsed && (
                    <span className="sa-nav-label-wrap">
                      <span className={`sa-nav-label ${item.comingSoon ? 'muted-nav-label' : ''}`}>
                        {item.label}
                      </span>
                      {item.comingSoon && (
                        <span className="client-nav-soon-badge">SOON</span>
                      )}
                    </span>
                  )}
                  {active && <span className="sa-nav-active-pip" />}
                </Link>
              );
            })}
          </div>
        ))}
      </nav>

      {/* ── Footer Profile & Logout ── */}
      <div className="sa-sidebar-footer">
        {!collapsed && (
          <div className="client-user-info">
            <div className="client-user-avatar">
              {user.name ? user.name.charAt(0).toUpperCase() : 'A'}
            </div>
            <div className="client-user-meta">
              <div className="client-user-name" title={user.name}>{user.name || 'Demo Admin'}</div>
              <div className="client-user-role">{roleLabel}</div>
              <div className="client-user-email" title={user.email}>{user.email || 'Security Administrator'}</div>
            </div>
          </div>
        )}
        <button
          className="sa-sidebar-logout-btn"
          onClick={handleLogout}
          title="Sign Out"
          aria-label="Sign Out"
        >
          <LogOut size={15} />
          {!collapsed && <span>Sign Out</span>}
        </button>
      </div>
    </aside>
  );
}
