/**
 * SuperAdminDashboard.jsx
 *
 * Super Admin Command Center Dashboard.
 * Visual target: Dark black/green cyber command center matching reference screenshot.
 *
 * Exclusively Platform Management:
 * - Clients, Applications/Websites, Admins, Analysts, Super Admins, Support Requests, Health, Quick Actions.
 */
import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { fetchDashboardMetrics } from '../../services/superAdminApi';
import {
  Users,
  Globe,
  UserCog,
  Shield,
  Headphones,
  Server,
  Database,
  Lock,
  Mail,
  Activity,
  Brain,
  Network,
  CheckCircle,
  Building2,
  Clock,
  MoreHorizontal,
  Plus,
  ArrowRight,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import cyberGlobe from '../../assets/images/cyber-globe.png';

/* ─────────────────────────────────────────────────────────
   MOCK DATA (Isolated from presentation logic)
   ───────────────────────────────────────────────────────── */
const MOCK_DATA = {
  kpis: [
    {
      id: 'clients',
      label: 'Total Clients',
      value: '12',
      trend: '↑ +2 this month',
      trendType: 'pos',
      icon: Users,
      accent: '#16B8FF',
      spark: [4, 5, 5, 7, 8, 9, 10, 10, 11, 12],
    },
    {
      id: 'websites',
      label: 'Total Websites',
      value: '24',
      trend: '↑ +3 this month',
      trendType: 'pos',
      icon: Globe,
      accent: '#00E676',
      spark: [10, 12, 14, 15, 17, 18, 20, 21, 22, 24],
    },
    {
      id: 'admins',
      label: 'Client Admins',
      value: '31',
      trend: '↑ +4 this month',
      trendType: 'pos',
      icon: UserCog,
      accent: '#FFB020',
      spark: [15, 17, 19, 22, 24, 25, 27, 28, 29, 31],
    },
    {
      id: 'analysts',
      label: 'Analysts',
      value: '47',
      trend: '↑ +6 this month',
      trendType: 'pos',
      icon: Users,
      accent: '#9B5CFF',
      spark: [20, 24, 28, 30, 34, 38, 40, 42, 45, 47],
    },
    {
      id: 'superadmins',
      label: 'Super Admins',
      value: '3',
      trend: 'No change',
      trendType: 'neutral',
      icon: Shield,
      accent: '#FACC15',
      spark: [3, 3, 3, 3, 3, 3, 3, 3, 3, 3],
    },
    {
      id: 'support',
      label: 'Support Requests',
      value: '5',
      trend: '↑ +2 pending',
      trendType: 'warn',
      icon: Headphones,
      accent: '#FF2F6D',
      spark: [2, 1, 3, 2, 4, 3, 5, 4, 3, 5],
    },
  ],

  integration: {
    total: 24,
    connected: 20,
    pending: 2,
    disconnected: 2,
  },

  services: [
    { id: 'api',   name: 'API Server',           icon: Server,   status: 'Operational' },
    { id: 'db',    name: 'Database',             icon: Database, status: 'Operational' },
    { id: 'auth',  name: 'Authentication',       icon: Lock,     status: 'Operational' },
    { id: 'mail',  name: 'Email Service',        icon: Mail,     status: 'Operational' },
    { id: 'logs',  name: 'Log Ingestion',        icon: Activity, status: 'Operational' },
    { id: 'ai',    name: 'AI Engine',            icon: Brain,    status: 'Operational' },
    { id: 'notif', name: 'Notification Service', icon: Network,  status: 'Operational' },
  ],

  activities: [
    {
      id: 'act-1',
      title: 'New client created',
      desc: 'Sanjivani College',
      time: '10 minutes ago',
      icon: Building2,
      color: '#16B8FF',
      bg: 'rgba(22,184,255,0.12)',
    },
    {
      id: 'act-2',
      title: 'Website connected',
      desc: 'College ERP',
      time: '24 minutes ago',
      icon: Globe,
      color: '#00E676',
      bg: 'rgba(0,230,118,0.12)',
    },
    {
      id: 'act-3',
      title: 'Admin created',
      desc: 'admin@sanjivani.edu',
      time: '1 hour ago',
      icon: UserCog,
      color: '#FFB020',
      bg: 'rgba(255,176,32,0.12)',
    },
    {
      id: 'act-4',
      title: 'Analyst created',
      desc: 'analyst@xyz.edu',
      time: '2 hours ago',
      icon: Users,
      color: '#16B8FF',
      bg: 'rgba(22,184,255,0.12)',
    },
    {
      id: 'act-5',
      title: 'Support request resolved',
      desc: 'Password reset for analyst',
      time: '3 hours ago',
      icon: CheckCircle,
      color: '#00E676',
      bg: 'rgba(0,230,118,0.12)',
    },
  ],

  clients: [
    { id: 'c-1', name: 'Sanjivani College', websites: 3, admins: 1, analysts: 4, status: 'Active' },
    { id: 'c-2', name: 'ABC University',    websites: 5, admins: 2, analysts: 8, status: 'Active' },
    { id: 'c-3', name: 'XYZ Institute',     websites: 2, admins: 1, analysts: 3, status: 'Active' },
    { id: 'c-4', name: 'Demo Company',      websites: 1, admins: 0, analysts: 2, status: 'Inactive' },
    { id: 'c-5', name: 'Tech Solutions',    websites: 4, admins: 2, analysts: 6, status: 'Active' },
  ],

  supportRequests: [
    { id: 'sr-1', request: 'Password reset',         by: 'analyst@xyz.edu',  priority: 'High',   priorityClass: 'red',   status: 'Open',        statusClass: 'red',   created: '10 mins ago' },
    { id: 'sr-2', request: 'Integration issue',      by: 'admin@abc.edu',    priority: 'Medium', priorityClass: 'amber', status: 'In Progress', statusClass: 'cyan',  created: '1 hour ago' },
    { id: 'sr-3', request: 'Unable to login',        by: 'admin@demo.com',   priority: 'High',   priorityClass: 'red',   status: 'Open',        statusClass: 'red',   created: '2 hours ago' },
    { id: 'sr-4', request: 'Email not received',     by: 'analyst@demo.com', priority: 'Low',    priorityClass: 'green', status: 'Resolved',    statusClass: 'green', created: '3 hours ago' },
    { id: 'sr-5', request: 'Website not connecting', by: 'admin@tech.com',   priority: 'Medium', priorityClass: 'amber', status: 'In Progress', statusClass: 'cyan',  created: '5 hours ago' },
  ],
};

/* ─────────────────────────────────────────────────────────
   SPARKLINE (Compact SVG Sparkline with glowing dot)
   ───────────────────────────────────────────────────────── */
function Sparkline({ data = [], color = '#00E676', width = 72, height = 30 }) {
  if (!data || data.length < 2) return null;
  const min = Math.min(...data);
  const max = Math.max(...data);
  const range = max - min === 0 ? 1 : max - min;
  const pad = 4;
  const innerW = width - pad * 2;
  const innerH = height - pad * 2;

  const points = data.map((val, idx) => {
    const x = pad + (idx / (data.length - 1)) * innerW;
    const y = height - pad - ((val - min) / range) * innerH;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const lastPoint = points[points.length - 1].split(',');
  const pathData = points.join(' ');
  const areaData = `${pad},${height} ${pathData} ${width - pad},${height}`;
  const gradId = `spark-grad-${color.replace('#', '')}-${Math.floor(Math.random() * 10000)}`;

  return (
    <svg width={width} height={height} style={{ overflow: 'visible', flexShrink: 0 }}>
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.28" />
          <stop offset="100%" stopColor={color} stopOpacity="0.0" />
        </linearGradient>
      </defs>
      <polygon points={areaData} fill={`url(#${gradId})`} />
      <polyline
        fill="none"
        stroke={color}
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={pathData}
      />
      <circle
        cx={parseFloat(lastPoint[0])}
        cy={parseFloat(lastPoint[1])}
        r="2.5"
        fill={color}
        style={{ filter: `drop-shadow(0 0 4px ${color})` }}
      />
    </svg>
  );
}

/* ─────────────────────────────────────────────────────────
   DONUT CHART (Pure SVG with Glow)
   ───────────────────────────────────────────────────────── */
function DonutChart({ connected = 20, pending = 2, disconnected = 2, total = 24 }) {
  const size = 136;
  const strokeWidth = 14;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  const pctConn = connected / total;
  const pctPend = pending / total;
  const pctDisc = disconnected / total;

  const lenConn = pctConn * circumference;
  const lenPend = pctPend * circumference;
  const lenDisc = pctDisc * circumference;

  const offConn = 0;
  const offPend = -lenConn;
  const offDisc = -(lenConn + lenPend);

  return (
    <div className="sa-donut-wrap" style={{ position: 'relative', width: size, height: size }}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)', overflow: 'visible' }}>
        {/* Background track */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="rgba(255, 255, 255, 0.05)"
          strokeWidth={strokeWidth}
        />
        {/* Connected segment */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#00E676"
          strokeWidth={strokeWidth}
          strokeDasharray={`${lenConn} ${circumference}`}
          strokeDashoffset={offConn}
          strokeLinecap="round"
          style={{ filter: 'drop-shadow(0 0 6px rgba(0,230,118,0.45))' }}
        />
        {/* Pending segment */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#FFB020"
          strokeWidth={strokeWidth}
          strokeDasharray={`${lenPend} ${circumference}`}
          strokeDashoffset={offPend}
          strokeLinecap="round"
          style={{ filter: 'drop-shadow(0 0 5px rgba(255,176,32,0.45))' }}
        />
        {/* Disconnected segment */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#FF3D4F"
          strokeWidth={strokeWidth}
          strokeDasharray={`${lenDisc} ${circumference}`}
          strokeDashoffset={offDisc}
          strokeLinecap="round"
          style={{ filter: 'drop-shadow(0 0 5px rgba(255,61,79,0.45))' }}
        />
      </svg>
      {/* Center Text */}
      <div
        style={{
          position: 'absolute',
          inset: 0,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          textAlign: 'center',
          pointerEvents: 'none',
        }}
      >
        <span
          style={{
            fontFamily: 'var(--sa-font-head)',
            fontSize: '26px',
            fontWeight: '800',
            color: '#F4FFF8',
            lineHeight: 1,
            letterSpacing: '-0.02em',
          }}
        >
          {total}
        </span>
        <span
          style={{
            fontSize: '9px',
            fontWeight: '600',
            color: 'var(--sa-text-muted)',
            textTransform: 'uppercase',
            letterSpacing: '0.08em',
            marginTop: '3px',
          }}
        >
          Total Websites
        </span>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   HERO COMPONENT
   ───────────────────────────────────────────────────────── */
function DashboardHero() {
  return (
    <section className="sa-hero" aria-label="Platform overview banner">
      {/* Left side text */}
      <div className="sa-hero-left">
        <div className="sa-hero-eyebrow">
          <span className="sa-hero-eyebrow-dot" aria-hidden="true" />
          <span className="sa-hero-eyebrow-text">PLATFORM COMMAND CENTER</span>
        </div>
        <h1 className="sa-hero-heading">Welcome, Super Admin 👋</h1>
        <p className="sa-hero-sub">
          Manage your SOC CoPilot platform, clients, integrations and users from here.
        </p>
      </div>

      {/* Right side cyber globe visual */}
      <div className="sa-hero-right">
        <div className="sa-hero-globe-wrap">
          <img
            src={cyberGlobe}
            alt="Cyber Globe"
            className="sa-hero-globe-img"
          />
          <div className="sa-hero-globe-overlay" aria-hidden="true" />
          <div className="sa-hero-globe-panel">
            {/* Left taglines */}
            <div className="sa-hero-globe-taglines">
              <div className="sa-hero-tagline">SECURE</div>
              <div className="sa-hero-tagline">MONITOR</div>
              <div className="sa-hero-tagline">SCALE</div>
              <div className="sa-hero-tagline-sub">
                Multiple Organizations.<br />
                A Safer Tomorrow...
              </div>
            </div>

            {/* Right status info */}
            <div className="sa-hero-globe-status">
              <div className="sa-hero-ops-badge">
                <span className="sa-hero-ops-dot" aria-hidden="true" />
                <div style={{ display: 'flex', flexDirection: 'column' }}>
                  <span className="sa-hero-ops-title">ALL SYSTEMS</span>
                  <span className="sa-hero-ops-subtitle">OPERATIONAL</span>
                </div>
              </div>
              <div className="sa-hero-datetime">
                <span className="sa-hero-date">Mon, 22 Sep 2025</span>
                <span className="sa-hero-time">08:24 PM</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

/* ─────────────────────────────────────────────────────────
   KPI CARD COMPONENT
   ───────────────────────────────────────────────────────── */
function KpiCard({ item }) {
  const Icon = item.icon;
  const changeClass =
    item.trendType === 'pos'
      ? 'sa-kpi-change-pos'
      : item.trendType === 'warn'
      ? 'sa-kpi-change-warn'
      : 'sa-kpi-change-neutral';

  return (
    <div
      className="sa-kpi-card"
      style={{
        '--kpi-accent': item.accent,
        '--kpi-accent-border': `${item.accent}55`,
      }}
    >
      <div className="sa-kpi-header">
        <div
          className="sa-kpi-icon"
          style={{
            background: `${item.accent}18`,
            border: `1px solid ${item.accent}35`,
            color: item.accent,
          }}
        >
          <Icon size={16} strokeWidth={2.2} />
        </div>
        <span className="sa-kpi-label">{item.label}</span>
      </div>

      <div className="sa-kpi-body">
        <div>
          <div className="sa-kpi-value">{item.value}</div>
          <div className={`sa-kpi-sub ${changeClass}`}>{item.trend}</div>
        </div>
        <Sparkline data={item.spark} color={item.accent} width={68} height={28} />
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   WEBSITE INTEGRATION STATUS CARD
   ───────────────────────────────────────────────────────── */
function WebsiteIntegrationCard({ data }) {
  return (
    <div className="sa-card">
      <div className="sa-section-header">
        <div>
          <h2 className="sa-section-title">Website Integration Status</h2>
          <p className="sa-section-sub">Overview of all connected applications</p>
        </div>
        <button className="sa-card-menu-btn" aria-label="Menu" title="More options">
          <MoreHorizontal size={15} />
        </button>
      </div>

      <div className="sa-donut-section">
        <DonutChart
          connected={data.connected}
          pending={data.pending}
          disconnected={data.disconnected}
          total={data.total}
        />
        <div className="sa-donut-legend">
          <div className="sa-donut-legend-item">
            <span
              className="sa-donut-legend-dot"
              style={{ background: '#00E676', boxShadow: '0 0 8px rgba(0,230,118,0.6)' }}
            />
            <div className="sa-donut-legend-info">
              <span className="sa-donut-legend-label">Connected</span>
              <span className="sa-donut-legend-count" style={{ color: '#00E676' }}>
                {data.connected}
              </span>
            </div>
          </div>

          <div className="sa-donut-legend-item">
            <span
              className="sa-donut-legend-dot"
              style={{ background: '#FFB020', boxShadow: '0 0 8px rgba(255,176,32,0.6)' }}
            />
            <div className="sa-donut-legend-info">
              <span className="sa-donut-legend-label">Pending</span>
              <span className="sa-donut-legend-count" style={{ color: '#FFB020' }}>
                {data.pending}
              </span>
            </div>
          </div>

          <div className="sa-donut-legend-item">
            <span
              className="sa-donut-legend-dot"
              style={{ background: '#FF3D4F', boxShadow: '0 0 8px rgba(255,61,79,0.6)' }}
            />
            <div className="sa-donut-legend-info">
              <span className="sa-donut-legend-label">Disconnected</span>
              <span className="sa-donut-legend-count" style={{ color: '#FF3D4F' }}>
                {data.disconnected}
              </span>
            </div>
          </div>
        </div>
      </div>

      <div className="sa-card-footer-link">
        <Link to="/super-admin/websites" className="sa-text-link sa-link-sm">
          View All Websites <ArrowRight size={12} />
        </Link>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   PLATFORM HEALTH CARD
   ───────────────────────────────────────────────────────── */
function PlatformHealthCard({ services }) {
  return (
    <div className="sa-card">
      <div className="sa-section-header">
        <div>
          <h2 className="sa-section-title">Platform Health</h2>
          <p className="sa-section-sub">All core services are running smoothly</p>
        </div>
        <Link to="/super-admin/security" className="sa-text-link sa-link-sm">
          View Details
        </Link>
      </div>

      <div className="sa-health-list">
        {services.map((srv) => {
          const Icon = srv.icon;
          return (
            <div key={srv.id} className="sa-health-row">
              <div className="sa-health-icon">
                <Icon size={14} strokeWidth={2} />
              </div>
              <span className="sa-health-name">{srv.name}</span>
              <span className="sa-health-dot" aria-hidden="true" />
              <span className="sa-health-op-badge">{srv.status}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   RECENT PLATFORM ACTIVITY CARD
   ───────────────────────────────────────────────────────── */
function RecentPlatformActivity({ activities }) {
  return (
    <div className="sa-card">
      <div className="sa-section-header">
        <div>
          <h2 className="sa-section-title">Recent Platform Activity</h2>
          <p className="sa-section-sub">Latest management actions across the platform</p>
        </div>
        <Link to="/super-admin/audit-logs" className="sa-text-link sa-link-sm">
          View All
        </Link>
      </div>

      <div className="sa-activity-list">
        {activities.map((act) => {
          const Icon = act.icon;
          return (
            <div key={act.id} className="sa-activity-item">
              <div
                className="sa-activity-icon-wrap"
                style={{
                  background: act.bg,
                  border: `1px solid ${act.color}35`,
                  color: act.color,
                }}
              >
                <Icon size={14} strokeWidth={2} />
              </div>
              <div className="sa-activity-body">
                <div className="sa-activity-title">{act.title}</div>
                <div className="sa-activity-desc">{act.desc}</div>
              </div>
              <div className="sa-activity-time">
                <Clock size={10} style={{ opacity: 0.6 }} />
                <span>{act.time}</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   CLIENTS OVERVIEW TABLE
   ───────────────────────────────────────────────────────── */
function ClientsOverview({ clients }) {
  return (
    <div className="sa-card">
      <div className="sa-section-header">
        <div>
          <h2 className="sa-section-title">Clients Overview</h2>
          <p className="sa-section-sub">All organizations using SOC CoPilot</p>
        </div>
        <Link to="/super-admin/clients" className="sa-text-link sa-link-sm">
          View All
        </Link>
      </div>

      <div className="sa-table-wrap">
        <table className="sa-table" aria-label="Clients list">
          <thead>
            <tr>
              <th>Organization</th>
              <th>Websites</th>
              <th>Admins</th>
              <th>Analysts</th>
              <th>Status</th>
              <th style={{ textAlign: 'right' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {clients.map((c) => (
              <tr key={c.id}>
                <td className="sa-table-primary">{c.name}</td>
                <td>{c.websites}</td>
                <td>{c.admins}</td>
                <td>{c.analysts}</td>
                <td>
                  <span className={`sa-badge ${c.status === 'Active' ? 'green' : 'red'}`}>
                    {c.status}
                  </span>
                </td>
                <td style={{ textAlign: 'right' }}>
                  <button
                    className="sa-table-icon-btn"
                    aria-label={`Actions for ${c.name}`}
                    title="Actions"
                  >
                    <MoreHorizontal size={13} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   SUPPORT REQUESTS TABLE
   ───────────────────────────────────────────────────────── */
function SupportRequests({ requests }) {
  return (
    <div className="sa-card">
      <div className="sa-section-header">
        <div>
          <h2 className="sa-section-title">Support Requests</h2>
          <p className="sa-section-sub">Open requests from admins and analysts</p>
        </div>
        <Link to="/super-admin/settings" className="sa-text-link sa-link-sm">
          View All
        </Link>
      </div>

      <div className="sa-table-wrap">
        <table className="sa-table" aria-label="Support requests list">
          <thead>
            <tr>
              <th>Request</th>
              <th>By</th>
              <th>Priority</th>
              <th>Status</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {requests.map((r) => (
              <tr key={r.id}>
                <td className="sa-table-primary">{r.request}</td>
                <td className="sa-mono" style={{ fontSize: '11.5px', color: 'var(--sa-text-sub)' }}>
                  {r.by}
                </td>
                <td>
                  <span className={`sa-badge ${r.priorityClass}`}>
                    {r.priority}
                  </span>
                </td>
                <td>
                  <span className={`sa-badge ${r.statusClass}`}>
                    {r.status}
                  </span>
                </td>
                <td className="sa-table-secondary">{r.created}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   QUICK ACTIONS COMPONENT
   ───────────────────────────────────────────────────────── */
function QuickActions() {
  return (
    <div className="sa-card">
      <div className="sa-section-header" style={{ marginBottom: '14px' }}>
        <div>
          <h2 className="sa-section-title">Quick Actions</h2>
          <p className="sa-section-sub">Perform common management tasks quickly.</p>
        </div>
      </div>

      <div className="sa-qa-row">
        <Link to="/super-admin/clients/new" className="sa-qa-btn sa-qa-btn--green">
          <Plus size={14} strokeWidth={2.4} />
          <span>Add Client</span>
        </Link>

        <Link to="/super-admin/websites/new" className="sa-qa-btn sa-qa-btn--blue">
          <Plus size={14} strokeWidth={2.4} />
          <span>Register Website</span>
        </Link>

        <Link to="/super-admin/users/new?role=client_admin" className="sa-qa-btn sa-qa-btn--amber">
          <Plus size={14} strokeWidth={2.4} />
          <span>Create Admin</span>
        </Link>

        <Link to="/super-admin/users/new?role=client_analyst" className="sa-qa-btn sa-qa-btn--purple">
          <Plus size={14} strokeWidth={2.4} />
          <span>Create Analyst</span>
        </Link>

        <Link to="/super-admin/users/new?role=super_admin" className="sa-qa-btn sa-qa-btn--pink">
          <Plus size={14} strokeWidth={2.4} />
          <span>Add Super Admin</span>
        </Link>

        <Link to="/super-admin/settings" className="sa-qa-btn sa-qa-btn--ghost">
          <Headphones size={14} strokeWidth={2} />
          <span>View Support Requests</span>
        </Link>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   SUPER ADMIN DASHBOARD MAIN PAGE
   ───────────────────────────────────────────────────────── */
export default function SuperAdminDashboard() {
  const [liveStats, setLiveStats] = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function loadStats() {
      try {
        const res = await fetchDashboardMetrics();
        if (!cancelled && res.ok && res.data.success && res.data.stats) {
          setLiveStats(res.data.stats);
        }
      } catch {
        // Fallback gracefully to default presentation
      }
    }
    loadStats();
    return () => {
      cancelled = true;
    };
  }, []);

  // Compute KPI items with live values if available
  const kpis = MOCK_DATA.kpis.map((kpi) => {
    if (!liveStats) return kpi;
    if (kpi.id === 'clients' && liveStats.totalClients !== undefined) {
      return { ...kpi, value: String(liveStats.totalClients) };
    }
    if (kpi.id === 'websites' && liveStats.totalWebsites !== undefined) {
      return { ...kpi, value: String(liveStats.totalWebsites) };
    }
    if (kpi.id === 'admins' && liveStats.clientAdmins !== undefined) {
      return { ...kpi, value: String(liveStats.clientAdmins) };
    }
    if (kpi.id === 'analysts' && liveStats.analysts !== undefined) {
      return { ...kpi, value: String(liveStats.analysts) };
    }
    if (kpi.id === 'superadmins' && liveStats.superAdmins !== undefined) {
      return { ...kpi, value: String(liveStats.superAdmins) };
    }
    return kpi;
  });

  const integrationData = liveStats?.integration || MOCK_DATA.integration;

  return (
    <SuperAdminLayout pageTitle="Dashboard">
      <div className="sa-page">
        {/* Hero Section */}
        <DashboardHero />

        {/* 6 KPI Cards */}
        <div className="sa-kpi-grid">
          {kpis.map((kpi) => (
            <KpiCard key={kpi.id} item={kpi} />
          ))}
        </div>

        {/* 3-Column Middle Grid: Website Integration | Platform Health | Recent Activity */}
        <div className="sa-dashboard-mid-grid">
          <WebsiteIntegrationCard data={integrationData} />
          <PlatformHealthCard services={MOCK_DATA.services} />
          <RecentPlatformActivity activities={MOCK_DATA.activities} />
        </div>

        {/* 2-Column Tables: Clients Overview | Support Requests */}
        <div className="sa-two-col-grid">
          <ClientsOverview clients={MOCK_DATA.clients} />
          <SupportRequests requests={MOCK_DATA.supportRequests} />
        </div>

        {/* Full-width Quick Actions */}
        <QuickActions />
      </div>
    </SuperAdminLayout>
  );
}
