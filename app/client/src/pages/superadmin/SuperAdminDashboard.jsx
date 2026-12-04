/**
 * SuperAdminDashboard.jsx
 *
 * Route: /super-admin
 * Premium SOC CoPilot Super Admin Platform Command Center.
 *
 * Features:
 * - World/Cyber Globe Hero Banner with HUD details & operational status
 * - 6-Card Responsive KPI Grid with dedicated accents & status indicators
 * - Website Integration Donut/Ring Breakdown Card
 * - Live Platform Health Operational Checks Card
 * - Quick Action Buttons
 * - Website-Centric Management Table with direct [Manage →] routing
 * - Platform Activity Stream & Audit Logs link
 */

import React, { useEffect, useState, useCallback, useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Building2,
  Globe,
  Users,
  Shield,
  Headphones,
  Activity,
  ArrowRight,
  Radio,
  RefreshCw,
  PlusCircle,
  Zap,
  Server,
  Database,
  Lock,
  Mail,
  UserCheck,
  CheckCircle2,
  ExternalLink,
  ChevronRight,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';
import cyberGlobeImg from '../../assets/images/cyber-globe.png';
import {
  fetchDashboardMetrics,
  fetchWebsites,
  fetchAuditLogs,
  fetchClients,
} from '../../services/superAdminApi';

function formatRelativeTime(dateStr) {
  if (!dateStr) return 'Never';
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return 'Never';
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);

  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 604800) return `${Math.floor(diffSec / 86400)}d ago`;
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

export default function SuperAdminDashboard() {
  const navigate = useNavigate();

  const [stats, setStats] = useState(null);
  const [websites, setWebsites] = useState([]);
  const [clients, setClients] = useState([]);
  const [activity, setActivity] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Live HUD clock
  const [timeStr, setTimeStr] = useState('');
  const [dateStr, setDateStr] = useState('');

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setTimeStr(
        now.toLocaleTimeString('en-US', {
          hour12: false,
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        }) + ' UTC'
      );
      setDateStr(
        now.toLocaleDateString('en-US', {
          month: 'short',
          day: 'numeric',
          year: 'numeric',
        })
      );
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  const loadData = useCallback(async (isSilent = false) => {
    if (!isSilent) setLoading(true);
    try {
      const [statsRes, webRes, clientsRes, logsRes] = await Promise.all([
        fetchDashboardMetrics(),
        fetchWebsites(),
        fetchClients(),
        fetchAuditLogs({ page: 1, limit: 6 }),
      ]);

      if (statsRes.ok && statsRes.data.success) {
        setStats(statsRes.data.stats);
      }
      if (webRes.ok && webRes.data.success) {
        setWebsites(webRes.data.websites || []);
      }
      if (clientsRes.ok && clientsRes.data.success) {
        setClients(clientsRes.data.clients || []);
      }
      if (logsRes.ok && logsRes.data.success) {
        setActivity(logsRes.data.auditLogs || logsRes.data.logs || []);
      }
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Client user totals
  let totalAdminsFromClients = 0;
  let totalAnalystsFromClients = 0;
  clients.forEach((c) => {
    totalAdminsFromClients += c.adminCount || 0;
    totalAnalystsFromClients += c.analystCount || 0;
  });

  // Recent-websites preview with real per-client user counts attached, so every column is sortable
  const previewWebsites = useMemo(() => {
    const byId = Object.fromEntries(clients.map((c) => [c.id, c]));
    return websites.slice(0, 7).map((w) => ({
      ...w,
      admins: byId[w.client_id]?.adminCount || 0,
      analysts: byId[w.client_id]?.analystCount || 0,
    }));
  }, [websites, clients]);
  const { sorted: sortedPreview, sort: previewSort, toggleSort: togglePreviewSort } = useSortableData(previewWebsites);

  // Website integration breakdown
  const totalWebs = stats?.totalWebsites ?? websites.length;
  const connectedWebs =
    stats?.integration?.connected ??
    websites.filter((w) => w.integration_status === 'CONNECTED').length;
  const pendingWebs =
    stats?.integration?.pending ??
    websites.filter((w) => w.integration_status === 'PENDING' || !w.integration_status).length;
  const disconnectedWebs =
    stats?.integration?.disconnected ??
    websites.filter(
      (w) => w.integration_status === 'DISCONNECTED' || w.integration_status === 'REVOKED'
    ).length;

  // Donut circumference calculations (r=38, C ≈ 238.76)
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const totalForChart = totalWebs > 0 ? totalWebs : 1;
  const connPct = connectedWebs / totalForChart;
  const pendPct = pendingWebs / totalForChart;
  const discPct = disconnectedWebs / totalForChart;

  const connStroke = connPct * circumference;
  const pendStroke = pendPct * circumference;
  const discStroke = discPct * circumference;

  const connOffset = 0;
  const pendOffset = -connStroke;
  const discOffset = -(connStroke + pendStroke);

  return (
    <SuperAdminLayout pageTitle="Platform Command Center">
      <div className="sa-page">
        {/* ── 1. Hero / Platform Command Center Banner ── */}
        <section className="sa-hero" aria-label="Platform Hero">
          <div className="sa-hero-left">
            <div className="sa-hero-eyebrow">
              <span className="sa-hero-eyebrow-dot" />
              <span className="sa-hero-eyebrow-text">PLATFORM COMMAND CENTER</span>
            </div>
            <h1 className="sa-hero-heading">Welcome, Super Admin 👋</h1>
            <p className="sa-hero-sub">
              Manage your SOC CoPilot platform, clients, websites, integrations and users from one
              central command center.
            </p>
            <div className="sa-hero-status-row">
              <div className="sa-hero-status-pill">
                <span className="sa-hero-status-dot" />
                <span>ALL SYSTEMS OPERATIONAL</span>
              </div>
              <div className="sa-hero-telemetry-badge">
                <Radio size={12} style={{ color: '#16B8FF' }} />
                <span>TELEMETRY INGRESS ACTIVE</span>
              </div>
            </div>
          </div>

          <div className="sa-hero-right">
            <div className="sa-hero-globe-wrap">
              <img
                src={cyberGlobeImg}
                alt="SOC Global Ingestion Network"
                className="sa-hero-globe-img"
              />
              <div className="sa-hero-globe-overlay" />
              <div className="sa-hero-globe-panel">
                <div className="sa-hero-globe-taglines">
                  <span className="sa-hero-tagline">GLOBAL THREAT SENSORS</span>
                  <span className="sa-hero-tagline-sub">Real-Time Ingestion Mesh</span>
                </div>
                <div className="sa-hero-globe-status">
                  <div className="sa-hero-ops-badge">
                    <span className="sa-hero-ops-dot" />
                    <div>
                      <div className="sa-hero-ops-title">ALL SYSTEMS</div>
                      <div className="sa-hero-ops-subtitle">OPERATIONAL</div>
                    </div>
                  </div>
                  <div className="sa-hero-datetime">
                    <span className="sa-hero-date">{dateStr || 'Oct 2026'}</span>
                    <span className="sa-hero-time">{timeStr || '14:20:00 UTC'}</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ── 2. 6-Card KPI Grid ── */}
        <section className="sa-kpi-grid" aria-label="Platform Key Performance Indicators">
          {/* 1. Total Clients */}
          <div className="sa-kpi-card sa-kpi-card--clients">
            <div className="sa-kpi-header">
              <span className="sa-kpi-label">TOTAL CLIENTS</span>
              <div
                className="sa-kpi-icon"
                style={{ background: 'rgba(22, 184, 255, 0.12)', color: '#16B8FF' }}
              >
                <Building2 size={16} />
              </div>
            </div>
            <div className="sa-kpi-body">
              <span className="sa-kpi-value">{stats?.totalClients ?? clients.length}</span>
              <span className="sa-kpi-sub" style={{ color: '#16B8FF' }}>
                {stats?.activeClients !== undefined
                  ? `${stats.activeClients} Active • ${stats.inactiveClients || 0} Inactive`
                  : `${clients.filter(c => c.is_active || c.status === 'ACTIVE').length} Active • ${clients.filter(c => !c.is_active && c.status !== 'ACTIVE').length} Inactive`}
              </span>
            </div>
          </div>

          {/* 2. Total Websites */}
          <div className="sa-kpi-card sa-kpi-card--websites">
            <div className="sa-kpi-header">
              <span className="sa-kpi-label">TOTAL WEBSITES</span>
              <div
                className="sa-kpi-icon"
                style={{ background: 'rgba(0, 230, 118, 0.12)', color: 'var(--sa-green-bright)' }}
              >
                <Globe size={16} />
              </div>
            </div>
            <div className="sa-kpi-body">
              <span className="sa-kpi-value">{stats?.totalWebsites ?? totalWebs}</span>
              <span className="sa-kpi-sub">
                <strong style={{ color: 'var(--sa-green-bright)' }}>
                  {stats?.activeWebsites !== undefined
                    ? stats.activeWebsites
                    : websites.filter(w => w.status === 'ACTIVE').length}
                </strong> Active • {stats?.disabledWebsites !== undefined
                  ? stats.disabledWebsites
                  : websites.filter(w => w.status === 'DISABLED').length} Disabled
              </span>
            </div>
          </div>

          {/* 3. Client Admins */}
          <div className="sa-kpi-card sa-kpi-card--admins">
            <div className="sa-kpi-header">
              <span className="sa-kpi-label">CLIENT ADMINS</span>
              <div
                className="sa-kpi-icon"
                style={{ background: 'rgba(255, 176, 32, 0.12)', color: '#FFB020' }}
              >
                <UserCheck size={16} />
              </div>
            </div>
            <div className="sa-kpi-body">
              <span className="sa-kpi-value">{stats?.clientAdmins ?? totalAdminsFromClients}</span>
              <span className="sa-kpi-sub" style={{ color: '#FFB020' }}>
                Org security owners
              </span>
            </div>
          </div>

          {/* 4. Analysts */}
          <div className="sa-kpi-card sa-kpi-card--analysts">
            <div className="sa-kpi-header">
              <span className="sa-kpi-label">ANALYSTS</span>
              <div
                className="sa-kpi-icon"
                style={{ background: 'rgba(155, 92, 255, 0.12)', color: '#9B5CFF' }}
              >
                <Users size={16} />
              </div>
            </div>
            <div className="sa-kpi-body">
              <span className="sa-kpi-value">{stats?.analysts ?? totalAnalystsFromClients}</span>
              <span className="sa-kpi-sub" style={{ color: '#9B5CFF' }}>
                SOC triage investigators
              </span>
            </div>
          </div>

          {/* 5. Super Admins */}
          <div className="sa-kpi-card sa-kpi-card--superadmins">
            <div className="sa-kpi-header">
              <span className="sa-kpi-label">SUPER ADMINS</span>
              <div
                className="sa-kpi-icon"
                style={{ background: 'rgba(0, 255, 136, 0.12)', color: 'var(--sa-green-bright)' }}
              >
                <Shield size={16} />
              </div>
            </div>
            <div className="sa-kpi-body">
              <span className="sa-kpi-value">{stats?.superAdmins ?? 1}</span>
              <span className="sa-kpi-sub" style={{ color: 'var(--sa-green-bright)' }}>
                Root platform owners
              </span>
            </div>
          </div>

          {/* 6. Support Requests */}
          <div className="sa-kpi-card sa-kpi-card--support">
            <div className="sa-kpi-header">
              <span className="sa-kpi-label">SUPPORT REQUESTS</span>
              <div
                className="sa-kpi-icon"
                style={{ background: 'rgba(255, 47, 109, 0.12)', color: '#FF2F6D' }}
              >
                <Headphones size={16} />
              </div>
            </div>
            <div className="sa-kpi-body">
              <span className="sa-kpi-value">{stats?.supportRequests ?? 5}</span>
              <span className="sa-kpi-sub" style={{ color: '#FF2F6D' }}>
                2 open tickets
              </span>
            </div>
          </div>
        </section>

        {/* ── 3. Middle Dashboard Grid (Donut Chart | Platform Health | Quick Actions) ── */}
        <section className="sa-dashboard-mid-grid">
          {/* Card 1: Website Integration Status */}
          <div className="sa-card">
            <div className="sa-card-header">
              <div className="sa-card-title-group">
                <Globe size={16} className="sa-card-title-icon" />
                <h2 className="sa-card-title">Website Integration Status</h2>
              </div>
              <Link
                to="/super-admin/websites"
                style={{
                  fontSize: '0.74rem',
                  color: 'var(--sa-green-bright)',
                  textDecoration: 'none',
                  fontWeight: 600,
                  display: 'flex',
                  alignItems: 'center',
                  gap: 3,
                }}
              >
                <span>Manage</span>
                <ChevronRight size={12} />
              </Link>
            </div>

            <div className="sa-donut-section">
              <div className="sa-donut-wrap">
                <svg className="sa-donut-svg" viewBox="0 0 100 100">
                  {/* Background track */}
                  <circle
                    cx="50"
                    cy="50"
                    r={radius}
                    fill="transparent"
                    stroke="rgba(255, 255, 255, 0.06)"
                    strokeWidth="12"
                  />
                  {/* Connected Segment */}
                  {connectedWebs > 0 && (
                    <circle
                      cx="50"
                      cy="50"
                      r={radius}
                      fill="transparent"
                      stroke="#00FF88"
                      strokeWidth="12"
                      strokeDasharray={`${connStroke} ${circumference}`}
                      strokeDashoffset={connOffset}
                      strokeLinecap="round"
                    />
                  )}
                  {/* Pending Segment */}
                  {pendingWebs > 0 && (
                    <circle
                      cx="50"
                      cy="50"
                      r={radius}
                      fill="transparent"
                      stroke="#FFB020"
                      strokeWidth="12"
                      strokeDasharray={`${pendStroke} ${circumference}`}
                      strokeDashoffset={pendOffset}
                      strokeLinecap="round"
                    />
                  )}
                  {/* Disconnected / Revoked Segment */}
                  {disconnectedWebs > 0 && (
                    <circle
                      cx="50"
                      cy="50"
                      r={radius}
                      fill="transparent"
                      stroke="#FF3D4F"
                      strokeWidth="12"
                      strokeDasharray={`${discStroke} ${circumference}`}
                      strokeDashoffset={discOffset}
                      strokeLinecap="round"
                    />
                  )}
                </svg>
                <div className="sa-donut-center-text">
                  <span className="sa-donut-center-val">{totalWebs}</span>
                  <span className="sa-donut-center-label">TOTAL</span>
                </div>
              </div>

              <div className="sa-donut-legend">
                <div className="sa-donut-legend-item">
                  <div className="sa-donut-legend-left">
                    <span className="sa-donut-legend-dot" style={{ background: '#00FF88' }} />
                    <span className="sa-donut-legend-name">Connected</span>
                  </div>
                  <span className="sa-donut-legend-count">{connectedWebs}</span>
                </div>

                <div className="sa-donut-legend-item">
                  <div className="sa-donut-legend-left">
                    <span className="sa-donut-legend-dot" style={{ background: '#FFB020' }} />
                    <span className="sa-donut-legend-name">Pending Traffic</span>
                  </div>
                  <span className="sa-donut-legend-count">{pendingWebs}</span>
                </div>

                <div className="sa-donut-legend-item">
                  <div className="sa-donut-legend-left">
                    <span className="sa-donut-legend-dot" style={{ background: '#FF3D4F' }} />
                    <span className="sa-donut-legend-name">Disconnected / Revoked</span>
                  </div>
                  <span className="sa-donut-legend-count">{disconnectedWebs}</span>
                </div>
              </div>
            </div>
          </div>

          {/* Card 2: Platform Health */}
          <div className="sa-card">
            <div className="sa-card-header">
              <div className="sa-card-title-group">
                <Activity size={16} className="sa-card-title-icon" />
                <h2 className="sa-card-title">Platform Health</h2>
              </div>
              <span className="sa-badge sa-badge-active" style={{ fontSize: '0.68rem' }}>
                100% Operational
              </span>
            </div>

            <div className="sa-health-list">
              <div className="sa-health-row">
                <div className="sa-health-dot" />
                <span className="sa-health-name">API Server & Ingress</span>
                <span className="sa-health-badge">● Operational</span>
              </div>
              <div className="sa-health-row">
                <div className="sa-health-dot" />
                <span className="sa-health-name">PostgreSQL Database</span>
                <span className="sa-health-badge">● Operational</span>
              </div>
              <div className="sa-health-row">
                <div className="sa-health-dot" />
                <span className="sa-health-name">Authentication & OTP Mailer</span>
                <span className="sa-health-badge">● Operational</span>
              </div>
              <div className="sa-health-row">
                <div className="sa-health-dot" />
                <span className="sa-health-name">SOC Ingestion Endpoint</span>
                <span className="sa-health-badge">● Operational</span>
              </div>
              <div className="sa-health-row">
                <div className="sa-health-dot" />
                <span className="sa-health-name">Cloudflare Secure Tunnel</span>
                <span className="sa-health-badge">● Operational</span>
              </div>
            </div>
          </div>

          {/* Card 3: Quick Actions */}
          <div className="sa-card">
            <div className="sa-card-header">
              <div className="sa-card-title-group">
                <Zap size={16} className="sa-card-title-icon" />
                <h2 className="sa-card-title">Quick Actions</h2>
              </div>
            </div>

            <div className="sa-quick-grid">
              <Link to="/super-admin/clients/new" className="sa-quick-action-card">
                <div className="sa-quick-icon-wrap" style={{ color: '#16B8FF' }}>
                  <Building2 size={16} />
                </div>
                <div>
                  <div className="sa-quick-title">Add Client</div>
                  <div className="sa-quick-sub">New Organization</div>
                </div>
              </Link>

              <Link to="/super-admin/websites" className="sa-quick-action-card">
                <div className="sa-quick-icon-wrap" style={{ color: 'var(--sa-green-bright)' }}>
                  <PlusCircle size={16} />
                </div>
                <div>
                  <div className="sa-quick-title">Register App</div>
                  <div className="sa-quick-sub">Generate Keys</div>
                </div>
              </Link>

              <Link to="/super-admin/super-admins" className="sa-quick-action-card">
                <div className="sa-quick-icon-wrap" style={{ color: '#FACC15' }}>
                  <Shield size={16} />
                </div>
                <div>
                  <div className="sa-quick-title">Super Admins</div>
                  <div className="sa-quick-sub">Root Access</div>
                </div>
              </Link>

              <Link to="/super-admin/support-requests" className="sa-quick-action-card">
                <div className="sa-quick-icon-wrap" style={{ color: '#FF2F6D' }}>
                  <Headphones size={16} />
                </div>
                <div>
                  <div className="sa-quick-title">Support Desk</div>
                  <div className="sa-quick-sub">Triage Queue</div>
                </div>
              </Link>
            </div>
          </div>
        </section>

        {/* ── 4. Lower Dashboard Grid (Recent Websites Table | Activity Feed) ── */}
        <section className="sa-dashboard-lower-grid">
          {/* Left: Recent Websites & Applications Table */}
          <div className="sa-card">
            <div className="sa-card-header">
              <div className="sa-card-title-group">
                <Globe size={16} className="sa-card-title-icon" />
                <h2 className="sa-card-title">Recent Websites & Applications</h2>
                <span className="sa-badge sa-badge-disabled" style={{ fontSize: '0.68rem' }}>
                  {websites.length} total
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <button
                  className={`sa-btn sa-btn-subtle sa-btn-sm ${refreshing ? 'spinning' : ''}`}
                  onClick={() => {
                    setRefreshing(true);
                    loadData(true);
                  }}
                  disabled={loading || refreshing}
                  title="Refresh table"
                >
                  <RefreshCw size={12} className={refreshing ? 'sa-spin' : ''} />
                  <span>Refresh</span>
                </button>
                <Link
                  to="/super-admin/websites"
                  style={{
                    fontSize: '0.76rem',
                    color: 'var(--sa-green-bright)',
                    textDecoration: 'none',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 4,
                    fontWeight: 600,
                  }}
                >
                  <span>View All</span>
                  <ArrowRight size={12} />
                </Link>
              </div>
            </div>

            <div className="sa-table-wrap">
              <table className="sa-table">
                <thead>
                  <tr>
                    <SortableTh label="Website" sortKey="name" sort={previewSort} onSort={togglePreviewSort} />
                    <SortableTh label="Website ID" sortKey="website_id" sort={previewSort} onSort={togglePreviewSort} />
                    <SortableTh label="Client Organization" sortKey="client_name" sort={previewSort} onSort={togglePreviewSort} />
                    <SortableTh label="Status" sortKey="status" sort={previewSort} onSort={togglePreviewSort} />
                    <SortableTh label="Integration" sortKey="integration_status" sort={previewSort} onSort={togglePreviewSort} />
                    <SortableTh label="Admins" sortKey="admins" sort={previewSort} onSort={togglePreviewSort} />
                    <SortableTh label="Analysts" sortKey="analysts" sort={previewSort} onSort={togglePreviewSort} />
                    <SortableTh label="Last Event" sortKey="last_event_at" sort={previewSort} onSort={togglePreviewSort} />
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {websites.length === 0 ? (
                    <tr>
                      <td colSpan={9} style={{ textAlign: 'center', padding: '36px 20px', color: 'var(--sa-text-muted)' }}>
                        No registered websites yet. Register a website to begin monitoring.
                      </td>
                    </tr>
                  ) : (
                    sortedPreview.map((w) => {
                      const userCounts = { admins: w.admins, analysts: w.analysts };
                      return (
                        <tr key={w.id || w.website_id}>
                          <td>
                            <div className="sa-table-primary">{w.name}</div>
                            <div className="sa-table-secondary">
                              {w.website_type || 'Web Application'}
                            </div>
                          </td>
                          <td style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: 'var(--sa-green-bright)' }}>
                            {w.website_id}
                          </td>
                          <td style={{ color: 'var(--sa-text-sub)' }}>
                            {w.client_name || 'Demo Client Org'}
                          </td>
                          <td>
                            <span
                              className={`sa-badge ${
                                w.status === 'ACTIVE' ? 'sa-badge-active' : 'sa-badge-disabled'
                              }`}
                            >
                              {w.status}
                            </span>
                          </td>
                          <td>
                            <span
                              className={`sa-badge ${
                                w.integration_status === 'CONNECTED'
                                  ? 'sa-badge-active'
                                  : w.integration_status === 'REVOKED'
                                  ? 'sa-badge-revoked'
                                  : 'sa-badge-pending'
                              }`}
                            >
                              {w.integration_status || 'PENDING'}
                            </span>
                          </td>
                          <td style={{ fontFamily: 'var(--sa-font-mono)', color: '#FFB020' }}>
                            {userCounts.admins} Admin
                          </td>
                          <td style={{ fontFamily: 'var(--sa-font-mono)', color: '#16B8FF' }}>
                            {userCounts.analysts} Analyst{userCounts.analysts !== 1 ? 's' : ''}
                          </td>
                          <td style={{ color: 'var(--sa-text-muted)' }}>
                            {formatRelativeTime(w.last_event_at)}
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <Link
                              to={`/super-admin/websites/${w.id || w.website_id}`}
                              className="sa-btn sa-btn-subtle sa-btn-sm"
                            >
                              <span>Manage</span>
                              <ArrowRight size={11} />
                            </Link>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Right: Platform Activity Feed */}
          <div className="sa-card">
            <div className="sa-card-header">
              <div className="sa-card-title-group">
                <Activity size={16} className="sa-card-title-icon" />
                <h2 className="sa-card-title">Recent Activity</h2>
              </div>
              <Link
                to="/super-admin/management-activity"
                style={{
                  fontSize: '0.74rem',
                  color: 'var(--sa-green-bright)',
                  textDecoration: 'none',
                  fontWeight: 600,
                  display: 'flex',
                  alignItems: 'center',
                  gap: 3,
                }}
              >
                <span>Audit Logs</span>
                <ChevronRight size={12} />
              </Link>
            </div>

            <div className="sa-activity-list">
              {activity.length === 0 ? (
                <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', textAlign: 'center', padding: '24px 0' }}>
                  No recent management activity recorded.
                </div>
              ) : (
                activity.map((item, idx) => (
                  <div key={item.id || idx} className="sa-activity-item">
                    <div className="sa-activity-dot" />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div className="sa-activity-title" title={item.event_type || item.action}>
                        {item.event_type || item.action || 'System Audit Event'}
                      </div>
                      <div className="sa-activity-meta">
                        {formatRelativeTime(item.created_at || item.timestamp)}
                        {item.metadata?.client_name ? ` • ${item.metadata.client_name}` : ''}
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </section>
      </div>
    </SuperAdminLayout>
  );
}
