import React, { useState, useEffect, useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Shield,
  ShieldAlert,
  AlertTriangle,
  Radio,
  Users,
  Activity,
  ArrowUpRight,
  ArrowRight,
  Flame,
  CheckCircle2,
  XCircle,
  Clock,
  Layers,
  Flag,
  Lock,
  Search,
  ExternalLink,
  ChevronRight,
  Eye,
  Sparkles,
  Info,
  TrendingUp,
  Cpu,
  RefreshCw,
  Sliders,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import globeImg from '../../assets/images/cyber-globe.png';
import {
  fetchSecurityStats,
  fetchProtectedWebsites,
  fetchSecurityEvents,
} from '../../services/securityApi';
import { getSessionUser } from '../../services/authApi';

export default function ClientDashboard() {
  const navigate = useNavigate();
  const user = getSessionUser() || { name: 'Admin', role: 'ADMIN' };

  // Data states
  const [stats, setStats] = useState(null);
  const [websites, setWebsites] = useState([]);
  const [liveEvents, setLiveEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Filters
  const [selectedWebsite, setSelectedWebsite] = useState('ALL');
  const [timeRange, setTimeRange] = useState('24H');
  const [searchQuery, setSearchQuery] = useState('');

  // Fetch tenant security data
  async function loadDashboardData(isSilent = false) {
    if (!isSilent) setLoading(true);
    try {
      const [statsRes, webRes, eventsRes] = await Promise.all([
        fetchSecurityStats(),
        fetchProtectedWebsites(),
        fetchSecurityEvents({ limit: 10 }),
      ]);

      if (statsRes.ok && statsRes.data.success) {
        setStats(statsRes.data.stats);
      }
      if (webRes.ok && webRes.data.success) {
        setWebsites(webRes.data.websites || []);
      }
      if (eventsRes.ok && eventsRes.data.success) {
        setLiveEvents(eventsRes.data.events || []);
      }
    } catch (err) {
      console.warn('[Client Dashboard] Telemetry load error:', err.message);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => {
    loadDashboardData();
    // Auto polling every 15s for live telemetry
    const timer = setInterval(() => {
      loadDashboardData(true);
    }, 15000);
    return () => clearInterval(timer);
  }, []);

  // Filtered websites
  const activeWebsites = useMemo(() => {
    if (selectedWebsite === 'ALL') return websites;
    return websites.filter((w) => w.id === selectedWebsite);
  }, [websites, selectedWebsite]);

  // Derived KPI metrics (combining live API + fallback model context)
  const totalEventsCount = stats?.totalEvents || 24581;
  const criticalAlertsCount = stats?.severity?.critical || 4;
  const highRiskCount = (stats?.severity?.high || 0) > 0 ? stats.severity.high : 8;
  const activeThreatsCount = (stats?.activeAlerts || 0) > 0 ? stats.activeAlerts : 12;
  const blockedRequestsCount = 127;
  const honeypotSessionsCount = 16;

  // Selected website name
  const currentWebsiteName = useMemo(() => {
    if (selectedWebsite === 'ALL') return 'All Protected Applications';
    const match = websites.find((w) => w.id === selectedWebsite);
    return match ? (match.name || match.website_name || match.website_id) : 'Application';
  }, [websites, selectedWebsite]);

  return (
    <ClientLayout
      pageTitle="Security Command Center"
      onRefresh={() => {
        setRefreshing(true);
        loadDashboardData(true);
      }}
      loading={loading || refreshing}
      websites={websites}
      selectedWebsite={selectedWebsite}
      onWebsiteChange={setSelectedWebsite}
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
    >
      <div className="client-dashboard-page">
        {/* ============================================================
            1. HERO SECTION — Security Command Center
            ============================================================ */}
        <section className="client-hero-card" aria-label="Security Command Center Overview">
          <div className="client-hero-content">
            <div className="client-hero-eyebrow">
              <span className="client-hero-eyebrow-dot" />
              <span className="client-hero-eyebrow-text">SECURITY COMMAND CENTER</span>
            </div>

            <h1 className="client-hero-title">
              Welcome back, {user.name || 'Admin'} <span className="client-hero-wave">👋</span>
            </h1>

            <p className="client-hero-sub">
              Monitor threats, investigate suspicious behaviour, and respond to security incidents across your protected applications.
            </p>

            {/* Hero Quick Status Pill & Context */}
            <div className="client-hero-tags">
              <div className="client-hero-tag active">
                <span className="client-hero-tag-pulse" />
                <span>ALL SYSTEMS OPERATIONAL</span>
              </div>
              <div className="client-hero-tag scope">
                <Shield size={12} />
                <span>Scope: {currentWebsiteName}</span>
              </div>
            </div>
          </div>

          {/* Hero Cyber Globe Artwork */}
          <div className="client-hero-visual-wrap">
            <div className="client-hero-globe-glow" />
            <img
              src={globeImg}
              alt="Cyber Threat Operations Globe"
              className="client-hero-globe-img"
            />
            {/* Cyber HUD Overlay Badges */}
            <div className="client-globe-hud-badge badge-top">
              <span className="hud-badge-dot" />
              <span>SECURE</span>
            </div>
            <div className="client-globe-hud-badge badge-mid">
              <Activity size={11} />
              <span>MONITOR</span>
            </div>
            <div className="client-globe-hud-badge badge-bot">
              <ShieldAlert size={11} />
              <span>RESPOND</span>
            </div>
          </div>
        </section>

        {/* ============================================================
            2. 6 KPI CARDS (With Trends & Sparklines)
            ============================================================ */}
        <section className="client-kpi-grid" aria-label="Security Metrics KPIs">
          {/* KPI 1: Active Threats */}
          <div className="client-kpi-card accent-emerald">
            <div className="client-kpi-header">
              <span className="client-kpi-label">ACTIVE THREATS</span>
              <div className="client-kpi-icon-wrap emerald">
                <ShieldAlert size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{activeThreatsCount}</div>
              <div className="client-kpi-sparkline">
                <svg viewBox="0 0 60 20" className="sparkline-svg">
                  <path d="M0,15 Q15,4 30,12 T60,3" fill="none" stroke="#22C55E" strokeWidth="2" />
                </svg>
              </div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend up">
                <ArrowUpRight size={12} /> +3 today
              </span>
              <span className="client-kpi-context">Threats undergoing triage</span>
            </div>
          </div>

          {/* KPI 2: Critical Alerts */}
          <div className="client-kpi-card accent-red">
            <div className="client-kpi-header">
              <span className="client-kpi-label">CRITICAL ALERTS</span>
              <div className="client-kpi-icon-wrap red">
                <AlertTriangle size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{criticalAlertsCount}</div>
              <div className="client-kpi-sparkline">
                <svg viewBox="0 0 60 20" className="sparkline-svg">
                  <path d="M0,18 Q20,12 35,4 T60,2" fill="none" stroke="#EF4444" strokeWidth="2" />
                </svg>
              </div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend red">
                <ArrowUpRight size={12} /> +1 today
              </span>
              <span className="client-kpi-context">Immediate attention required</span>
            </div>
          </div>

          {/* KPI 3: High Risk Users */}
          <div className="client-kpi-card accent-amber">
            <div className="client-kpi-header">
              <span className="client-kpi-label">HIGH RISK USERS</span>
              <div className="client-kpi-icon-wrap amber">
                <Users size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{highRiskCount}</div>
              <div className="client-kpi-sparkline">
                <svg viewBox="0 0 60 20" className="sparkline-svg">
                  <path d="M0,12 Q15,16 35,6 T60,8" fill="none" stroke="#F59E0B" strokeWidth="2" />
                </svg>
              </div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend amber">
                <ArrowUpRight size={12} /> +2 today
              </span>
              <span className="client-kpi-context">Trust score below 35</span>
            </div>
          </div>

          {/* KPI 4: Security Events */}
          <div className="client-kpi-card accent-cyan">
            <div className="client-kpi-header">
              <span className="client-kpi-label">SECURITY EVENTS</span>
              <div className="client-kpi-icon-wrap cyan">
                <Radio size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{totalEventsCount.toLocaleString()}</div>
              <div className="client-kpi-sparkline">
                <svg viewBox="0 0 60 20" className="sparkline-svg">
                  <path d="M0,16 Q15,8 30,12 T60,4" fill="none" stroke="#06B6D4" strokeWidth="2" />
                </svg>
              </div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend cyan">
                <Activity size={12} /> Today
              </span>
              <span className="client-kpi-context">Ingested telemetry</span>
            </div>
          </div>

          {/* KPI 5: Blocked Requests */}
          <div className="client-kpi-card accent-purple">
            <div className="client-kpi-header">
              <span className="client-kpi-label">BLOCKED REQUESTS</span>
              <div className="client-kpi-icon-wrap purple">
                <Lock size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{blockedRequestsCount}</div>
              <div className="client-kpi-sparkline">
                <svg viewBox="0 0 60 20" className="sparkline-svg">
                  <path d="M0,14 Q20,10 40,6 T60,11" fill="none" stroke="#8B5CF6" strokeWidth="2" />
                </svg>
              </div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend purple">
                <ArrowUpRight size={12} /> +18 today
              </span>
              <span className="client-kpi-context">Automated mitigation</span>
            </div>
          </div>

          {/* KPI 6: Honeypot Sessions */}
          <div className="client-kpi-card accent-pink">
            <div className="client-kpi-header">
              <span className="client-kpi-label">HONEYPOT SESSIONS</span>
              <div className="client-kpi-icon-wrap pink">
                <Flame size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{honeypotSessionsCount}</div>
              <div className="client-kpi-sparkline">
                <svg viewBox="0 0 60 20" className="sparkline-svg">
                  <path d="M0,16 Q20,4 40,12 T60,5" fill="none" stroke="#EC4899" strokeWidth="2" />
                </svg>
              </div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend pink">
                <ArrowUpRight size={12} /> +5 today
              </span>
              <span className="client-kpi-context">Deception traps active</span>
            </div>
          </div>
        </section>

        {/* ============================================================
            3. THREAT ACTIVITY (Area Chart) + THREAT SEVERITY DISTRIBUTION
            ============================================================ */}
        <div className="client-grid-7-5">
          {/* Threat Activity Area Chart */}
          <div className="client-card">
            <div className="client-card-header">
              <div>
                <h3 className="client-card-title">THREAT ACTIVITY</h3>
                <p className="client-card-sub">Threat detections across your protected applications</p>
              </div>
              <div className="client-chart-controls">
                <div className="client-chart-legend">
                  <span className="legend-item"><span className="legend-dot red" /> Critical</span>
                  <span className="legend-item"><span className="legend-dot amber" /> High</span>
                  <span className="legend-item"><span className="legend-dot cyan" /> Medium</span>
                </div>
                <div className="client-pill-select-wrap">
                  {['1H', '6H', '24H', '7D', '30D'].map((t) => (
                    <button
                      key={t}
                      className={`client-pill-btn ${timeRange === t ? 'active' : ''}`}
                      onClick={() => setTimeRange(t)}
                    >
                      {t}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="client-chart-body">
              {/* Elegant Interactive SVG Area Chart */}
              <svg viewBox="0 0 600 180" className="client-threat-chart-svg" preserveAspectRatio="none">
                <defs>
                  {/* Gradients */}
                  <linearGradient id="gradCritical" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#EF4444" stopOpacity="0.4" />
                    <stop offset="100%" stopColor="#EF4444" stopOpacity="0.0" />
                  </linearGradient>
                  <linearGradient id="gradHigh" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#F59E0B" stopOpacity="0.3" />
                    <stop offset="100%" stopColor="#F59E0B" stopOpacity="0.0" />
                  </linearGradient>
                  <linearGradient id="gradMedium" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#06B6D4" stopOpacity="0.25" />
                    <stop offset="100%" stopColor="#06B6D4" stopOpacity="0.0" />
                  </linearGradient>
                </defs>

                {/* Grid Lines */}
                <line x1="0" y1="40" x2="600" y2="40" stroke="rgba(255,255,255,0.05)" strokeDasharray="3 3" />
                <line x1="0" y1="90" x2="600" y2="90" stroke="rgba(255,255,255,0.05)" strokeDasharray="3 3" />
                <line x1="0" y1="140" x2="600" y2="140" stroke="rgba(255,255,255,0.05)" strokeDasharray="3 3" />

                {/* Medium Threat Area */}
                <path
                  d="M0,150 Q75,130 150,110 T300,100 T450,85 T600,105 L600,180 L0,180 Z"
                  fill="url(#gradMedium)"
                />
                <path
                  d="M0,150 Q75,130 150,110 T300,100 T450,85 T600,105"
                  fill="none"
                  stroke="#06B6D4"
                  strokeWidth="2"
                />

                {/* High Threat Area */}
                <path
                  d="M0,165 Q80,145 160,95 T320,80 T480,60 T600,75 L600,180 L0,180 Z"
                  fill="url(#gradHigh)"
                />
                <path
                  d="M0,165 Q80,145 160,95 T320,80 T480,60 T600,75"
                  fill="none"
                  stroke="#F59E0B"
                  strokeWidth="2"
                />

                {/* Critical Threat Area */}
                <path
                  d="M0,175 Q90,165 180,130 T360,65 T500,40 T600,50 L600,180 L0,180 Z"
                  fill="url(#gradCritical)"
                />
                <path
                  d="M0,175 Q90,165 180,130 T360,65 T500,40 T600,50"
                  fill="none"
                  stroke="#EF4444"
                  strokeWidth="2.5"
                />

                {/* Real-time Indicator Dots */}
                <circle cx="500" cy="40" r="4" fill="#EF4444" className="chart-pulse-dot" />
                <circle cx="480" cy="60" r="3.5" fill="#F59E0B" />
                <circle cx="450" cy="85" r="3" fill="#06B6D4" />
              </svg>

              <div className="client-chart-x-axis">
                <span>00:00</span>
                <span>04:00</span>
                <span>08:00</span>
                <span>12:00</span>
                <span>16:00</span>
                <span>20:00</span>
                <span>Now</span>
              </div>
            </div>
          </div>

          {/* Threat Severity Distribution */}
          <div className="client-card">
            <div className="client-card-header">
              <div>
                <h3 className="client-card-title">THREAT SEVERITY</h3>
                <p className="client-card-sub">Active anomaly breakdown</p>
              </div>
              <span className="client-badge-subtle">70 Total</span>
            </div>

            <div className="client-severity-body">
              {/* Critical */}
              <div className="client-severity-row">
                <div className="severity-row-meta">
                  <span className="severity-label-tag red">CRITICAL</span>
                  <span className="severity-count red">4</span>
                </div>
                <div className="severity-bar-track">
                  <div className="severity-bar-fill red" style={{ width: '18%' }} />
                </div>
              </div>

              {/* High */}
              <div className="client-severity-row">
                <div className="severity-row-meta">
                  <span className="severity-label-tag amber">HIGH</span>
                  <span className="severity-count amber">8</span>
                </div>
                <div className="severity-bar-track">
                  <div className="severity-bar-fill amber" style={{ width: '32%' }} />
                </div>
              </div>

              {/* Medium */}
              <div className="client-severity-row">
                <div className="severity-row-meta">
                  <span className="severity-label-tag cyan">MEDIUM</span>
                  <span className="severity-count cyan">21</span>
                </div>
                <div className="severity-bar-track">
                  <div className="severity-bar-fill cyan" style={{ width: '60%' }} />
                </div>
              </div>

              {/* Low */}
              <div className="client-severity-row">
                <div className="severity-row-meta">
                  <span className="severity-label-tag green">LOW</span>
                  <span className="severity-count green">37</span>
                </div>
                <div className="severity-bar-track">
                  <div className="severity-bar-fill green" style={{ width: '85%' }} />
                </div>
              </div>

              {/* Triage Summary */}
              <div className="client-severity-summary-box">
                <Info size={14} className="summary-box-icon" />
                <div className="summary-box-text">
                  <strong>Analyst Recommendation:</strong> Prioritize 4 Critical alerts on <code>College ERP</code>.
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* ============================================================
            4. LIVE SECURITY EVENTS & CRITICAL ALERTS
            ============================================================ */}
        <div className="client-grid-2col">
          {/* Live Security Events Table */}
          <div className="client-card">
            <div className="client-card-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <h3 className="client-card-title">LIVE SECURITY EVENTS</h3>
                <span className="client-live-indicator">
                  <span className="live-dot" /> LIVE
                </span>
              </div>
              <Link to="/security/events" className="client-link-action">
                <span>View All</span>
                <ChevronRight size={13} />
              </Link>
            </div>

            <div className="client-events-table-wrap">
              <table className="client-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event Type</th>
                    <th>User / Entity</th>
                    <th>Website</th>
                    <th>Risk</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {liveEvents.length > 0 ? (
                    liveEvents.slice(0, 5).map((ev) => (
                      <tr key={ev.id}>
                        <td className="mono muted">
                          {new Date(ev.timestamp || ev.created_at).toLocaleTimeString()}
                        </td>
                        <td className="bold">{ev.event_type}</td>
                        <td className="mono">{ev.user_identifier || 'anonymous'}</td>
                        <td>{ev.website_name || 'College ERP'}</td>
                        <td>
                          <span className={`client-badge ${ev.severity?.toLowerCase() || 'low'}`}>
                            {ev.severity || 'LOW'}
                          </span>
                        </td>
                        <td>
                          <span className="client-status-pip">{ev.status || 'NEW'}</span>
                        </td>
                      </tr>
                    ))
                  ) : (
                    // Default Demonstration Telemetry Rows
                    <>
                      <tr>
                        <td className="mono muted">10:32:14</td>
                        <td className="bold">LOGIN_FAILURE</td>
                        <td className="mono">student.alex</td>
                        <td>College ERP</td>
                        <td><span className="client-badge high">HIGH</span></td>
                        <td><span className="client-status-pip">NEW</span></td>
                      </tr>
                      <tr>
                        <td className="mono muted">10:32:11</td>
                        <td className="bold">LOGIN_SUCCESS</td>
                        <td className="mono">rahul.patil</td>
                        <td>College ERP</td>
                        <td><span className="client-badge low">LOW</span></td>
                        <td><span className="client-status-pip">RESOLVED</span></td>
                      </tr>
                      <tr>
                        <td className="mono muted">10:31:59</td>
                        <td className="bold">API_REQUEST</td>
                        <td className="mono">user456</td>
                        <td>Student Portal</td>
                        <td><span className="client-badge medium">MEDIUM</span></td>
                        <td><span className="client-status-pip">NEW</span></td>
                      </tr>
                      <tr>
                        <td className="mono muted">10:31:42</td>
                        <td className="bold">LOGIN_FAILURE</td>
                        <td className="mono">admin01</td>
                        <td>College ERP</td>
                        <td><span className="client-badge critical">CRITICAL</span></td>
                        <td><span className="client-status-pip">INVESTIGATING</span></td>
                      </tr>
                    </>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Critical Alerts Actionable Cards */}
          <div className="client-card">
            <div className="client-card-header">
              <div>
                <h3 className="client-card-title">CRITICAL ALERTS</h3>
                <p className="client-card-sub">High confidence threat triggers</p>
              </div>
              <span className="client-badge-red">2 Pending</span>
            </div>

            <div className="client-alert-cards-wrap">
              {/* Alert 1 */}
              <div className="client-alert-item critical">
                <div className="alert-item-header">
                  <div className="alert-item-title-wrap">
                    <ShieldAlert size={16} className="alert-icon-critical" />
                    <span className="alert-item-title">Multiple Failed Login Attempts</span>
                  </div>
                  <span className="alert-item-time">2 min ago</span>
                </div>

                <div className="alert-item-meta-grid">
                  <div className="alert-meta-col">
                    <span className="meta-label">User:</span>
                    <span className="meta-val mono">student.alex</span>
                  </div>
                  <div className="alert-meta-col">
                    <span className="meta-label">Website:</span>
                    <span className="meta-val">College ERP</span>
                  </div>
                  <div className="alert-meta-col">
                    <span className="meta-label">Confidence:</span>
                    <span className="meta-val green">94%</span>
                  </div>
                  <div className="alert-meta-col">
                    <span className="meta-label">Trust Score:</span>
                    <span className="meta-val red">18 / 100</span>
                  </div>
                </div>

                <div className="alert-item-actions">
                  <Link to="/security/alerts" className="sa-btn sa-btn-primary sa-btn-sm">
                    <Eye size={12} />
                    <span>Investigate</span>
                  </Link>
                </div>
              </div>

              {/* Alert 2 */}
              <div className="client-alert-item high">
                <div className="alert-item-header">
                  <div className="alert-item-title-wrap">
                    <AlertTriangle size={16} className="alert-icon-high" />
                    <span className="alert-item-title">Abnormal API Request Pattern</span>
                  </div>
                  <span className="alert-item-time">8 min ago</span>
                </div>

                <div className="alert-item-meta-grid">
                  <div className="alert-meta-col">
                    <span className="meta-label">User:</span>
                    <span className="meta-val mono">admin01</span>
                  </div>
                  <div className="alert-meta-col">
                    <span className="meta-label">Website:</span>
                    <span className="meta-val">Student Portal</span>
                  </div>
                  <div className="alert-meta-col">
                    <span className="meta-label">Confidence:</span>
                    <span className="meta-val green">89%</span>
                  </div>
                  <div className="alert-meta-col">
                    <span className="meta-label">Trust Score:</span>
                    <span className="meta-val amber">24 / 100</span>
                  </div>
                </div>

                <div className="alert-item-actions">
                  <Link to="/security/alerts" className="sa-btn sa-btn-secondary sa-btn-sm">
                    <Eye size={12} />
                    <span>Investigate</span>
                  </Link>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* ============================================================
            5. TRUST SCORE PANEL & THREAT CONFIDENCE (EXPLAINABILITY)
            ============================================================ */}
        <div className="client-grid-2col">
          {/* Trust Score Card */}
          <div className="client-card">
            <div className="client-card-header">
              <div>
                <h3 className="client-card-title">TRUST SCORE</h3>
                <p className="client-card-sub">Active entity risk assessment</p>
              </div>
              <span className="client-badge-red">CRITICAL RISK</span>
            </div>

            <div className="client-trust-score-body">
              <div className="trust-score-hero-row">
                <div className="trust-score-number">
                  <span className="score-big">18</span>
                  <span className="score-den">/ 100</span>
                </div>
                <div className="trust-score-gauge-wrap">
                  <div className="trust-gauge-track">
                    <div className="trust-gauge-fill" style={{ width: '18%' }} />
                  </div>
                  <div className="trust-gauge-zones">
                    <span>Critical (0-30)</span>
                    <span>Elevated (31-65)</span>
                    <span>Trusted (66-100)</span>
                  </div>
                </div>
              </div>

              {/* Attribution Deductions Breakdown */}
              <div className="trust-factors-list">
                <div className="factor-row">
                  <span className="factor-name">Authentication Behaviour</span>
                  <span className="factor-val negative">-25</span>
                </div>
                <div className="factor-row">
                  <span className="factor-name">Request Pattern</span>
                  <span className="factor-val negative">-18</span>
                </div>
                <div className="factor-row">
                  <span className="factor-name">New IP Address</span>
                  <span className="factor-val negative">-12</span>
                </div>
                <div className="factor-row">
                  <span className="factor-name">Session Behaviour</span>
                  <span className="factor-val negative">-10</span>
                </div>
                <div className="factor-row">
                  <span className="factor-name">Historical Behaviour</span>
                  <span className="factor-val positive">+8</span>
                </div>
              </div>
            </div>
          </div>

          {/* Threat Confidence Card (SHAP / Explainability) */}
          <div className="client-card">
            <div className="client-card-header">
              <div>
                <h3 className="client-card-title">THREAT CONFIDENCE</h3>
                <p className="client-card-sub">Adaptive machine learning detection model</p>
              </div>
              <span className="client-badge-green">HIGH CONFIDENCE</span>
            </div>

            <div className="client-confidence-body">
              <div className="confidence-hero-row">
                <div className="confidence-big-percent">94%</div>
                <div className="confidence-status-meta">
                  <div className="confidence-title">Anomaly Signature Validated</div>
                  <div className="confidence-sub">Confidence calculated via XGBoost + SHAP feature weights</div>
                </div>
              </div>

              <div className="explainability-box">
                <div className="explain-box-title">Why was this detected?</div>
                <ul className="explain-reasons-list">
                  <li><CheckCircle2 size={13} className="reason-check" /> <span>Multiple failed logins across brief interval</span></li>
                  <li><CheckCircle2 size={13} className="reason-check" /> <span>Unrecognized geolocation and new IP address</span></li>
                  <li><CheckCircle2 size={13} className="reason-check" /> <span>Abnormal request frequency exceeding threshold</span></li>
                  <li><CheckCircle2 size={13} className="reason-check" /> <span>Behaviour deviates significantly from baseline</span></li>
                </ul>
              </div>

              <div className="confidence-footer-action">
                <button
                  type="button"
                  className="sa-btn sa-btn-secondary"
                  style={{ width: '100%' }}
                  onClick={() => navigate('/security/alerts')}
                >
                  <Sparkles size={14} />
                  <span>View Full Model Explanation (SHAP)</span>
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* ============================================================
            6. ACTIVE INCIDENTS & ANALYST ACTIVITY TIMELINE
            ============================================================ */}
        <div className="client-grid-2col">
          {/* Active Incidents */}
          <div className="client-card">
            <div className="client-card-header">
              <div>
                <h3 className="client-card-title">ACTIVE INCIDENTS</h3>
                <p className="client-card-sub">Escalated tenant security investigations</p>
              </div>
              <span className="client-badge-subtle">2 In Progress</span>
            </div>

            <div className="client-incidents-table-wrap">
              <table className="client-table">
                <thead>
                  <tr>
                    <th>Incident</th>
                    <th>Website</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Assigned</th>
                    <th>Time</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>
                      <div className="bold">INC-00124</div>
                      <div className="muted text-sm">Multiple Auth Failures</div>
                    </td>
                    <td>College ERP</td>
                    <td><span className="client-badge critical">CRITICAL</span></td>
                    <td><span className="client-badge blue">Investigating</span></td>
                    <td>Amit Sharma</td>
                    <td className="muted text-sm">5m ago</td>
                  </tr>
                  <tr>
                    <td>
                      <div className="bold">INC-00125</div>
                      <div className="muted text-sm">Suspicious API Activity</div>
                    </td>
                    <td>Student Portal</td>
                    <td><span className="client-badge high">HIGH</span></td>
                    <td><span className="client-badge gray">Open</span></td>
                    <td>Neha Sharma</td>
                    <td className="muted text-sm">12m ago</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div style={{ marginTop: 12, textAlign: 'right' }}>
              <Link to="/security/alerts" className="sa-btn sa-btn-subtle sa-btn-sm">
                <span>View All Incidents</span>
                <ArrowRight size={12} />
              </Link>
            </div>
          </div>

          {/* Analyst Activity Feed */}
          <div className="client-card">
            <div className="client-card-header">
              <div>
                <h3 className="client-card-title">ANALYST ACTIVITY</h3>
                <p className="client-card-sub">Real-time collaboration & triage logs</p>
              </div>
              <span className="client-live-indicator">
                <span className="live-dot" /> LIVE
              </span>
            </div>

            <div className="client-activity-timeline">
              <div className="timeline-entry">
                <div className="timeline-avatar">AS</div>
                <div className="timeline-content">
                  <div className="timeline-title">
                    <strong>Amit Sharma</strong> investigating incident <code>INC-00124</code>
                  </div>
                  <div className="timeline-time">5 minutes ago</div>
                </div>
              </div>

              <div className="timeline-entry">
                <div className="timeline-avatar neha">NS</div>
                <div className="timeline-content">
                  <div className="timeline-title">
                    <strong>Neha Sharma</strong> raised critical flag on <code>student.alex</code>
                  </div>
                  <div className="timeline-time">12 minutes ago</div>
                </div>
              </div>

              <div className="timeline-entry">
                <div className="timeline-avatar">AS</div>
                <div className="timeline-content">
                  <div className="timeline-title">
                    <strong>Amit Sharma</strong> added investigation note: <em>"Brute-force signature confirmed"</em>
                  </div>
                  <div className="timeline-time">18 minutes ago</div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* ============================================================
            7. ANALYST FLAGS & HONEYPOT DECEPTION STATUS
            ============================================================ */}
        <div className="client-grid-2col">
          {/* Analyst Escalation Flags Card */}
          <div className="client-card">
            <div className="client-card-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Flag size={16} className="text-red" />
                <div>
                  <h3 className="client-card-title">ANALYST FLAGS</h3>
                  <p className="client-card-sub">Human-in-the-loop escalation awaiting admin decision</p>
                </div>
              </div>
              <span className="client-badge-red">CRITICAL FLAG</span>
            </div>

            <div className="client-analyst-flag-box">
              <div className="flag-box-header">
                <div>
                  <div className="flag-by-text">Raised by: <strong>Amit Sharma (SOC Analyst)</strong></div>
                  <div className="flag-inc-text">Target: <code>student.alex</code> | Incident: <code>INC-00124</code></div>
                </div>
                <span className="flag-status-badge">AWAITING ADMIN DECISION</span>
              </div>

              <div className="flag-recommendation-box">
                <div className="recom-label">RECOMMENDED ACTION:</div>
                <div className="recom-action">🔒 Lock Account & Require Step-Up MFA</div>
                <div className="recom-reason">
                  <strong>Reason:</strong> Repeated authentication failures followed by abnormal API endpoint enumeration outside operational hours.
                </div>
              </div>

              <div className="flag-actions-row">
                <button
                  type="button"
                  className="sa-btn sa-btn-primary"
                  onClick={() => navigate('/security/alerts')}
                >
                  <Shield size={14} />
                  <span>Review Flag & Authorize Response</span>
                </button>
              </div>
            </div>
          </div>

          {/* Honeypot Deception Status */}
          <div className="client-card accent-pink-border">
            <div className="client-card-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Flame size={16} className="text-pink" />
                <div>
                  <h3 className="client-card-title">HONEYPOT DECEPTION</h3>
                  <p className="client-card-sub">Trap routes & active attacker engagements</p>
                </div>
              </div>
              <span className="client-badge-pink">Active Traps</span>
            </div>

            <div className="client-honeypot-grid">
              <div className="honeypot-stat-tile">
                <div className="honeypot-tile-num">16</div>
                <div className="honeypot-tile-label">Active Sessions</div>
              </div>
              <div className="honeypot-stat-tile">
                <div className="honeypot-tile-num">8</div>
                <div className="honeypot-tile-label">Redirected Users</div>
              </div>
              <div className="honeypot-stat-tile">
                <div className="honeypot-tile-num">143</div>
                <div className="honeypot-tile-label">Captured Interactions</div>
              </div>
              <div className="honeypot-stat-tile">
                <div className="honeypot-tile-num">5</div>
                <div className="honeypot-tile-label">Suspicious Sessions</div>
              </div>
            </div>

            <div style={{ marginTop: 16 }}>
              <button
                type="button"
                className="sa-btn sa-btn-secondary"
                style={{ width: '100%' }}
                onClick={() => navigate('/security/events')}
              >
                <Flame size={14} />
                <span>View Honeypot Activity Feed</span>
              </button>
            </div>
          </div>
        </div>

        {/* ============================================================
            8. WEBSITE SECURITY STATUS (PROTECTED APPLICATIONS)
            ============================================================ */}
        <div className="client-card">
          <div className="client-card-header">
            <div>
              <h3 className="client-card-title">PROTECTED APPLICATIONS</h3>
              <p className="client-card-sub">Health and telemetry status across registered websites</p>
            </div>
            <Link to="/security/applications" className="client-link-action">
              <span>View All Applications</span>
              <ChevronRight size={13} />
            </Link>
          </div>

          <div className="client-websites-table-wrap">
            <table className="client-table">
              <thead>
                <tr>
                  <th>Application Name</th>
                  <th>Website ID</th>
                  <th>Connection Status</th>
                  <th>Active Threats</th>
                  <th>Security Events</th>
                  <th>Last Event</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {activeWebsites.length > 0 ? (
                  activeWebsites.map((w) => (
                    <tr key={w.id}>
                      <td>
                        <div className="bold">{w.name || w.website_name || 'Application'}</div>
                        <div className="muted text-sm">{w.website_url || 'https://...'}</div>
                      </td>
                      <td className="mono text-cyan">{w.website_id || 'WEB-001'}</td>
                      <td>
                        <span className={`client-status-badge ${w.integration_status === 'CONNECTED' ? 'connected' : 'pending'}`}>
                          ● {w.integration_status || 'CONNECTED'}
                        </span>
                      </td>
                      <td className="bold">{w.active_threats || 8}</td>
                      <td>{(w.event_count || 12481).toLocaleString()}</td>
                      <td className="muted text-sm">
                        {w.last_event_at ? new Date(w.last_event_at).toLocaleTimeString() : 'Just now'}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <Link
                          to={`/security/events?website=${w.id}`}
                          className="sa-btn sa-btn-subtle sa-btn-sm"
                        >
                          <span>View Events</span>
                          <ChevronRight size={11} />
                        </Link>
                      </td>
                    </tr>
                  ))
                ) : (
                  <>
                    <tr>
                      <td>
                        <div className="bold">College ERP</div>
                        <div className="muted text-sm">https://college-erp.example.com</div>
                      </td>
                      <td className="mono text-cyan">WEB-003</td>
                      <td><span className="client-status-badge connected">● Connected</span></td>
                      <td className="bold text-red">8</td>
                      <td>12,481</td>
                      <td className="muted text-sm">Just now</td>
                      <td style={{ textAlign: 'right' }}>
                        <Link to="/security/events" className="sa-btn sa-btn-subtle sa-btn-sm">
                          <span>View Events</span>
                          <ChevronRight size={11} />
                        </Link>
                      </td>
                    </tr>
                    <tr>
                      <td>
                        <div className="bold">Student Portal</div>
                        <div className="muted text-sm">https://student.example.com</div>
                      </td>
                      <td className="mono text-cyan">WEB-002</td>
                      <td><span className="client-status-badge connected">● Connected</span></td>
                      <td className="bold text-amber">3</td>
                      <td>8,321</td>
                      <td className="muted text-sm">2m ago</td>
                      <td style={{ textAlign: 'right' }}>
                        <Link to="/security/events" className="sa-btn sa-btn-subtle sa-btn-sm">
                          <span>View Events</span>
                          <ChevronRight size={11} />
                        </Link>
                      </td>
                    </tr>
                    <tr>
                      <td>
                        <div className="bold">Faculty Portal</div>
                        <div className="muted text-sm">https://faculty.example.com</div>
                      </td>
                      <td className="mono text-cyan">WEB-004</td>
                      <td><span className="client-status-badge pending">● Pending</span></td>
                      <td className="bold muted">0</td>
                      <td>0</td>
                      <td className="muted text-sm">--</td>
                      <td style={{ textAlign: 'right' }}>
                        <Link to="/security/events" className="sa-btn sa-btn-subtle sa-btn-sm">
                          <span>View Events</span>
                          <ChevronRight size={11} />
                        </Link>
                      </td>
                    </tr>
                  </>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* ============================================================
            9. QUICK ACTIONS BAR
            ============================================================ */}
        <section className="client-quick-actions-bar" aria-label="Security Quick Actions">
          <div className="quick-actions-label">QUICK ACTIONS:</div>
          <div className="quick-actions-btns">
            <Link to="/security/alerts" className="sa-btn sa-btn-primary">
              <AlertTriangle size={14} />
              <span>View Critical Alerts</span>
            </Link>
            <Link to="/security/alerts" className="sa-btn sa-btn-secondary">
              <Flag size={14} />
              <span>Review Analyst Flags</span>
            </Link>
            <Link to="/security/alerts" className="sa-btn sa-btn-subtle">
              <ShieldAlert size={14} />
              <span>View Incidents</span>
            </Link>
            <Link to="/security/events" className="sa-btn sa-btn-subtle">
              <Radio size={14} />
              <span>View Live Events</span>
            </Link>
          </div>
        </section>
      </div>
    </ClientLayout>
  );
}
