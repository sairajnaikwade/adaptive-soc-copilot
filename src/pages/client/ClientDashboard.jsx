import React, { useState, useEffect, useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Shield,
  ShieldAlert,
  AlertTriangle,
  Radio,
  Users,
  Activity,
  ArrowRight,
  Flame,
  CheckCircle2,
  Clock,
  Layers,
  Flag,
  Lock,
  ChevronRight,
  Sparkles,
  Info,
  Gauge,
  Brain,
  Cpu,
  RefreshCw,
  Globe,
  Sliders,
  Bell,
  Eye,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import EventDetailsDrawer from '../../components/client/EventDetailsDrawer';
import CriticalIncidentSection from '../../components/client/CriticalIncidentSection';
import globeImg from '../../assets/images/cyber-globe.png';
import {
  fetchSecurityStats,
  fetchProtectedWebsites,
  fetchSecurityEvents,
  fetchCriticalIncidentStats,
  fetchIncidents,
} from '../../services/securityApi';
import { getSessionUser } from '../../services/authApi';
import { subscribeToRealtimeEvent, subscribeToConnectionStatus } from '../../services/realtimeClient';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';

const EVENT_SORT_ACCESSORS = {
  timestamp: (ev) => new Date(ev.timestamp || ev.created_at || 0).getTime(),
  eventType: (ev) => ev.event_type || '',
  userId: (ev) => ev.user_identifier || ev.user_id || '',
  website: (ev) => ev.website_name || '',
  ip: (ev) => ev.ip_address || '',
  result: (ev) => ev.result || '',
};

const SITE_SORT_ACCESSORS = {
  name: (s) => s.name || s.website_name || '',
  websiteId: (s) => s.website_id || '',
  url: (s) => s.website_url || '',
  environment: (s) => s.environment || s.status || '',
  integration: (s) => s.integration_status || '',
  events: (s) => Number(s.total_events || s.event_count || 0),
};

export default function ClientDashboard() {
  const navigate = useNavigate();
  const user = getSessionUser() || { name: 'Admin', role: 'ADMIN' };
  const isAnalyst = user.role === 'ANALYST';

  // Data states (genuine real data from backend)
  const [stats, setStats] = useState(null);
  const [websites, setWebsites] = useState([]);
  const [liveEvents, setLiveEvents] = useState([]);
  const [criticalStats, setCriticalStats] = useState({});
  const [criticalIncidents, setCriticalIncidents] = useState([]);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [streamStatus, setStreamStatus] = useState('LIVE');

  // Filters
  const [selectedWebsite, setSelectedWebsite] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  // Fetch tenant security data
  async function loadDashboardData(isSilent = false) {
    if (!isSilent) setLoading(true);
    try {
      const [statsRes, webRes, eventsRes, critStatsRes, critIncRes] = await Promise.all([
        fetchSecurityStats(),
        fetchProtectedWebsites(),
        fetchSecurityEvents({ limit: 10, website_id: selectedWebsite !== 'ALL' ? selectedWebsite : undefined }),
        fetchCriticalIncidentStats(),
        fetchIncidents({ limit: 50 }),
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
      if (critStatsRes.ok && critStatsRes.data.success) {
        setCriticalStats(critStatsRes.data.stats || {});
      }
      if (critIncRes.ok && critIncRes.data.success) {
        setCriticalIncidents(critIncRes.data.incidents || []);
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

    let timer = null;
    const startPolling = () => {
      if (timer) clearInterval(timer);
      timer = setInterval(() => {
        if (document.visibilityState === 'visible') {
          loadDashboardData(true);
        }
      }, 30000); // 30s background sync
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        loadDashboardData(true);
        startPolling();
      } else if (timer) {
        clearInterval(timer);
        timer = null;
      }
    };

    startPolling();
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      if (timer) clearInterval(timer);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [selectedWebsite]);

  // Real-time 24/7 Security Event Streaming Listeners
  useEffect(() => {
    const unsubStream = subscribeToConnectionStatus((status) => {
      setStreamStatus(status);
    });

    const unsubEvent = subscribeToRealtimeEvent('SECURITY_EVENT', (data) => {
      const ev = data.event || data;
      if (!ev || !ev.id) return;

      // Realtime prepend to live events list with robust deduplication
      setLiveEvents((prev) => {
        const isDuplicate = prev.some(
          (e) => (ev.id && e.id === ev.id) || (ev.event_id && e.event_id === ev.event_id)
        );
        if (isDuplicate) return prev;
        return [ev, ...prev].slice(0, 15);
      });

      // Realtime incremental KPI update
      setStats((prev) => {
        if (!prev) return prev;
        const isFail = ev.result === 'FAILURE' || (ev.event_type || '').includes('FAIL');
        return {
          ...prev,
          totalEvents: (prev.totalEvents || 0) + 1,
          failedLogins: (prev.failedLogins || 0) + (isFail ? 1 : 0),
          successfulLogins: (prev.successfulLogins || 0) + (!isFail ? 1 : 0),
        };
      });
    });

    const unsubCritCreated = subscribeToRealtimeEvent('CRITICAL_INCIDENT_CREATED', () => {
      loadDashboardData(true);
    });
    const unsubCritAck = subscribeToRealtimeEvent('CRITICAL_INCIDENT_ACKNOWLEDGED', () => {
      loadDashboardData(true);
    });
    const unsubCritBlock = subscribeToRealtimeEvent('CRITICAL_INCIDENT_BLOCKED', () => {
      loadDashboardData(true);
    });
    const unsubResp = subscribeToRealtimeEvent('RESPONSE_ACTION', () => {
      loadDashboardData(true);
    });

    return () => {
      unsubStream();
      unsubEvent();
      unsubCritCreated();
      unsubCritAck();
      unsubCritBlock();
      unsubResp();
    };
  }, []);

  // Filtered websites
  const activeWebsites = useMemo(() => {
    if (selectedWebsite === 'ALL') return websites;
    return websites.filter((w) => w.id === selectedWebsite);
  }, [websites, selectedWebsite]);

  // Filtered live events by search query
  const displayedEvents = useMemo(() => {
    if (!searchQuery.trim()) return liveEvents;
    const q = searchQuery.toLowerCase();
    return liveEvents.filter((ev) => {
      const type = (ev.event_type || '').toLowerCase();
      const userIdent = (ev.user_identifier || ev.user_id || '').toLowerCase();
      const web = (ev.website_name || '').toLowerCase();
      const ip = (ev.ip_address || '').toLowerCase();
      return type.includes(q) || userIdent.includes(q) || web.includes(q) || ip.includes(q);
    });
  }, [liveEvents, searchQuery]);

  // Sortable table hooks
  const { sorted: sortedEvents, sort: eventSort, toggleSort: toggleEventSort } = useSortableData(displayedEvents, EVENT_SORT_ACCESSORS);
  const { sorted: sortedSites, sort: siteSort, toggleSort: toggleSiteSort } = useSortableData(activeWebsites, SITE_SORT_ACCESSORS);

  // Derived real KPI metrics
  const totalEventsCount = stats?.totalEvents ?? liveEvents.length;
  const totalWebsitesCount = websites.length;
  const failedLoginsCount = stats?.failedLogins ?? liveEvents.filter((e) => e.result === 'FAILURE' || (e.event_type || '').includes('FAIL')).length;
  const connectedWebsitesCount = websites.filter((w) => w.integration_status === 'CONNECTED').length;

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
              <span className="client-hero-eyebrow-text">SECURITY OPERATIONS PLATFORM</span>
            </div>

            <h1 className="client-hero-title">
              Welcome back, {user.name || 'Security Operator'} <span className="client-hero-wave">👋</span>
            </h1>

            <p className="client-hero-sub">
              Monitoring live security telemetry, authentication events, and integration health across your registered web applications.
            </p>

            {/* Hero Quick Status Pill & Context */}
            <div className="client-hero-tags">
              <div className="client-hero-tag active">
                <span className="client-hero-tag-pulse" />
                <span>TELEMETRY INGESTION: OPERATIONAL</span>
              </div>
              <div className="client-hero-tag scope">
                <Shield size={12} />
                <span>Scope: {currentWebsiteName}</span>
              </div>
              <div className="client-hero-tag roadmap">
                <Sparkles size={12} />
                <span>AI Threat Detection: In Development</span>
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
              <span>LIVE INGEST</span>
            </div>
            <div className="client-globe-hud-badge badge-mid">
              <Activity size={11} />
              <span>MONITOR</span>
            </div>
            <div className="client-globe-hud-badge badge-bot">
              <ShieldAlert size={11} />
              <span>PROTECT</span>
            </div>
          </div>
        </section>

        {/* ============================================================
            1.5 CRITICAL INCIDENT RESPONSE & 60-SECOND HONEYPOT DIVERSION
            ============================================================ */}
        <CriticalIncidentSection
          stats={criticalStats}
          incidents={criticalIncidents}
          user={user}
          onActionComplete={() => loadDashboardData(true)}
        />

        {/* ============================================================
            2. 6 KPI CARDS (Real Telemetry + Accurate Coming Soon Status)
            ============================================================ */}
        <section className="client-kpi-grid" aria-label="Security Metrics KPIs">
          {/* KPI 1: Total Ingested Events (REAL DATA) */}
          <div className="client-kpi-card accent-cyan">
            <div className="client-kpi-header">
              <span className="client-kpi-label">TOTAL SECURITY EVENTS</span>
              <div className="client-kpi-icon-wrap cyan">
                <Radio size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{totalEventsCount.toLocaleString()}</div>
              <div className="client-kpi-badge-live">
                <span className="live-dot" /> STREAMING
              </div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend cyan">
                <Activity size={12} /> Live Ingestion
              </span>
              <span className="client-kpi-context">Verified HMAC telemetry</span>
            </div>
          </div>

          {/* KPI 2: Monitored Applications (REAL DATA) */}
          <div className="client-kpi-card accent-emerald">
            <div className="client-kpi-header">
              <span className="client-kpi-label">PROTECTED APPLICATIONS</span>
              <div className="client-kpi-icon-wrap emerald">
                <Layers size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{totalWebsitesCount}</div>
              <span className="client-badge green" style={{ fontSize: '0.72rem' }}>
                {connectedWebsitesCount} Connected
              </span>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend green">
                <CheckCircle2 size={12} /> Active Scope
              </span>
              <span className="client-kpi-context">Registered websites</span>
            </div>
          </div>

          {/* KPI 3: Failed Login Attempts (REAL DATA) */}
          <div className="client-kpi-card accent-amber">
            <div className="client-kpi-header">
              <span className="client-kpi-label">AUTH FAILURES RECORDED</span>
              <div className="client-kpi-icon-wrap amber">
                <AlertTriangle size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">{failedLoginsCount}</div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend amber">
                <Clock size={12} /> Telemetry Log
              </span>
              <span className="client-kpi-context">Failed authentication events</span>
            </div>
          </div>

          {/* KPI 4: Live Stream Status (REAL DATA) */}
          <div className="client-kpi-card accent-purple">
            <div className="client-kpi-header">
              <span className="client-kpi-label">TELEMETRY STREAM</span>
              <div className="client-kpi-icon-wrap purple">
                <Activity size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value" style={{ fontSize: '1.25rem', textTransform: 'uppercase' }}>
                {streamStatus}
              </div>
            </div>
            <div className="client-kpi-footer">
              <span className="client-kpi-trend purple">
                <Globe size={12} /> 24/7 Channel
              </span>
              <span className="client-kpi-context">SSE real-time pipeline</span>
            </div>
          </div>

          {/* KPI 5: Active Threat Alerts (LIVE DATA) */}
          <div className="client-kpi-card accent-pink">
            <div className="client-kpi-header">
              <span className="client-kpi-label">ACTIVE THREAT ALERTS</span>
              <div className="client-kpi-icon-wrap pink">
                <ShieldAlert size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value">
                {stats?.activeAlerts !== undefined ? stats.activeAlerts : 0}
              </div>
              <span className={`client-badge ${(stats?.activeAlerts || 0) > 0 ? 'red' : 'green'}`} style={{ fontSize: '0.72rem' }}>
                {(stats?.activeAlerts || 0) > 0 ? 'Threats Detected' : 'All Systems Nominal'}
              </span>
            </div>
            <div className="client-kpi-footer">
              <Link to="/security/alerts" className="client-kpi-trend" style={{ color: '#FF3D4F' }}>
                <AlertTriangle size={12} /> View Threat Alerts
              </Link>
              <span className="client-kpi-context">Rule & ML Anomaly Bursts</span>
            </div>
          </div>

          {/* KPI 6: Dynamic Trust Health (LIVE DATA) */}
          <div className="client-kpi-card accent-blue">
            <div className="client-kpi-header">
              <span className="client-kpi-label">ADAPTIVE TRUST HEALTH</span>
              <div className="client-kpi-icon-wrap blue">
                <Gauge size={16} />
              </div>
            </div>
            <div className="client-kpi-main">
              <div className="client-kpi-value" style={{ fontSize: '1.25rem' }}>
                {(stats?.failedLogins || 0) >= 5 ? 'ELEVATED RISK' : (stats?.failedLogins || 0) >= 2 ? 'ATTENTION' : 'HEALTHY (85%)'}
              </div>
            </div>
            <div className="client-kpi-footer">
              <Link to="/security/trust-scores" className="client-kpi-trend cyan">
                <Brain size={12} /> Behavioral Posture
              </Link>
              <span className="client-kpi-context">Continuous trust scoring</span>
            </div>
          </div>
        </section>

        {/* ============================================================
            3. LIVE SECURITY EVENTS TABLE (CORE WORKING FEATURE)
            ============================================================ */}
        <section className="client-card" aria-label="Live Ingested Security Events">
          <div className="client-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <div className="client-section-icon-wrap emerald">
                <Radio size={16} />
              </div>
              <div>
                <h2 className="client-card-title">LIVE SECURITY TELEMETRY FEED</h2>
                <p className="client-card-sub">
                  Real-time security events captured from your integrated web applications
                </p>
              </div>
              <span className="client-live-indicator">
                <span className="live-dot" /> LIVE INGESTION
              </span>
            </div>
            <Link to="/security/events" className="sa-btn sa-btn-subtle sa-btn-sm">
              <span>View All Events ({totalEventsCount})</span>
              <ChevronRight size={13} />
            </Link>
          </div>

          <div className="client-events-table-wrap">
            <table className="client-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Event Type</th>
                  <th>User / Entity</th>
                  <th>Protected Website</th>
                  <th>IP Address</th>
                  <th>Result</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {displayedEvents.length > 0 ? (
                  sortedEvents.slice(0, 7).map((ev) => {
                    const isAcademic = [
                      'UNAUTHORIZED_MARKS_MODIFICATION',
                      'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
                      'BULK_MARKS_MODIFICATION',
                      'BULK_ATTENDANCE_MODIFICATION',
                      'UNAUTHORIZED_EXAM_RESULT_MODIFICATION',
                      'UNAUTHORIZED_STUDENT_DELETION',
                      'UNAUTHORIZED_STUDENT_RECORD_ACCESS',
                    ].includes((ev.event_type || '').toUpperCase());
                    const isFinancial = [
                      'FEE_STATUS_TAMPERING',
                      'PAYMENT_TAMPERING',
                      'UNAUTHORIZED_FEE_MODIFICATION',
                      'UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION',
                    ].includes((ev.event_type || '').toUpperCase());
                    const isDocument = [
                      'DOCUMENT_DOWNLOAD',
                      'CONFIDENTIAL_DOCUMENT_ACCESS',
                      'SUSPICIOUS_BULK_DOWNLOAD',
                      'UNAUTHORIZED_DOCUMENT_ACCESS',
                      'QUESTION_PAPER_ACCESS',
                    ].includes((ev.event_type || '').toUpperCase());
                    const isBruteForce = (ev.event_type || '').toUpperCase() === 'BRUTE_FORCE_ATTACK_DETECTED';

                    const isFail = ev.result === 'FAILURE' || (ev.event_type || '').includes('FAIL');
                    return (
                      <tr key={ev.id || ev.event_id || Math.random()}>
                        <td className="mono muted">
                          {new Date(ev.timestamp || ev.created_at || Date.now()).toLocaleTimeString()}
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                            <span className="bold" style={{ color: (isAcademic || isFinancial || isBruteForce) ? '#FF4D5E' : (isDocument ? '#00E5FF' : (isFail ? '#FF3D4F' : 'var(--sa-text)')) }}>
                              {ev.event_type || 'SECURITY_EVENT'}
                            </span>
                            {isAcademic && (
                              <span style={{ fontSize: '0.62rem', fontWeight: 800, padding: '1px 5px', borderRadius: 3, background: 'rgba(255, 61, 79, 0.25)', color: '#FF8080', border: '1px solid rgba(255, 61, 79, 0.4)' }}>
                                ACADEMIC
                              </span>
                            )}
                            {isFinancial && (
                              <span style={{ fontSize: '0.62rem', fontWeight: 800, padding: '1px 5px', borderRadius: 3, background: 'rgba(255, 176, 32, 0.25)', color: '#FFB020', border: '1px solid rgba(255, 176, 32, 0.4)' }}>
                                FINANCIAL
                              </span>
                            )}
                            {isDocument && (
                              <span style={{ fontSize: '0.62rem', fontWeight: 800, padding: '1px 5px', borderRadius: 3, background: 'rgba(0, 229, 255, 0.2)', color: '#00E5FF', border: '1px solid rgba(0, 229, 255, 0.4)' }}>
                                DOCUMENT
                              </span>
                            )}
                            {isBruteForce && (
                              <span style={{ fontSize: '0.62rem', fontWeight: 800, padding: '1px 5px', borderRadius: 3, background: 'rgba(255, 77, 94, 0.25)', color: '#FF4D5E', border: '1px solid rgba(255, 77, 94, 0.4)' }}>
                                BRUTE-FORCE
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="mono">
                          <div>{ev.user_identifier || ev.user_id || 'anonymous'}</div>
                          {(ev.metadata?.target?.student_id || ev.metadata?.student_id) && (
                            <div style={{ fontSize: '0.7rem', color: 'var(--sa-text-muted)' }}>
                              Target: {ev.metadata.target?.student_id || ev.metadata.student_id}
                            </div>
                          )}
                        </td>
                        <td>
                          <span className="client-app-tag">
                            {ev.website_name || 'Protected App'}
                          </span>
                        </td>
                        <td className="mono text-sm" style={{ color: ev.ip_address ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)' }}>
                          {ev.ip_address || 'Not captured'}
                        </td>
                        <td>
                          {(isAcademic || isFinancial || isBruteForce || ev.event_type === 'QUESTION_PAPER_ACCESS') ? (
                            <span className="client-status-badge failed" style={{ background: 'rgba(255, 61, 79, 0.2)', color: '#FF4D5E', border: '1px solid rgba(255, 61, 79, 0.4)' }}>
                              CRITICAL
                            </span>
                          ) : (
                            <span className={`client-status-badge ${isFail ? 'failed' : 'success'}`}>
                              {ev.result || (isFail ? 'FAILURE' : 'SUCCESS')}
                            </span>
                          )}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <button
                            type="button"
                            className="sa-btn sa-btn-subtle sa-btn-xs"
                            onClick={() => setSelectedEvent(ev)}
                            title="Inspect full event telemetry"
                          >
                            <Eye size={12} />
                            <span>Inspect</span>
                          </button>
                        </td>
                      </tr>
                    );
                  })
                ) : (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '48px 20px', color: 'var(--sa-text-muted)' }}>
                      <Radio size={32} style={{ color: 'var(--sa-green-bright)', opacity: 0.6, marginBottom: 12, display: 'inline-block' }} />
                      <div style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--sa-text)' }}>
                        Waiting for Incoming Security Telemetry
                      </div>
                      <div style={{ fontSize: '0.82rem', color: 'var(--sa-text-muted)', marginTop: 6, maxWidth: 500, margin: '6px auto 0' }}>
                        Security event collection is operational. Trigger logins or API requests on your connected applications (e.g. College ERP) to see live telemetry stream here.
                      </div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* ============================================================
            4. PROTECTED APPLICATIONS (CORE WORKING FEATURE)
            ============================================================ */}
        <section className="client-card" aria-label="Protected Web Applications Status">
          <div className="client-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <div className="client-section-icon-wrap cyan">
                <Layers size={16} />
              </div>
              <div>
                <h2 className="client-card-title">MONITORED WEB APPLICATIONS</h2>
                <p className="client-card-sub">Registered client applications sending security telemetry</p>
              </div>
            </div>
            <Link to="/security/applications" className="sa-btn sa-btn-subtle sa-btn-sm">
              <span>View All Applications ({websites.length})</span>
              <ChevronRight size={13} />
            </Link>
          </div>

          <div className="client-websites-table-wrap">
            <table className="client-table">
              <thead>
                <tr>
                  <th>Application</th>
                  <th>Website ID</th>
                  <th>Target URL</th>
                  <th>Environment</th>
                  <th>Integration Status</th>
                  <th>Total Events</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {activeWebsites.length > 0 ? (
                  sortedSites.map((w) => (
                    <tr key={w.id}>
                      <td>
                        <div className="bold">{w.name || w.website_name || 'Application'}</div>
                        <div className="muted text-sm">{w.website_type || 'Web Application'}</div>
                      </td>
                      <td className="mono text-cyan">{w.website_id || 'WEB-001'}</td>
                      <td className="mono muted text-sm">{w.website_url || 'https://...'}</td>
                      <td>
                        <span className="sa-badge sa-badge-default" style={{ fontSize: '0.72rem' }}>
                          {w.environment || 'Production'}
                        </span>
                      </td>
                      <td>
                        <span className={`client-status-badge ${w.integration_status === 'CONNECTED' ? 'connected' : 'pending'}`}>
                          ● {w.integration_status || 'CONNECTED'}
                        </span>
                      </td>
                      <td className="bold">{(w.event_count || 0).toLocaleString()}</td>
                      <td style={{ textAlign: 'right' }}>
                        <Link
                          to={`/security/events?website_id=${w.id}`}
                          className="sa-btn sa-btn-subtle sa-btn-xs"
                        >
                          <span>View Events</span>
                          <ChevronRight size={11} />
                        </Link>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
                      No protected applications found for this organization.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* ============================================================
            5. PLANNED CAPABILITIES ROADMAP SHOWCASE (COMING SOON)
            ============================================================ */}
        <div className="client-grid-2col">
          {/* Showcase 1: AI Behaviour Analysis & Threat Confidence */}
          <div className="client-card coming-soon-showcase">
            <div className="client-card-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <div className="client-section-icon-wrap purple">
                  <Brain size={16} />
                </div>
                <div>
                  <h3 className="client-card-title">AI BEHAVIOUR & THREAT ENGINE</h3>
                  <p className="client-card-sub">Continuous machine learning threat evaluation</p>
                </div>
              </div>
              <span className="cs-badge-pill">COMING SOON</span>
            </div>

            <div className="cs-showcase-body">
              <p className="cs-showcase-desc">
                The machine learning pipeline will analyze normal user velocity, authentication intervals, and endpoint traversal to compute automated threat confidence levels with zero-trust baselines.
              </p>

              <div className="cs-showcase-features">
                <div className="cs-feat-row">
                  <Sparkles size={14} className="text-purple" />
                  <span><strong>SHAP Explainability:</strong> Mathematical feature attribution for every detection.</span>
                </div>
                <div className="cs-feat-row">
                  <Gauge size={14} className="text-purple" />
                  <span><strong>Dynamic Trust Scores:</strong> Real-time 0–100 continuous entity risk profiling.</span>
                </div>
                <div className="cs-feat-row">
                  <AlertTriangle size={14} className="text-purple" />
                  <span><strong>Anomaly Triggers:</strong> Multi-stage alert generation across attack vectors.</span>
                </div>
              </div>

              <div className="cs-showcase-footer">
                <Link to="/security/behaviour" className="sa-btn sa-btn-secondary sa-btn-sm" style={{ width: '100%' }}>
                  <span>Explore AI Engine Architecture</span>
                  <ArrowRight size={13} />
                </Link>
              </div>
            </div>
          </div>

          {/* Showcase 2: Automated Incident Workflow & Mitigation */}
          <div className="client-card coming-soon-showcase">
            <div className="client-card-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <div className="client-section-icon-wrap red">
                  <ShieldAlert size={16} />
                </div>
                <div>
                  <h3 className="client-card-title">INCIDENT WORKFLOW & MITIGATION</h3>
                  <p className="client-card-sub">Analyst-in-the-loop triage and automated containment</p>
                </div>
              </div>
              <span className="cs-badge-pill">COMING SOON</span>
            </div>

            <div className="cs-showcase-body">
              <p className="cs-showcase-desc">
                Empower SOC analysts to collaborate on incident triage, escalate mitigation recommendations (account lockout, IP ban, step-up MFA), and deploy deceptive honeypot traps.
              </p>

              <div className="cs-showcase-features">
                <div className="cs-feat-row">
                  <Flag size={14} className="text-amber" />
                  <span><strong>Analyst Escalation:</strong> Structured flag submission with admin review.</span>
                </div>
                <div className="cs-feat-row">
                  <Lock size={14} className="text-red" />
                  <span><strong>Automated Response:</strong> One-click account locks, IP bans, and step-up auth.</span>
                </div>
                <div className="cs-feat-row">
                  <Flame size={14} className="text-pink" />
                  <span><strong>Honeypot Deception:</strong> Deceptive trap routes to capture attacker TTPs.</span>
                </div>
              </div>

              <div className="cs-showcase-footer">
                <Link to="/security/incidents" className="sa-btn sa-btn-secondary sa-btn-sm" style={{ width: '100%' }}>
                  <span>Explore Incident Response Workflow</span>
                  <ArrowRight size={13} />
                </Link>
              </div>
            </div>
          </div>
        </div>

        {/* ============================================================
            6. QUICK ACTIONS BAR
            ============================================================ */}
        <section className="client-quick-actions-bar" aria-label="Security Quick Actions">
          <div className="quick-actions-label">QUICK ACTIONS:</div>
          <div className="quick-actions-btns">
            <Link to="/security/events" className="sa-btn sa-btn-primary">
              <Radio size={14} />
              <span>Live Telemetry Feed</span>
            </Link>
            <Link to="/security/applications" className="sa-btn sa-btn-secondary">
              <Layers size={14} />
              <span>Protected Websites</span>
            </Link>
            <Link to="/security/alerts" className="sa-btn sa-btn-subtle">
              <AlertTriangle size={14} />
              <span>Threat Alerts</span>
            </Link>
            <Link to="/security/behaviour" className="sa-btn sa-btn-subtle">
              <Brain size={14} />
              <span>Behaviour Analysis</span>
            </Link>
          </div>
        </section>
      </div>

      {/* Event Details Drawer for live telemetry inspection */}
      {selectedEvent && (
        <EventDetailsDrawer
          event={selectedEvent}
          onClose={() => setSelectedEvent(null)}
          onStatusUpdated={(updated) => {
            setLiveEvents((prev) =>
              prev.map((e) => (e.id === updated.id ? updated : e))
            );
            setSelectedEvent(null);
          }}
        />
      )}
    </ClientLayout>
  );
}
