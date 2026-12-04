import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Clock,
  Shield,
  Search,
  Filter,
  Eye,
  Flag,
  Radio,
  Layers,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import SortableTh from '../../components/common/SortableTh';
import { toggleSortState } from '../../hooks/useSortableData';
import EventDetailsDrawer from '../../components/client/EventDetailsDrawer';
import {
  fetchSecurityEvents,
  fetchSecurityStats,
  fetchProtectedWebsites,
} from '../../services/securityApi';
import { subscribeToRealtimeEvent } from '../../services/realtimeClient';

function formatRelativeTime(dateStr) {
  if (!dateStr) return '--';
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return '--';
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);

  if (diffSec < 10) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

function formatExactTime(dateStr) {
  if (!dateStr) return '--';
  const d = new Date(dateStr);
  return isNaN(d.getTime()) ? dateStr : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
}

export default function SecurityEventsPage() {
  const [searchParams] = useSearchParams();
  const initialSearch = searchParams.get('search') || '';
  const initialWebsite = searchParams.get('website') || 'ALL';
  // Remount when a new global search or website link arrives so the filters start from it
  return (
    <SecurityEventsView
      key={`${initialSearch}|${initialWebsite}`}
      initialSearch={initialSearch}
      initialWebsite={initialWebsite}
    />
  );
}

function SecurityEventsView({ initialSearch, initialWebsite }) {
  // Data states
  const [events, setEvents] = useState([]);
  const [stats, setStats] = useState(null);
  const [websites, setWebsites] = useState([]);
  const [pagination, setPagination] = useState({ page: 1, total: 0, totalPages: 1, limit: 25 });
  const [selectedEvent, setSelectedEvent] = useState(null);

  // Filter states
  const [search, setSearch] = useState(initialSearch);
  const [debouncedSearch, setDebouncedSearch] = useState(initialSearch);
  const [websiteFilter, setWebsiteFilter] = useState(initialWebsite);
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [resultFilter, setResultFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [timeRange, setTimeRange] = useState('all');
  // Server-side sort (the table is paginated, so sorting only the current page would mislead)
  const [sort, setSort] = useState({ key: 'timestamp', dir: 'desc' });
  const handleSort = (key) => setSort((prev) => toggleSortState(prev, key));

  // UI state
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [autoRefreshInterval, setAutoRefreshInterval] = useState(30);
  const [error, setError] = useState(null);

  const searchTimeoutRef = useRef(null);

  // Debounce typing so each keystroke does not fire a request (the API is rate limited)
  useEffect(() => {
    clearTimeout(searchTimeoutRef.current);
    searchTimeoutRef.current = setTimeout(() => setDebouncedSearch(search), 350);
    return () => clearTimeout(searchTimeoutRef.current);
  }, [search]);

  // Load apps once
  useEffect(() => {
    async function loadApps() {
      const { ok, data } = await fetchProtectedWebsites();
      if (ok && data.success) {
        setWebsites(data.websites || []);
      }
    }
    loadApps();
  }, []);

  // Fetch Stats
  const loadStats = useCallback(async () => {
    const { ok, data } = await fetchSecurityStats();
    if (ok && data.success) {
      setStats(data.stats);
    }
  }, []);

  // Fetch Events
  const loadEvents = useCallback(async (page = 1, isSilent = false) => {
    if (!isSilent) setLoading(true);
    setError(null);

    const params = {
      page,
      limit: 25,
      website_id: websiteFilter,
      event_type: typeFilter,
      result: resultFilter,
      severity: severityFilter,
      status: statusFilter,
      time_range: timeRange,
      sort_by: sort.key,
      order: sort.dir,
      search: debouncedSearch.trim() || undefined,
    };

    try {
      const { ok, data } = await fetchSecurityEvents(params);
      if (ok && data.success) {
        setEvents(data.events || []);
        if (data.pagination) {
          setPagination(data.pagination);
        }
      } else {
        setError(data?.error || 'Failed to load security telemetry.');
      }
    } catch {
      setError('Network error while fetching events.');
    } finally {
      if (!isSilent) setLoading(false);
      setRefreshing(false);
    }
  }, [websiteFilter, typeFilter, resultFilter, severityFilter, statusFilter, timeRange, debouncedSearch, sort]);

  // Initial and reactive load
  useEffect(() => {
    loadStats();
    loadEvents(1);
  }, [loadStats, loadEvents]);

  // Auto-refresh polling timer with visibility awareness
  useEffect(() => {
    if (!autoRefreshInterval || autoRefreshInterval <= 0) return;

    let interval = null;

    const startTimer = () => {
      if (interval) clearInterval(interval);
      interval = setInterval(() => {
        if (document.visibilityState === 'visible') {
          loadStats();
          loadEvents(pagination.page, true);
        }
      }, autoRefreshInterval * 1000);
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        loadStats();
        loadEvents(pagination.page, true);
        startTimer();
      } else if (interval) {
        clearInterval(interval);
        interval = null;
      }
    };

    startTimer();
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      if (interval) clearInterval(interval);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [autoRefreshInterval, loadStats, loadEvents, pagination.page]);

  // Real-time 24/7 Security Event Streaming
  useEffect(() => {
    const unsub = subscribeToRealtimeEvent('SECURITY_EVENT', (data) => {
      const ev = data.event || data;
      if (!ev || !ev.id) return;

      loadStats();

      // Prepend event if on page 1 with robust deduplication
      if (pagination.page === 1) {
        setEvents((prev) => {
          const isDuplicate = prev.some(
            (e) => (ev.id && e.id === ev.id) || (ev.event_id && e.event_id === ev.event_id)
          );
          if (isDuplicate) return prev;
          return [ev, ...prev].slice(0, pagination.limit || 25);
        });
      }
    });

    return unsub;
  }, [loadStats, pagination.page, pagination.limit]);

  // Manual refresh
  function handleManualRefresh() {
    setRefreshing(true);
    loadStats();
    loadEvents(pagination.page, false);
  }

  function handleResetFilters() {
    setSearch('');
    setWebsiteFilter('ALL');
    setTypeFilter('ALL');
    setResultFilter('ALL');
    setSeverityFilter('ALL');
    setStatusFilter('ALL');
    setTimeRange('all');
  }

  function handleStatusUpdated(updatedEvent) {
    setEvents((prev) =>
      prev.map((e) => (e.id === updatedEvent.id ? { ...e, ...updatedEvent } : e))
    );
    setSelectedEvent((prev) => (prev && prev.id === updatedEvent.id ? { ...prev, ...updatedEvent } : prev));
    loadStats();
  }

  return (
    <ClientLayout
      pageTitle="Security Telemetry & Events"
      onRefresh={handleManualRefresh}
      loading={loading || refreshing}
      autoRefresh={autoRefreshInterval}
      onAutoRefreshChange={setAutoRefreshInterval}
    >
      <div className="client-page sec-events-page">
        {/* ── KPI Summary Cards ────────────────────────────────── */}
        <div className="sec-kpi-grid">
        {/* Total Ingested Events */}
        <div className="sec-kpi-card">
          <div className="sec-kpi-content">
            <span className="sec-kpi-title">Ingested Events</span>
            <span className="sec-kpi-value">{stats?.totalEvents ?? '--'}</span>
            <span className="sec-kpi-sub">Total verified telemetry</span>
          </div>
          <div className="sec-kpi-icon">
            <Activity size={20} />
          </div>
        </div>

        {/* Failed Logins */}
        <div className="sec-kpi-card alert-card">
          <div className="sec-kpi-content">
            <span className="sec-kpi-title">Failed Logins</span>
            <span className="sec-kpi-value" style={{ color: '#FF3D4F' }}>
              {stats?.failedLogins ?? '--'}
            </span>
            <span className="sec-kpi-sub">Authentication anomalies</span>
          </div>
          <div className="sec-kpi-icon">
            <ShieldAlert size={20} />
          </div>
        </div>

        {/* Successful Logins */}
        <div className="sec-kpi-card">
          <div className="sec-kpi-content">
            <span className="sec-kpi-title">Successful Logins</span>
            <span className="sec-kpi-value" style={{ color: '#00FF88' }}>
              {stats?.successfulLogins ?? '--'}
            </span>
            <span className="sec-kpi-sub">Legitimate user access</span>
          </div>
          <div className="sec-kpi-icon">
            <CheckCircle2 size={20} />
          </div>
        </div>

        {/* Active Threat Alerts */}
        <div className="sec-kpi-card warning-card">
          <div className="sec-kpi-content">
            <span className="sec-kpi-title">Active Alerts</span>
            <span className="sec-kpi-value" style={{ color: '#FFB020' }}>
              {stats?.activeAlerts ?? '--'}
            </span>
            <span className="sec-kpi-sub">Unresolved high/medium risk</span>
          </div>
          <div className="sec-kpi-icon">
            <AlertTriangle size={20} />
          </div>
        </div>

        {/* Monitored Applications */}
        <div className="sec-kpi-card cyan-card">
          <div className="sec-kpi-content">
            <span className="sec-kpi-title">Protected Apps</span>
            <span className="sec-kpi-value" style={{ color: '#16B8FF' }}>
              {stats?.connectedApps ?? 0} / {stats?.totalApps ?? 0}
            </span>
            <span className="sec-kpi-sub">Active telemetry ingest</span>
          </div>
          <div className="sec-kpi-icon">
            <Layers size={20} />
          </div>
        </div>
      </div>

      {/* ── Search & Filter Controls ─────────────────────────── */}
      <div className="sec-filter-panel">
        <div className="sec-filter-row-top">
          {/* Search Box */}
          <div className="sec-search-wrap">
            <Search size={15} className="sec-search-icon" />
            <input
              type="text"
              className="sec-search-input"
              placeholder="Search Event ID, User identifier, IP address, endpoint..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          {/* Time Range Filter */}
          <div className="sec-filter-group">
            <span className="sec-filter-label">Window:</span>
            <select
              className="sec-select"
              value={timeRange}
              onChange={(e) => setTimeRange(e.target.value)}
            >
              <option value="15m">Last 15m</option>
              <option value="1h">Last 1h</option>
              <option value="today">Last 24h</option>
              <option value="7d">Last 7d</option>
              <option value="all">All Time</option>
            </select>
          </div>

          {/* Reset Filters */}
          <button className="sec-filter-reset-btn" onClick={handleResetFilters} title="Reset all filters">
            <RotateCcw size={12} />
            <span>Reset</span>
          </button>
        </div>

        {/* Filter Dropdowns Row */}
        <div className="sec-filter-row-controls">
          {/* Website Filter */}
          <div className="sec-filter-group">
            <span className="sec-filter-label">App:</span>
            <select
              className="sec-select"
              value={websiteFilter}
              onChange={(e) => setWebsiteFilter(e.target.value)}
            >
              <option value="ALL">All Websites</option>
              {websites.map((w) => (
                <option key={w.website_id} value={w.website_id}>
                  {w.website_id} ({w.name || w.website_name})
                </option>
              ))}
            </select>
          </div>

          {/* Event Type */}
          <div className="sec-filter-group">
            <span className="sec-filter-label">Type:</span>
            <select
              className="sec-select"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
            >
              <option value="ALL">All Types</option>
              <option value="LOGIN_FAILURE">LOGIN_FAILURE</option>
              <option value="LOGIN_SUCCESS">LOGIN_SUCCESS</option>
              <option value="LOGOUT">LOGOUT</option>
              <option value="SECURITY_EVENT">SECURITY_EVENT</option>
            </select>
          </div>

          {/* Result */}
          <div className="sec-filter-group">
            <span className="sec-filter-label">Result:</span>
            <select
              className="sec-select"
              value={resultFilter}
              onChange={(e) => setResultFilter(e.target.value)}
            >
              <option value="ALL">All Results</option>
              <option value="FAILURE">FAILURE</option>
              <option value="SUCCESS">SUCCESS</option>
            </select>
          </div>

          {/* Severity */}
          <div className="sec-filter-group">
            <span className="sec-filter-label">Severity:</span>
            <select
              className="sec-select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="INFO">INFO</option>
            </select>
          </div>

          {/* Status */}
          <div className="sec-filter-group">
            <span className="sec-filter-label">Status:</span>
            <select
              className="sec-select"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="ALL">All Statuses</option>
              <option value="NEW">NEW</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="FLAGGED">FLAGGED</option>
              <option value="RESOLVED">RESOLVED</option>
            </select>
          </div>
        </div>
      </div>

      {/* ── Events Table ─────────────────────────────────────── */}
      <div className="sec-table-card">
        <div className="sec-table-header-bar">
          <div className="sec-table-title-wrap">
            <h2 className="sec-table-title">Real-time Telemetry Stream</h2>
            <span className="sec-badge-count">{pagination.total} events</span>
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)' }}>
            Showing page {pagination.page} of {pagination.totalPages}
          </div>
        </div>

        {error && (
          <div className="sa-alert sa-alert-error" style={{ margin: 16 }}>
            <AlertTriangle size={15} />
            <span>{error}</span>
          </div>
        )}

        <div className="sec-table-wrap">
          <table className="sec-table">
            <thead>
              <tr>
                <SortableTh label="Timestamp" sortKey="timestamp" sort={sort} onSort={handleSort} />
                <SortableTh label="Event Type" sortKey="event_type" sort={sort} onSort={handleSort} />
                <SortableTh label="Application" sortKey="website" sort={sort} onSort={handleSort} />
                <SortableTh label="User Identifier" sortKey="user_id" sort={sort} onSort={handleSort} />
                <SortableTh label="Source IP" sortKey="ip_address" sort={sort} onSort={handleSort} />
                <SortableTh label="Endpoint & Method" sortKey="endpoint" sort={sort} onSort={handleSort} />
                <SortableTh label="Result" sortKey="result" sort={sort} onSort={handleSort} />
                <SortableTh label="Severity" sortKey="severity" sort={sort} onSort={handleSort} />
                <SortableTh label="Status" sortKey="status" sort={sort} onSort={handleSort} />
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading && events.length === 0 ? (
                <tr>
                  <td colSpan={10} style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
                    <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                    <div>Loading security events stream…</div>
                  </td>
                </tr>
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan={10} style={{ textAlign: 'center', padding: '48px 20px', color: 'var(--sa-text-sub)' }}>
                    <Shield size={32} style={{ color: 'var(--sa-text-muted)', marginBottom: 8 }} />
                    <div style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--sa-text)' }}>
                      No Security Events Found
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 4 }}>
                      Waiting for telemetry from protected web applications or try adjusting your search filters.
                    </div>
                  </td>
                </tr>
              ) : (
                events.map((evt) => {
                  const isFail = evt.result === 'FAILURE' || evt.event_type === 'LOGIN_FAILURE';
                  const isSuccess = evt.result === 'SUCCESS' || evt.event_type === 'LOGIN_SUCCESS';

                  return (
                    <tr
                      key={evt.id}
                      className={isFail ? 'highlight-failure' : ''}
                      onClick={() => setSelectedEvent(evt)}
                      style={{ cursor: 'pointer' }}
                    >
                      {/* Timestamp */}
                      <td>
                        <div style={{ fontWeight: 600, color: 'var(--sa-text)' }}>
                          {formatRelativeTime(evt.timestamp)}
                        </div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--sa-text-muted)', fontFamily: 'var(--sa-font-mono)' }}>
                          {formatExactTime(evt.timestamp)}
                        </div>
                      </td>

                      {/* Event Type */}
                      <td>
                        <span className={`sec-event-badge ${
                          evt.event_type === 'LOGIN_FAILURE' ? 'type-login-failure' :
                          evt.event_type === 'LOGIN_SUCCESS' ? 'type-login-success' :
                          evt.event_type === 'LOGOUT' ? 'type-logout' : 'type-generic'
                        }`}>
                          {evt.event_type}
                        </span>
                      </td>

                      {/* Application */}
                      <td>
                        <div className="sec-app-pill">
                          <span className="sec-app-name">{evt.website_name || 'Protected App'}</span>
                          <span className="sec-app-id">{evt.website_id}</span>
                        </div>
                      </td>

                      {/* User Identifier */}
                      <td>
                        <div
                          className="sec-user-cell"
                          title={evt.user_id || undefined}
                          style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 600, color: evt.user_id ? 'var(--sa-text)' : 'var(--sa-text-muted)' }}
                        >
                          {evt.user_id || '--'}
                        </div>
                        {evt.role && (
                          <div style={{ fontSize: '0.7rem', color: 'var(--sa-text-sub)' }}>
                            {evt.role}
                          </div>
                        )}
                      </td>

                      {/* Source IP Address */}
                      <td>
                        <span
                          className="sec-ip-tag mono"
                          style={{ color: evt.ip_address ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)' }}
                        >
                          {evt.ip_address || 'Not captured'}
                        </span>
                      </td>

                      {/* Endpoint & Method */}
                      <td>
                        <div className="sec-endpoint-tag" title={`${evt.method || 'POST'} ${evt.endpoint || '/api/auth/login'}`}>
                          <span className="sec-method-badge">{evt.method || 'POST'}</span>
                          <span className="sec-endpoint-path">{evt.endpoint || '/api/auth/login'}</span>
                        </div>
                      </td>

                      {/* Result */}
                      <td>
                        <span className={`sec-result-badge ${isFail ? 'res-failure' : 'res-success'}`}>
                          {evt.result}
                        </span>
                      </td>

                      {/* Severity */}
                      <td>
                        <span className={`sec-severity-badge sev-${(evt.severity || 'low').toLowerCase()}`}>
                          {evt.severity || 'LOW'}
                        </span>
                      </td>

                      {/* Status */}
                      <td>
                        <span className={`sec-status-badge st-${(evt.status || 'new').toLowerCase()}`}>
                          {evt.status || 'NEW'}
                        </span>
                      </td>

                      {/* Actions */}
                      <td style={{ textAlign: 'right' }}>
                        <button
                          className="sa-btn sa-btn-subtle"
                          style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedEvent(evt);
                          }}
                        >
                          <Eye size={13} />
                          <span>Details</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="sec-pagination">
          <div>
            Showing {(pagination.page - 1) * pagination.limit + (events.length > 0 ? 1 : 0)} - {Math.min(pagination.page * pagination.limit, pagination.total)} of {pagination.total} records
          </div>
          <div className="sec-page-controls">
            <button
              className="sec-page-btn"
              disabled={pagination.page <= 1 || loading}
              onClick={() => loadEvents(pagination.page - 1)}
            >
              Previous
            </button>
            <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.78rem', color: 'var(--sa-text)' }}>
              Page {pagination.page} / {pagination.totalPages}
            </span>
            <button
              className="sec-page-btn"
              disabled={pagination.page >= pagination.totalPages || loading}
              onClick={() => loadEvents(pagination.page + 1)}
            >
              Next
            </button>
          </div>
        </div>
      </div>
      </div>

      {/* Forensic Event Details Drawer */}
      <EventDetailsDrawer
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onStatusUpdated={handleStatusUpdated}
      />
    </ClientLayout>
  );
}
