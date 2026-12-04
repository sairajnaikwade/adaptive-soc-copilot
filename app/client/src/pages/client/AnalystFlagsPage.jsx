import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Flag, Shield, ShieldAlert, AlertTriangle, CheckCircle2, XCircle,
  Clock, User, Eye, ChevronRight, Info, Lock, Ban, ShieldOff, Flame,
  RefreshCw, Filter, X, Search, Calendar, Globe, Activity, Terminal,
  ExternalLink, Layers, ArrowRight, CornerDownRight, Check,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import { getSessionUser } from '../../services/authApi';
import {
  fetchAnalystFlags,
  fetchProtectedWebsites,
  reviewAnalystFlag,
  blockIpAddress,
} from '../../services/securityApi';
import { subscribeToRealtimeEvent } from '../../services/realtimeClient';

function formatTime(t) {
  if (!t) return '--';
  const d = new Date(t);
  return isNaN(d.getTime()) ? t : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
}

function formatRelative(t) {
  if (!t) return '--';
  const d = new Date(t);
  if (isNaN(d.getTime())) return '--';
  const sec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return d.toLocaleDateString();
}

const RECOMMENDATION_LABELS = {
  BLOCK_IP: { label: 'Block Source IP', icon: Ban, color: '#FF3D4F' },
  LOCK_ACCOUNT: { label: 'Lock User Account', icon: Lock, color: '#FFB020' },
  BLOCK_USER: { label: 'Block User', icon: Ban, color: '#FF4D5E' },
  RESTRICT_ACCESS: { label: 'Restrict Access / MFA', icon: ShieldOff, color: '#16B8FF' },
  REDIRECT_HONEYPOT: { label: 'Redirect to Honeypot', icon: Flame, color: '#EC4899' },
  CONTINUE_MONITORING: { label: 'Continue Monitoring', icon: Eye, color: '#00E676' },
};

const STATUS_CONFIG = {
  SUBMITTED: { bg: 'rgba(255, 176, 32, 0.14)', color: '#FFB020', label: 'SUBMITTED', border: 'rgba(255, 176, 32, 0.35)' },
  PENDING: { bg: 'rgba(255, 176, 32, 0.14)', color: '#FFB020', label: 'SUBMITTED', border: 'rgba(255, 176, 32, 0.35)' },
  UNDER_REVIEW: { bg: 'rgba(22, 184, 255, 0.14)', color: '#16B8FF', label: 'UNDER REVIEW', border: 'rgba(22, 184, 255, 0.35)' },
  ACCEPTED: { bg: 'rgba(0, 230, 118, 0.14)', color: '#00FF88', label: 'ACCEPTED', border: 'rgba(0, 230, 118, 0.35)' },
  APPROVED: { bg: 'rgba(0, 230, 118, 0.14)', color: '#00FF88', label: 'ACCEPTED', border: 'rgba(0, 230, 118, 0.35)' },
  REJECTED: { bg: 'rgba(255, 61, 79, 0.14)', color: '#FF4D5E', label: 'REJECTED', border: 'rgba(255, 61, 79, 0.35)' },
  RESOLVED: { bg: 'rgba(160, 181, 170, 0.14)', color: '#A0B5AA', label: 'RESOLVED', border: 'rgba(160, 181, 170, 0.35)' },
};

export default function AnalystFlagsPage() {
  const navigate = useNavigate();
  const user = getSessionUser() || { name: 'User', role: 'ANALYST' };
  const isAdmin = user.role === 'ADMIN';
  const isAnalyst = user.role === 'ANALYST';

  const [flags, setFlags] = useState([]);
  const [websites, setWebsites] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filters
  const [filterStatus, setFilterStatus] = useState('ALL');
  const [filterSeverity, setFilterSeverity] = useState('ALL');
  const [filterWebsite, setFilterWebsite] = useState('ALL');
  const [filterMyFlags, setFilterMyFlags] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  // Admin Review Modal
  const [reviewModalFlag, setReviewModalFlag] = useState(null);
  const [reviewStatusChoice, setReviewStatusChoice] = useState('UNDER_REVIEW');
  const [adminNotes, setAdminNotes] = useState('');
  const [executeBlockIp, setExecuteBlockIp] = useState(false);
  const [blockDurationHours, setBlockDurationHours] = useState('24');
  const [reviewing, setReviewing] = useState(false);
  const [reviewError, setReviewError] = useState(null);
  const [actionMsg, setActionMsg] = useState(null);

  // Load Apps for website dropdown
  useEffect(() => {
    async function loadWebsites() {
      try {
        const res = await fetchProtectedWebsites();
        if (res.ok && res.data.success) {
          setWebsites(res.data.websites || []);
        }
      } catch { /* silent */ }
    }
    loadWebsites();
  }, []);

  // Fetch flags from backend
  const loadFlags = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAnalystFlags({
        status: filterStatus,
        severity: filterSeverity,
        website_id: filterWebsite,
        search: searchQuery,
        my_flags: filterMyFlags,
      });

      if (res.ok && res.data.success) {
        setFlags(res.data.flags || []);
      } else {
        setError(res.data?.error || 'Failed to load analyst flags.');
      }
    } catch {
      setError('Network error while retrieving analyst flags.');
    } finally {
      setLoading(false);
    }
  }, [filterStatus, filterSeverity, filterWebsite, filterMyFlags, searchQuery]);

  useEffect(() => {
    loadFlags();
  }, [loadFlags]);

  // Real-time 24/7 SSE Stream: automatically updates when a flag is created or reviewed
  useEffect(() => {
    const unsub = subscribeToRealtimeEvent('ANALYST_FLAG', (data) => {
      const flag = data.flag || data;
      if (flag && flag.id) {
        setFlags((prev) => {
          const index = prev.findIndex((f) => f.id === flag.id || f.incident_ref === flag.incident_ref);
          if (index >= 0) {
            const updated = [...prev];
            updated[index] = { ...updated[index], ...flag };
            return updated;
          }
          return [flag, ...prev];
        });
      }
    });
    return unsub;
  }, []);

  // Open review modal with default status based on flag's current status
  function handleOpenReviewModal(flag) {
    setReviewModalFlag(flag);
    setReviewError(null);
    setAdminNotes(flag.admin_notes || '');
    setExecuteBlockIp(flag.recommendation === 'BLOCK_IP' && !!flag.ip_address);
    setBlockDurationHours('24');

    if (flag.status === 'SUBMITTED' || flag.status === 'PENDING') {
      setReviewStatusChoice('UNDER_REVIEW');
    } else if (flag.status === 'UNDER_REVIEW') {
      setReviewStatusChoice('ACCEPTED');
    } else {
      setReviewStatusChoice(flag.status || 'ACCEPTED');
    }
  }

  // Handle Admin Review & Action Execution
  async function handleAdminReviewSubmit() {
    if (!reviewModalFlag) return;
    setReviewing(true);
    setReviewError(null);

    try {
      let actionTaken = null;
      let actionResult = null;

      // If Admin selected to block IP as part of acceptance
      if (executeBlockIp && reviewModalFlag.ip_address && reviewStatusChoice === 'ACCEPTED') {
        const blockRes = await blockIpAddress({
          ip_address: reviewModalFlag.ip_address,
          reason: `Flag ${reviewModalFlag.incident_ref} accepted: ${adminNotes || reviewModalFlag.reason}`,
          duration_hours: blockDurationHours ? Number(blockDurationHours) : null,
        });

        if (blockRes.ok && blockRes.data.success) {
          actionTaken = 'IP_BLOCKED';
          actionResult = `Source IP ${reviewModalFlag.ip_address} blocked for ${blockDurationHours === '0' ? 'Permanent' : `${blockDurationHours}h`}.`;
        } else {
          setReviewError(blockRes.data?.error || 'Failed to authorize IP block.');
          setReviewing(false);
          return;
        }
      }

      const res = await reviewAnalystFlag(reviewModalFlag.id, {
        status: reviewStatusChoice,
        admin_notes: adminNotes.trim() || null,
        action_taken: actionTaken,
        action_result: actionResult,
        resolution_notes: reviewStatusChoice === 'RESOLVED' ? adminNotes.trim() : null,
      });

      if (res.ok && res.data.success) {
        setReviewModalFlag(null);
        setAdminNotes('');
        setActionMsg({
          type: 'success',
          text: `Flag ${reviewModalFlag.incident_ref} transitioned to ${reviewStatusChoice}.${actionResult ? ` ${actionResult}` : ''}`,
        });
        loadFlags();
      } else {
        setReviewError(res.data?.error || 'Failed to update flag review status.');
      }
    } catch {
      setReviewError('Network error while processing review.');
    } finally {
      setReviewing(false);
    }
  }

  // Live KPI Summary computations
  const stats = useMemo(() => {
    return {
      total: flags.length,
      submitted: flags.filter((f) => f.status === 'SUBMITTED' || f.status === 'PENDING').length,
      underReview: flags.filter((f) => f.status === 'UNDER_REVIEW').length,
      accepted: flags.filter((f) => f.status === 'ACCEPTED' || f.status === 'APPROVED' || f.status === 'ACTIONED').length,
      rejected: flags.filter((f) => f.status === 'REJECTED').length,
      resolved: flags.filter((f) => f.status === 'RESOLVED').length,
    };
  }, [flags]);

  return (
    <ClientLayout pageTitle="Analyst Flags">
      <div className="flags-page">
        {/* Header */}
        <div className="flags-header">
          <div className="flags-header-left">
            <div className="flags-header-icon-wrap">
              <Flag size={20} />
            </div>
            <div>
              <h1 className="flags-page-title">Analyst Flags & Triage Queue</h1>
              <p className="flags-page-sub">
                {isAdmin
                  ? 'Review security analyst escalations, triage incident hypotheses, and authorize mitigation actions.'
                  : 'Track your escalated security hypotheses and monitor administrative triage decisions.'}
              </p>
            </div>
          </div>
          <div className="flags-header-right">
            {stats.submitted > 0 && (
              <div className="flags-pending-badge">
                <AlertTriangle size={14} />
                <span>{stats.submitted} Awaiting Triage</span>
              </div>
            )}
            <button className="sa-btn sa-btn-subtle" onClick={loadFlags} disabled={loading} title="Reload flags queue">
              <RefreshCw size={14} className={loading ? 'sa-spin' : ''} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Action Message Banner */}
        {actionMsg && (
          <div className={`inv-action-msg ${actionMsg.type}`} style={{ marginBottom: 16 }}>
            {actionMsg.type === 'success' ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
            <span>{actionMsg.text}</span>
            <button onClick={() => setActionMsg(null)} className="inv-msg-close"><X size={14} /></button>
          </div>
        )}

        {/* Error Banner */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 16 }}>
            <AlertTriangle size={16} />
            <span>{error}</span>
            <button className="sa-btn sa-btn-subtle sa-btn-sm" onClick={loadFlags} style={{ marginLeft: 'auto' }}>
              Retry
            </button>
          </div>
        )}

        {/* ── KPI Ribbon ── */}
        <div className="client-kpi-grid" style={{ marginBottom: 20 }}>
          <div className="client-kpi-card">
            <div className="client-kpi-header">
              <span className="client-kpi-title">Total Escalations</span>
              <Flag size={16} style={{ color: 'var(--sa-green-bright)' }} />
            </div>
            <div className="client-kpi-value">{stats.total}</div>
            <div className="client-kpi-subtitle">All tenant flagged events</div>
          </div>

          <div className="client-kpi-card" style={{ borderColor: stats.submitted > 0 ? 'rgba(255, 176, 32, 0.4)' : undefined }}>
            <div className="client-kpi-header">
              <span className="client-kpi-title">Submitted (Pending)</span>
              <Clock size={16} style={{ color: '#FFB020' }} />
            </div>
            <div className="client-kpi-value" style={{ color: '#FFB020' }}>{stats.submitted}</div>
            <div className="client-kpi-subtitle">Awaiting initial review</div>
          </div>

          <div className="client-kpi-card">
            <div className="client-kpi-header">
              <span className="client-kpi-title">Under Review</span>
              <Activity size={16} style={{ color: '#16B8FF' }} />
            </div>
            <div className="client-kpi-value" style={{ color: '#16B8FF' }}>{stats.underReview}</div>
            <div className="client-kpi-subtitle">Active investigation in progress</div>
          </div>

          <div className="client-kpi-card">
            <div className="client-kpi-header">
              <span className="client-kpi-title">Accepted / Actioned</span>
              <CheckCircle2 size={16} style={{ color: '#00FF88' }} />
            </div>
            <div className="client-kpi-value" style={{ color: '#00FF88' }}>{stats.accepted}</div>
            <div className="client-kpi-subtitle">Confirmed by Administrator</div>
          </div>

          <div className="client-kpi-card">
            <div className="client-kpi-header">
              <span className="client-kpi-title">Resolved</span>
              <Shield size={16} style={{ color: '#A0B5AA' }} />
            </div>
            <div className="client-kpi-value" style={{ color: '#A0B5AA' }}>{stats.resolved}</div>
            <div className="client-kpi-subtitle">Incident closed & mitigated</div>
          </div>
        </div>

        {/* ── Search & Filter Toolbar ── */}
        <div className="sec-controls-card" style={{ marginBottom: 20 }}>
          <div className="sec-controls-top" style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
            {/* Search Box */}
            <div className="sec-search-wrap" style={{ flex: '1 1 260px' }}>
              <Search size={15} className="sec-search-icon" />
              <input
                type="text"
                className="sa-input"
                placeholder="Search by INC ID, Event ID, User, IP, Raiser..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                style={{ width: '100%', paddingLeft: 34 }}
              />
              {searchQuery && (
                <button
                  onClick={() => setSearchQuery('')}
                  style={{ position: 'absolute', right: 8, top: '50%', transform: 'translateY(-50%)', background: 'transparent', border: 'none', color: 'var(--sa-text-muted)', cursor: 'pointer' }}
                >
                  <X size={14} />
                </button>
              )}
            </div>

            {/* Severity Filter */}
            <select
              className="sa-input"
              value={filterSeverity}
              onChange={(e) => setFilterSeverity(e.target.value)}
              style={{ minWidth: 130 }}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">🔴 Critical</option>
              <option value="HIGH">🟠 High</option>
              <option value="MEDIUM">🟡 Medium</option>
              <option value="LOW">🟢 Low</option>
              <option value="INFO">ℹ️ Info</option>
            </select>

            {/* Website App Filter */}
            <select
              className="sa-input"
              value={filterWebsite}
              onChange={(e) => setFilterWebsite(e.target.value)}
              style={{ minWidth: 160 }}
            >
              <option value="ALL">All Protected Apps</option>
              {websites.map((w) => (
                <option key={w.website_id} value={w.website_id}>
                  {w.name || w.website_name || w.website_id} ({w.website_id})
                </option>
              ))}
            </select>

            {/* Analyst Mode Toggle: My Flags */}
            {isAnalyst && (
              <button
                className={`client-pill-btn ${filterMyFlags ? 'active' : ''}`}
                onClick={() => setFilterMyFlags(!filterMyFlags)}
                style={{ marginLeft: 'auto' }}
              >
                <User size={13} />
                <span>{filterMyFlags ? 'Showing My Flags Only' : 'Show Only My Flags'}</span>
              </button>
            )}
          </div>

          {/* Status Filter Pills */}
          <div className="flags-filters" style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--sa-border-sub)' }}>
            {[
              { id: 'ALL', label: 'All Lifecycle Statuses' },
              { id: 'SUBMITTED', label: 'Submitted (Pending)' },
              { id: 'UNDER_REVIEW', label: 'Under Review' },
              { id: 'ACCEPTED', label: 'Accepted' },
              { id: 'REJECTED', label: 'Rejected' },
              { id: 'RESOLVED', label: 'Resolved' },
            ].map((s) => (
              <button
                key={s.id}
                className={`client-pill-btn ${filterStatus === s.id ? 'active' : ''}`}
                onClick={() => setFilterStatus(s.id)}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>

        {/* ── Flag Cards Queue ── */}
        <div className="flags-list">
          {loading ? (
            <div className="inv-loading-state" style={{ background: 'var(--sa-panel)', padding: 40, borderRadius: 12, border: '1px solid var(--sa-border)' }}>
              <RefreshCw size={24} className="sa-spin" />
              <span>Loading analyst triage queue...</span>
            </div>
          ) : flags.length === 0 ? (
            <div className="inv-empty-state" style={{ background: 'var(--sa-panel)', padding: 48, borderRadius: 12, border: '1px solid var(--sa-border)' }}>
              <Flag size={36} style={{ color: 'var(--sa-green-bright)', opacity: 0.6 }} />
              <h3>No Analyst Flags Found</h3>
              <p style={{ color: 'var(--sa-text-sub)', maxWidth: 460 }}>
                {filterStatus !== 'ALL' || filterSeverity !== 'ALL' || searchQuery
                  ? 'No flags matched the active filter criteria. Try resetting your search or status filter.'
                  : isAdmin
                  ? 'There are currently no active analyst escalations in the queue.'
                  : 'You have not raised any incident flags yet. Use the Inspect drawer on any security event to flag anomalies.'}
              </p>
              {(filterStatus !== 'ALL' || filterSeverity !== 'ALL' || searchQuery || filterMyFlags) && (
                <button
                  className="sa-btn sa-btn-subtle"
                  style={{ marginTop: 14 }}
                  onClick={() => {
                    setFilterStatus('ALL');
                    setFilterSeverity('ALL');
                    setFilterWebsite('ALL');
                    setSearchQuery('');
                    setFilterMyFlags(false);
                  }}
                >
                  Reset All Filters
                </button>
              )}
            </div>
          ) : (
            flags.map((flag) => {
              const recInfo = RECOMMENDATION_LABELS[flag.recommendation] || RECOMMENDATION_LABELS.CONTINUE_MONITORING;
              const RecIcon = recInfo.icon;
              const statusStyle = STATUS_CONFIG[flag.status] || STATUS_CONFIG.SUBMITTED;

              return (
                <div
                  key={flag.id}
                  className={`flag-card severity-${(flag.severity || 'high').toLowerCase()}`}
                  style={{ borderLeftWidth: 4, borderLeftColor: statusStyle.color }}
                >
                  {/* Header Row */}
                  <div className="flag-card-header">
                    <div className="flag-card-header-left" style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                      <span className="flag-incident-ref" style={{ fontSize: '0.95rem', fontWeight: 800, fontFamily: 'var(--sa-font-mono)' }}>
                        {flag.incident_ref}
                      </span>
                      <span className={`sec-severity-badge sev-${(flag.severity || 'high').toLowerCase()}`}>
                        {flag.severity || 'HIGH'}
                      </span>
                      <span
                        className="flag-status-pill"
                        style={{
                          background: statusStyle.bg,
                          color: statusStyle.color,
                          border: `1px solid ${statusStyle.border}`,
                          fontWeight: 700,
                          fontSize: '0.72rem',
                          padding: '3px 8px',
                          borderRadius: 6,
                        }}
                      >
                        {statusStyle.label}
                      </span>
                      {flag.website_name && (
                        <span className="sec-app-pill" style={{ fontSize: '0.75rem' }}>
                          <Globe size={12} /> {flag.website_name}
                        </span>
                      )}
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                      <span className="flag-card-time" title={formatTime(flag.created_at)} style={{ fontSize: '0.78rem', color: 'var(--sa-text-muted)' }}>
                        <Clock size={12} style={{ display: 'inline', marginRight: 4 }} />
                        {formatRelative(flag.created_at)}
                      </span>
                    </div>
                  </div>

                  {/* Body Content */}
                  <div className="flag-card-body">
                    {/* Metadata Telemetry Grid */}
                    <div className="flag-card-meta-grid" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10, background: 'rgba(0,0,0,0.25)', padding: '10px 14px', borderRadius: 8 }}>
                      <div className="flag-meta-item">
                        <span className="flag-meta-label" style={{ fontSize: '0.7rem', color: 'var(--sa-text-muted)', display: 'block' }}>Raised By</span>
                        <span className="flag-meta-val" style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--sa-text)' }}>
                          {flag.raised_by_name || 'SOC Analyst'}
                        </span>
                      </div>

                      <div className="flag-meta-item">
                        <span className="flag-meta-label" style={{ fontSize: '0.7rem', color: 'var(--sa-text-muted)', display: 'block' }}>Target Account</span>
                        <span className="flag-meta-val mono" style={{ fontSize: '0.82rem', color: flag.target_user ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)' }}>
                          {flag.target_user || '--'}
                        </span>
                      </div>

                      <div className="flag-meta-item">
                        <span className="flag-meta-label" style={{ fontSize: '0.7rem', color: 'var(--sa-text-muted)', display: 'block' }}>Source IP Address</span>
                        <span className="flag-meta-val mono" style={{ fontSize: '0.82rem', color: flag.ip_address ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)' }}>
                          {flag.ip_address || 'Not captured'}
                        </span>
                      </div>

                      <div className="flag-meta-item">
                        <span className="flag-meta-label" style={{ fontSize: '0.7rem', color: 'var(--sa-text-muted)', display: 'block' }}>Event Context</span>
                        <span className="flag-meta-val" style={{ fontSize: '0.82rem' }}>
                          <span className={`sec-result-badge ${flag.event_result === 'FAILURE' ? 'res-failure' : 'res-success'}`} style={{ marginRight: 6 }}>
                            {flag.event_result || 'EVENT'}
                          </span>
                          {flag.event_type || 'SECURITY_EVENT'}
                        </span>
                      </div>
                    </div>

                    {/* Analyst Hypothesis / Reason */}
                    <div className="flag-reason-box" style={{ background: 'rgba(255, 176, 32, 0.05)', border: '1px solid rgba(255, 176, 32, 0.2)', padding: '10px 14px', borderRadius: 8 }}>
                      <div className="flag-reason-title" style={{ fontSize: '0.75rem', fontWeight: 700, color: '#FFB020', marginBottom: 4 }}>
                        Analyst Triage Findings:
                      </div>
                      <div className="flag-reason-text" style={{ fontSize: '0.86rem', color: 'var(--sa-text)', lineHeight: 1.45 }}>
                        {flag.reason}
                      </div>
                    </div>

                    {/* Recommended Action */}
                    <div className="flag-recommendation-row" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <span className="flag-rec-label" style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--sa-text-muted)', letterSpacing: '0.04em' }}>
                        PROPOSED MITIGATION:
                      </span>
                      <span
                        className="flag-rec-badge"
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 6,
                          fontSize: '0.78rem',
                          fontWeight: 700,
                          color: recInfo.color,
                          background: 'rgba(255,255,255,0.04)',
                          padding: '3px 9px',
                          borderRadius: 6,
                          border: '1px solid rgba(255,255,255,0.08)',
                        }}
                      >
                        <RecIcon size={14} />
                        {recInfo.label}
                      </span>
                    </div>

                    {/* Supporting Evidence */}
                    {flag.evidence && (
                      <div className="flag-evidence-box" style={{ fontSize: '0.8rem', color: 'var(--sa-text-sub)', background: 'rgba(0,0,0,0.2)', padding: '8px 12px', borderRadius: 6 }}>
                        <strong style={{ color: 'var(--sa-text)' }}>Forensic Evidence:</strong> {flag.evidence}
                      </div>
                    )}

                    {/* Admin Review & Decision Trail */}
                    {flag.reviewed_by_name && (
                      <div
                        className="flag-admin-review"
                        style={{
                          background: 'rgba(0, 230, 118, 0.05)',
                          border: '1px solid rgba(0, 230, 118, 0.2)',
                          padding: '10px 14px',
                          borderRadius: 8,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 6,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.8rem', color: '#00FF88' }}>
                          <CheckCircle2 size={15} />
                          <span>
                            Decision by <strong>{flag.reviewed_by_name}</strong> on {formatTime(flag.reviewed_at)}
                          </span>
                        </div>
                        {flag.admin_notes && (
                          <div className="flag-admin-notes" style={{ fontSize: '0.84rem', color: 'var(--sa-text)', paddingLeft: 22 }}>
                            &ldquo;{flag.admin_notes}&rdquo;
                          </div>
                        )}
                        {flag.action_taken && (
                          <div style={{ fontSize: '0.78rem', color: '#16B8FF', paddingLeft: 22, display: 'flex', alignItems: 'center', gap: 6 }}>
                            <CornerDownRight size={13} />
                            <span>Action: <strong>{flag.action_taken}</strong> {flag.action_result && `(${flag.action_result})`}</span>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Resolution Trail */}
                    {flag.resolved_by_name && (
                      <div style={{ fontSize: '0.78rem', color: 'var(--sa-text-muted)', paddingLeft: 4 }}>
                        Resolved by <strong>{flag.resolved_by_name}</strong> on {formatTime(flag.resolved_at)}
                        {flag.resolution_notes && ` — Note: "${flag.resolution_notes}"`}
                      </div>
                    )}
                  </div>

                  {/* Card Actions Footer */}
                  <div className="flag-card-actions">
                    <Link
                      to={`/security/investigate/${encodeURIComponent(flag.se_event_id || flag.event_id)}`}
                      className="sa-btn sa-btn-subtle sa-btn-sm"
                      title="Open full incident investigation workspace"
                    >
                      <Eye size={13} />
                      <span>Investigate Event</span>
                      <ExternalLink size={11} style={{ marginLeft: 3 }} />
                    </Link>

                    {/* Admin Review & Decision Action */}
                    {isAdmin && (
                      <button
                        className="sa-btn sa-btn-primary sa-btn-sm"
                        style={{ marginLeft: 'auto' }}
                        onClick={() => handleOpenReviewModal(flag)}
                      >
                        <Shield size={13} />
                        <span>{flag.status === 'RESOLVED' ? 'Review Details' : 'Review & Triage'}</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* ── Client Admin Review & Decision Modal ── */}
        {reviewModalFlag && (
          <div className="sec-modal-backdrop" onClick={() => setReviewModalFlag(null)}>
            <div className="sec-modal-card inv-flag-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 640 }}>
              <div className="sec-modal-header">
                <h3 className="sec-modal-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Shield size={18} style={{ color: 'var(--sa-green-bright)' }} />
                  <span>Admin Triage: {reviewModalFlag.incident_ref}</span>
                </h3>
                <button className="sec-drawer-close" onClick={() => setReviewModalFlag(null)}>
                  <X size={16} />
                </button>
              </div>

              <div className="sec-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                {reviewError && (
                  <div className="sa-alert sa-alert-error">
                    <AlertTriangle size={15} />
                    <span>{reviewError}</span>
                  </div>
                )}

                {/* Evidence Context Box */}
                <div className="inv-flag-context" style={{ background: 'rgba(0,0,0,0.3)', padding: 12, borderRadius: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div className="inv-flag-ctx-row">
                    <span>Analyst:</span>
                    <strong>{reviewModalFlag.raised_by_name || 'SOC Analyst'}</strong>
                  </div>
                  <div className="inv-flag-ctx-row">
                    <span>Target Context:</span>
                    <span className="mono">{reviewModalFlag.target_user || 'unknown user'} @ {reviewModalFlag.ip_address || 'No IP'}</span>
                  </div>
                  <div className="inv-flag-ctx-row">
                    <span>Hypothesis:</span>
                    <span>{reviewModalFlag.reason}</span>
                  </div>
                  <div className="inv-flag-ctx-row">
                    <span>Recommendation:</span>
                    <span style={{ color: (RECOMMENDATION_LABELS[reviewModalFlag.recommendation] || {}).color, fontWeight: 700 }}>
                      {(RECOMMENDATION_LABELS[reviewModalFlag.recommendation] || {}).label}
                    </span>
                  </div>
                </div>

                {/* Lifecycle Decision Radio Selector */}
                <div>
                  <label className="sec-prop-label" style={{ display: 'block', marginBottom: 8 }}>
                    Administrative Lifecycle Decision: *
                  </label>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: 8 }}>
                    {[
                      { id: 'UNDER_REVIEW', label: 'Under Review', color: '#16B8FF', icon: Activity },
                      { id: 'ACCEPTED', label: 'Accept Flag', color: '#00FF88', icon: CheckCircle2 },
                      { id: 'REJECTED', label: 'Reject / False +', color: '#FF3D4F', icon: XCircle },
                      { id: 'RESOLVED', label: 'Resolve & Close', color: '#A0B5AA', icon: Shield },
                    ].map((st) => {
                      const StIcon = st.icon;
                      const isSelected = reviewStatusChoice === st.id;
                      return (
                        <button
                          key={st.id}
                          type="button"
                          onClick={() => setReviewStatusChoice(st.id)}
                          style={{
                            display: 'flex',
                            flexDirection: 'column',
                            alignItems: 'center',
                            gap: 6,
                            padding: '10px 8px',
                            borderRadius: 8,
                            border: isSelected ? `2px solid ${st.color}` : '1px solid var(--sa-border)',
                            background: isSelected ? 'rgba(0, 230, 118, 0.08)' : 'rgba(255,255,255,0.02)',
                            color: isSelected ? st.color : 'var(--sa-text-muted)',
                            cursor: 'pointer',
                            transition: 'all 0.15s ease',
                          }}
                        >
                          <StIcon size={18} style={{ color: st.color }} />
                          <span style={{ fontSize: '0.78rem', fontWeight: isSelected ? 700 : 500 }}>{st.label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Optional IP Mitigation Checkbox (if Accepted and IP is available) */}
                {reviewStatusChoice === 'ACCEPTED' && reviewModalFlag.ip_address && (
                  <div style={{ background: 'rgba(255, 61, 79, 0.08)', border: '1px solid rgba(255, 61, 79, 0.25)', padding: 12, borderRadius: 8 }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 10, cursor: 'pointer', fontSize: '0.84rem', fontWeight: 700, color: '#FF99A4' }}>
                      <input
                        type="checkbox"
                        checked={executeBlockIp}
                        onChange={(e) => setExecuteBlockIp(e.target.checked)}
                      />
                      <span>🚫 Authorize immediate IP Block on {reviewModalFlag.ip_address}</span>
                    </label>

                    {executeBlockIp && (
                      <div style={{ marginTop: 10, display: 'flex', alignItems: 'center', gap: 10 }}>
                        <span style={{ fontSize: '0.75rem', color: 'var(--sa-text-sub)' }}>Block Duration:</span>
                        <select
                          className="sa-input"
                          style={{ fontSize: '0.78rem', padding: '4px 8px' }}
                          value={blockDurationHours}
                          onChange={(e) => setBlockDurationHours(e.target.value)}
                        >
                          <option value="1">1 Hour</option>
                          <option value="6">6 Hours</option>
                          <option value="24">24 Hours (1 Day)</option>
                          <option value="72">72 Hours (3 Days)</option>
                          <option value="168">7 Days</option>
                          <option value="0">Permanent</option>
                        </select>
                      </div>
                    )}
                  </div>
                )}

                {/* Admin Notes */}
                <div>
                  <label className="sec-prop-label" style={{ display: 'block', marginBottom: 6 }}>
                    Administrative Notes & Decision Rationale:
                  </label>
                  <textarea
                    className="sec-textarea"
                    placeholder="Enter justification, notes, or mitigation instructions..."
                    value={adminNotes}
                    onChange={(e) => setAdminNotes(e.target.value)}
                    rows={3}
                  />
                </div>
              </div>

              <div className="sec-modal-footer" style={{ display: 'flex', justifyContent: 'flex-end', gap: 10 }}>
                <button
                  className="sa-btn sa-btn-subtle"
                  onClick={() => setReviewModalFlag(null)}
                  disabled={reviewing}
                >
                  Cancel
                </button>
                <button
                  className="sa-btn sa-btn-primary"
                  onClick={handleAdminReviewSubmit}
                  disabled={reviewing}
                >
                  <Check size={14} />
                  <span>{reviewing ? 'Recording Decision…' : 'Save & Execute Decision'}</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </ClientLayout>
  );
}

