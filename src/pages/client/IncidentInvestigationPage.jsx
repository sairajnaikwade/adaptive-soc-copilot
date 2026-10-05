import React, { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import {
  Shield, ShieldAlert, AlertTriangle, Activity, Clock, Globe, User, Terminal,
  FileText, Flag, CheckCircle2, Lock, ArrowLeft, Info, Layers, Eye, Flame,
  Send, X, ChevronRight, Gauge, Brain, Sparkles, GitCommit, Ban, ShieldOff,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import { getSessionUser } from '../../services/authApi';
import {
  fetchSecurityEventById,
  fetchEventTimeline,
  fetchInvestigationNotes,
  addInvestigationNote,
  updateEventStatus,
  submitAnalystFlag,
} from '../../services/securityApi';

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

// Simulated SHAP feature values (will come from ML pipeline later)
function getShapFeatures(event) {
  const type = (event.event_type || '').toUpperCase();
  const isFail = type.includes('FAIL') || event.result === 'FAILURE';
  return [
    { name: 'Failed Login Frequency', value: isFail ? 0.82 : 0.15, color: '#EF4444' },
    { name: 'Login Time Anomaly', value: isFail ? 0.68 : 0.22, color: '#F59E0B' },
    { name: 'IP Behaviour Score', value: 0.55, color: '#06B6D4' },
    { name: 'Session Pattern', value: 0.42, color: '#8B5CF6' },
    { name: 'Request Frequency', value: isFail ? 0.71 : 0.18, color: '#EC4899' },
    { name: 'Geo-Location Risk', value: 0.38, color: '#22C55E' },
  ];
}

// Simulated trust score factors
function getTrustFactors(event) {
  const isFail = event.result === 'FAILURE';
  return {
    score: isFail ? 18 : 72,
    factors: [
      { name: 'Authentication Behaviour', val: isFail ? -25 : -5 },
      { name: 'Request Pattern', val: isFail ? -18 : -3 },
      { name: 'New IP Address', val: -12 },
      { name: 'Session Behaviour', val: isFail ? -10 : -2 },
      { name: 'Historical Behaviour', val: +8 },
    ],
  };
}

export default function IncidentInvestigationPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const user = getSessionUser() || { name: 'User', role: 'ANALYST' };
  const isAdmin = user.role === 'ADMIN';
  const isAnalyst = user.role === 'ANALYST';

  const [event, setEvent] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [notes, setNotes] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [noteText, setNoteText] = useState('');
  const [submittingNote, setSubmittingNote] = useState(false);
  const [showFlagModal, setShowFlagModal] = useState(false);
  const [flagForm, setFlagForm] = useState({
    reason: '',
    recommendation: 'LOCK_ACCOUNT',
    evidence: '',
    severity: 'CRITICAL',
  });
  const [flagSubmitting, setFlagSubmitting] = useState(false);
  const [actionMsg, setActionMsg] = useState(null);
  const [statusUpdating, setStatusUpdating] = useState(false);

  const loadEventData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [evRes, tlRes, notesRes] = await Promise.all([
        fetchSecurityEventById(id),
        fetchEventTimeline(id),
        fetchInvestigationNotes(id),
      ]);
      if (evRes.ok && evRes.data.success) {
        setEvent(evRes.data.event);
      } else {
        setError(evRes.data?.error || 'Event not found.');
      }
      if (tlRes.ok && tlRes.data.success) {
        setTimeline(tlRes.data.timeline || []);
      }
      if (notesRes.ok && notesRes.data.success) {
        setNotes(notesRes.data.notes || []);
      }
    } catch (err) {
      setError('Failed to load event data.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadEventData();
  }, [loadEventData]);

  async function handleAddNote() {
    if (!noteText.trim()) return;
    setSubmittingNote(true);
    try {
      const res = await addInvestigationNote(id, noteText.trim());
      if (res.ok && res.data.success) {
        setNotes((prev) => [...prev, { ...res.data.note, author_name: user.name, author_role: user.role }]);
        setNoteText('');
      }
    } catch { /* silent */ } finally {
      setSubmittingNote(false);
    }
  }

  async function handleStatusChange(newStatus) {
    setStatusUpdating(true);
    setActionMsg(null);
    try {
      const res = await updateEventStatus(id, newStatus);
      if (res.ok && res.data.success) {
        setEvent((prev) => ({ ...prev, status: newStatus }));
        setActionMsg({ type: 'success', text: `Status updated to ${newStatus}.` });
      } else {
        setActionMsg({ type: 'error', text: res.data?.error || 'Failed to update.' });
      }
    } catch {
      setActionMsg({ type: 'error', text: 'Network error.' });
    } finally {
      setStatusUpdating(false);
    }
  }

  async function handleFlagSubmit() {
    if (!flagForm.reason.trim()) return;
    setFlagSubmitting(true);
    try {
      const res = await submitAnalystFlag({
        event_id: event.id,
        severity: flagForm.severity,
        reason: flagForm.reason,
        recommendation: flagForm.recommendation,
        evidence: flagForm.evidence,
      });
      if (res.ok && res.data.success) {
        setShowFlagModal(false);
        setEvent((prev) => ({ ...prev, status: 'FLAGGED' }));
        setActionMsg({ type: 'success', text: `Flag submitted (${res.data.flag.incident_ref}). Awaiting admin review.` });
        setFlagForm({ reason: '', recommendation: 'LOCK_ACCOUNT', evidence: '', severity: 'CRITICAL' });
      } else {
        setActionMsg({ type: 'error', text: res.data?.error || 'Flag submission failed.' });
      }
    } catch {
      setActionMsg({ type: 'error', text: 'Network error submitting flag.' });
    } finally {
      setFlagSubmitting(false);
    }
  }

  const metadata = event ? (typeof event.metadata === 'string' ? JSON.parse(event.metadata || '{}') : (event.metadata || {})) : {};
  const reason = event ? (metadata.reason || event.reason || (event.result === 'FAILURE' ? 'INVALID_CREDENTIALS' : null)) : null;
  const shapFeatures = event ? getShapFeatures(event) : [];
  const trust = event ? getTrustFactors(event) : { score: 50, factors: [] };
  const threatConfidence = event ? (event.result === 'FAILURE' ? 94 : 32) : 0;

  if (loading) {
    return (
      <ClientLayout pageTitle="Investigation">
        <div className="inv-loading-state">
          <Activity size={28} className="sa-spin" />
          <span>Loading forensic data...</span>
        </div>
      </ClientLayout>
    );
  }

  if (error || !event) {
    return (
      <ClientLayout pageTitle="Investigation">
        <div className="inv-error-state">
          <ShieldAlert size={32} />
          <h3>Event Not Found</h3>
          <p>{error || 'The requested security event could not be loaded.'}</p>
          <button className="sa-btn sa-btn-primary" onClick={() => navigate('/security/events')}>
            <ArrowLeft size={14} /> <span>Back to Events</span>
          </button>
        </div>
      </ClientLayout>
    );
  }

  return (
    <ClientLayout pageTitle="Incident Investigation">
      <div className="inv-page">
        {/* ── Breadcrumb + Back ── */}
        <div className="inv-breadcrumb">
          <Link to="/security/events" className="inv-back-link">
            <ArrowLeft size={14} />
            <span>Security Events</span>
          </Link>
          <ChevronRight size={12} className="inv-bc-sep" />
          <span className="inv-bc-current">Investigation</span>
          <ChevronRight size={12} className="inv-bc-sep" />
          <span className="inv-bc-id">{event.event_id || event.id}</span>
        </div>

        {/* ── Header Card ── */}
        <div className="inv-header-card">
          <div className="inv-header-left">
            <div className="inv-header-badges">
              <span className={`sec-event-badge ${
                event.event_type === 'LOGIN_FAILURE' ? 'type-login-failure' :
                event.event_type === 'LOGIN_SUCCESS' ? 'type-login-success' : 'type-generic'
              }`}>{event.event_type}</span>
              <span className={`sec-severity-badge sev-${(event.severity || 'low').toLowerCase()}`}>
                {event.severity || 'LOW'}
              </span>
              <span className={`sec-status-badge st-${(event.status || 'new').toLowerCase()}`}>
                {event.status || 'NEW'}
              </span>
            </div>
            <h1 className="inv-header-title">Incident Investigation</h1>
            <div className="inv-header-meta">
              <span><User size={13} /> {event.user_id || 'unknown'}</span>
              <span><Globe size={13} /> {event.website_name || event.website_id}</span>
              <span><Clock size={13} /> {formatTime(event.timestamp)}</span>
              <span><Layers size={13} /> {event.ip_address || '--'}</span>
            </div>
          </div>
          <div className="inv-header-right">
            <div className="inv-trust-mini">
              <div className="inv-trust-num">{trust.score}</div>
              <div className="inv-trust-label">Trust<br/>Score</div>
            </div>
            <div className="inv-confidence-mini">
              <div className="inv-confidence-num">{threatConfidence}%</div>
              <div className="inv-confidence-label">Threat<br/>Confidence</div>
            </div>
          </div>
        </div>

        {/* ── Action Message ── */}
        {actionMsg && (
          <div className={`inv-action-msg ${actionMsg.type}`}>
            {actionMsg.type === 'success' ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}
            <span>{actionMsg.text}</span>
            <button onClick={() => setActionMsg(null)} className="inv-msg-close"><X size={14} /></button>
          </div>
        )}

        {/* ── Failure Reason Callout ── */}
        {reason && (
          <div className="inv-callout danger">
            <ShieldAlert size={16} />
            <div>
              <div className="inv-callout-title">Security Anomaly / Failure Reason</div>
              <div className="inv-callout-val">{reason}</div>
              {event.event_type === 'LOGIN_FAILURE' && (
                <div className="inv-callout-sub">A failed authentication event was ingested from the client application.</div>
              )}
            </div>
          </div>
        )}

        {/* ── Analyst Flag Info (if flagged) ── */}
        {(event.flag_reason || event.status === 'FLAGGED') && (
          <div className="inv-callout amber">
            <Flag size={16} />
            <div>
              <div className="inv-callout-title">Analyst Flag & Triage Note</div>
              <div className="inv-callout-val">&ldquo;{event.flag_reason || 'Flagged for investigation.'}&rdquo;</div>
              <div className="inv-callout-sub">
                Flagged by: <strong>{event.flagged_by_name || 'SOC Analyst'}</strong>
                {event.flagged_at && ` on ${formatTime(event.flagged_at)}`}
              </div>
            </div>
          </div>
        )}

        {/* ── Main Grid: 2 columns ── */}
        <div className="inv-main-grid">
          {/* Left Column */}
          <div className="inv-col-left">
            {/* Event Details */}
            <div className="inv-section-card">
              <div className="inv-section-title"><Layers size={15} /> Event Details</div>
              <div className="inv-props-grid">
                <div className="inv-prop"><span className="inv-prop-label">Event Type</span><span className="inv-prop-val mono">{event.event_type}</span></div>
                <div className="inv-prop"><span className="inv-prop-label">Website</span><span className="inv-prop-val">{event.website_name || event.website_id}</span></div>
                <div className="inv-prop"><span className="inv-prop-label">User</span><span className="inv-prop-val mono">{event.user_id || '--'}</span></div>
                <div className="inv-prop"><span className="inv-prop-label">Claimed Role</span><span className="inv-prop-val">{event.role || '--'}</span></div>
                <div className="inv-prop"><span className="inv-prop-label">Endpoint</span><span className="inv-prop-val mono">{event.endpoint || '--'}</span></div>
                <div className="inv-prop"><span className="inv-prop-label">Method</span><span className="inv-prop-val"><span className="sec-method-badge">{event.method || 'POST'}</span></span></div>
                <div className="inv-prop"><span className="inv-prop-label">Result</span><span className="inv-prop-val"><span className={`sec-result-badge ${event.result === 'FAILURE' ? 'res-failure' : 'res-success'}`}>{event.result}</span></span></div>
                <div className="inv-prop"><span className="inv-prop-label">Timestamp</span><span className="inv-prop-val">{formatTime(event.timestamp)}</span></div>
                <div className="inv-prop"><span className="inv-prop-label">IP Address</span><span className="inv-prop-val mono">{event.ip_address || '--'}</span></div>
                <div className="inv-prop"><span className="inv-prop-label">Resource Type</span><span className="inv-prop-val">{event.resource_type || '--'}</span></div>
              </div>
              {event.user_agent && (
                <div className="inv-prop full-width" style={{ marginTop: 12 }}>
                  <span className="inv-prop-label">User Agent</span>
                  <span className="inv-prop-val mono" style={{ fontSize: '0.75rem', color: 'var(--sa-text-sub)' }}>{event.user_agent}</span>
                </div>
              )}
            </div>

            {/* Attack Timeline */}
            <div className="inv-section-card">
              <div className="inv-section-title"><GitCommit size={15} /> Attack Timeline</div>
              {timeline.length > 0 ? (
                <div className="inv-timeline">
                  {timeline.map((tl, i) => (
                    <div key={tl.id || i} className={`inv-tl-entry ${tl.id === event.id ? 'current' : ''}`}>
                      <div className={`inv-tl-dot ${tl.result === 'FAILURE' ? 'fail' : 'success'}`} />
                      <div className="inv-tl-content">
                        <div className="inv-tl-row">
                          <span className="inv-tl-time">{new Date(tl.timestamp).toLocaleTimeString()}</span>
                          <span className={`inv-tl-type ${tl.result === 'FAILURE' ? 'fail' : 'success'}`}>{tl.event_type}</span>
                          <span className={`inv-tl-severity sev-${(tl.severity || 'low').toLowerCase()}`}>{tl.severity}</span>
                        </div>
                        <div className="inv-tl-meta">
                          {tl.user_id && <span>User: {tl.user_id}</span>}
                          {tl.endpoint && <span>{tl.method} {tl.endpoint}</span>}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="inv-empty-state">
                  <GitCommit size={20} />
                  <span>No related events found in the ±1 hour window.</span>
                </div>
              )}
            </div>

            {/* Behaviour Analysis */}
            <div className="inv-section-card">
              <div className="inv-section-title"><Brain size={15} /> Behaviour Analysis</div>
              <div className="inv-behaviour-list">
                {event.result === 'FAILURE' ? (
                  <>
                    <div className="inv-behaviour-item danger">
                      <AlertTriangle size={14} />
                      <span>Multiple failed authentication attempts detected from the same user identity.</span>
                    </div>
                    <div className="inv-behaviour-item warning">
                      <Activity size={14} />
                      <span>Unusual login pattern detected — frequency exceeds historical baseline.</span>
                    </div>
                    <div className="inv-behaviour-item warning">
                      <Globe size={14} />
                      <span>Login attempt from unrecognized IP address and new geolocation.</span>
                    </div>
                    <div className="inv-behaviour-item info">
                      <Clock size={14} />
                      <span>Activity recorded outside normal operating hours for this user.</span>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="inv-behaviour-item success">
                      <CheckCircle2 size={14} />
                      <span>Login completed successfully from known device.</span>
                    </div>
                    <div className="inv-behaviour-item info">
                      <Activity size={14} />
                      <span>Session behaviour within normal parameters.</span>
                    </div>
                  </>
                )}
              </div>
            </div>

            {/* Sanitized Telemetry JSON */}
            <div className="inv-section-card">
              <div className="inv-section-title"><Terminal size={15} /> Sanitized Telemetry</div>
              <pre className="inv-json-viewer">
                {JSON.stringify({
                  event_id: event.event_id,
                  website_id: event.website_id,
                  event_type: event.event_type,
                  timestamp: event.timestamp,
                  user_id: event.user_id,
                  role: event.role,
                  endpoint: event.endpoint,
                  method: event.method,
                  result: event.result,
                  severity: event.severity,
                  ip_address: event.ip_address,
                  metadata: metadata,
                }, null, 2)}
              </pre>
            </div>
          </div>

          {/* Right Column */}
          <div className="inv-col-right">
            {/* Trust Score */}
            <div className="inv-section-card">
              <div className="inv-section-title"><Gauge size={15} /> Trust Score</div>
              <div className="inv-trust-body">
                <div className="inv-trust-hero">
                  <span className={`inv-trust-big ${trust.score <= 30 ? 'critical' : trust.score <= 65 ? 'elevated' : 'trusted'}`}>
                    {trust.score}
                  </span>
                  <span className="inv-trust-den">/ 100</span>
                </div>
                <div className="inv-trust-gauge-track">
                  <div
                    className={`inv-trust-gauge-fill ${trust.score <= 30 ? 'critical' : trust.score <= 65 ? 'elevated' : 'trusted'}`}
                    style={{ width: `${trust.score}%` }}
                  />
                </div>
                <div className="inv-trust-zones">
                  <span>Critical (0-30)</span>
                  <span>Elevated (31-65)</span>
                  <span>Trusted (66-100)</span>
                </div>
                <div className="inv-trust-factors">
                  {trust.factors.map((f, i) => (
                    <div key={i} className="inv-factor-row">
                      <span className="inv-factor-name">{f.name}</span>
                      <span className={`inv-factor-val ${f.val < 0 ? 'negative' : 'positive'}`}>
                        {f.val > 0 ? '+' : ''}{f.val}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Threat Confidence (SHAP) */}
            <div className="inv-section-card">
              <div className="inv-section-title"><Sparkles size={15} /> Threat Confidence (SHAP)</div>
              <div className="inv-confidence-body">
                <div className="inv-confidence-hero">
                  <span className={`inv-confidence-big ${threatConfidence >= 70 ? 'high' : threatConfidence >= 40 ? 'medium' : 'low'}`}>
                    {threatConfidence}%
                  </span>
                  <span className="inv-confidence-status">
                    {threatConfidence >= 70 ? 'HIGH CONFIDENCE' : threatConfidence >= 40 ? 'MODERATE' : 'LOW CONFIDENCE'}
                  </span>
                </div>
                <div className="inv-shap-bars">
                  {shapFeatures.map((f, i) => (
                    <div key={i} className="inv-shap-row">
                      <span className="inv-shap-name">{f.name}</span>
                      <div className="inv-shap-track">
                        <div
                          className="inv-shap-fill"
                          style={{ width: `${Math.round(f.value * 100)}%`, background: f.color }}
                        />
                      </div>
                      <span className="inv-shap-val">{(f.value * 100).toFixed(0)}%</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Investigation Notes */}
            <div className="inv-section-card">
              <div className="inv-section-title"><FileText size={15} /> Investigation Notes</div>
              <div className="inv-notes-list">
                {notes.length > 0 ? (
                  notes.map((n, i) => (
                    <div key={n.id || i} className="inv-note-item">
                      <div className="inv-note-header">
                        <div className="inv-note-avatar">
                          {(n.author_name || 'U').charAt(0).toUpperCase()}
                        </div>
                        <div>
                          <div className="inv-note-author">{n.author_name || 'User'}</div>
                          <div className="inv-note-role">{n.author_role || 'ANALYST'}</div>
                        </div>
                        <span className="inv-note-time">{formatRelative(n.created_at)}</span>
                      </div>
                      <div className="inv-note-content">{n.content}</div>
                    </div>
                  ))
                ) : (
                  <div className="inv-empty-state small">
                    <FileText size={16} />
                    <span>No investigation notes yet.</span>
                  </div>
                )}
              </div>
              <div className="inv-note-compose">
                <textarea
                  className="inv-note-textarea"
                  placeholder="Add investigation note..."
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  rows={2}
                />
                <button
                  className="sa-btn sa-btn-primary sa-btn-sm"
                  onClick={handleAddNote}
                  disabled={submittingNote || !noteText.trim()}
                >
                  <Send size={13} />
                  <span>{submittingNote ? 'Adding...' : 'Add Note'}</span>
                </button>
              </div>
            </div>

            {/* ── ACTIONS ── Role-Dependent ── */}
            <div className="inv-section-card inv-actions-card">
              <div className="inv-section-title"><Shield size={15} /> Security Response Actions</div>

              <div className="inv-role-notice">
                <Info size={14} />
                <span>
                  {isAdmin
                    ? 'Admin Mode: You are authorized to execute mitigation actions.'
                    : 'Analyst Mode: Flag incidents for Client Admin review.'}
                </span>
              </div>

              <div className="inv-actions-grid">
                {/* Investigate (both roles) */}
                {event.status === 'NEW' && (
                  <button
                    className="inv-action-btn investigate"
                    onClick={() => handleStatusChange('INVESTIGATING')}
                    disabled={statusUpdating}
                  >
                    <Eye size={16} />
                    <span>Mark Investigating</span>
                  </button>
                )}

                {/* Admin: Resolve */}
                {isAdmin && event.status !== 'RESOLVED' && (
                  <button
                    className="inv-action-btn resolve"
                    onClick={() => handleStatusChange('RESOLVED')}
                    disabled={statusUpdating}
                  >
                    <CheckCircle2 size={16} />
                    <span>Mark Resolved</span>
                  </button>
                )}

                {/* Security Response Actions */}
                <button
                  className={`inv-action-btn block ${isAnalyst ? 'disabled-action' : ''}`}
                  disabled={isAnalyst || statusUpdating}
                  title={isAnalyst ? 'Admin authorization required' : 'Block this user'}
                >
                  <Ban size={16} />
                  <span>Block User</span>
                  {isAnalyst && <span className="inv-action-lock-icon"><Lock size={10} /></span>}
                </button>

                <button
                  className={`inv-action-btn lock ${isAnalyst ? 'disabled-action' : ''}`}
                  disabled={isAnalyst || statusUpdating}
                  title={isAnalyst ? 'Admin authorization required' : 'Lock user account'}
                >
                  <Lock size={16} />
                  <span>Lock Account</span>
                  {isAnalyst && <span className="inv-action-lock-icon"><Lock size={10} /></span>}
                </button>

                <button
                  className={`inv-action-btn restrict ${isAnalyst ? 'disabled-action' : ''}`}
                  disabled={isAnalyst || statusUpdating}
                  title={isAnalyst ? 'Admin authorization required' : 'Restrict access'}
                >
                  <ShieldOff size={16} />
                  <span>Restrict Access</span>
                  {isAnalyst && <span className="inv-action-lock-icon"><Lock size={10} /></span>}
                </button>

                <button
                  className={`inv-action-btn honeypot ${isAnalyst ? 'disabled-action' : ''}`}
                  disabled={isAnalyst || statusUpdating}
                  title={isAnalyst ? 'Admin authorization required' : 'Redirect to honeypot trap'}
                >
                  <Flame size={16} />
                  <span>Redirect to Honeypot</span>
                  {isAnalyst && <span className="inv-action-lock-icon"><Lock size={10} /></span>}
                </button>

                {/* Analyst: Flag to Admin */}
                {event.status !== 'FLAGGED' && (
                  <button
                    className="inv-action-btn flag-action"
                    onClick={() => setShowFlagModal(true)}
                    disabled={statusUpdating}
                  >
                    <Flag size={16} />
                    <span>🚩 Flag to Admin</span>
                  </button>
                )}

                {event.status === 'FLAGGED' && (
                  <div className="inv-flagged-status">
                    <Flag size={14} />
                    <span>Flag submitted — Awaiting Admin decision</span>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* ── FLAG MODAL ── */}
        {showFlagModal && (
          <div className="sec-modal-backdrop" onClick={() => setShowFlagModal(false)}>
            <div className="sec-modal-card inv-flag-modal" onClick={(e) => e.stopPropagation()}>
              <div className="sec-modal-header">
                <h3 className="sec-modal-title">
                  <Flag size={16} style={{ color: '#FFB020' }} />
                  Flag Incident for Admin Review
                </h3>
                <button className="sec-drawer-close" onClick={() => setShowFlagModal(false)}>
                  <X size={16} />
                </button>
              </div>

              <div className="sec-modal-body">
                <div className="inv-flag-context">
                  <div className="inv-flag-ctx-row">
                    <span>Event:</span>
                    <span className="mono">{event.event_id || event.id}</span>
                  </div>
                  <div className="inv-flag-ctx-row">
                    <span>Type:</span>
                    <span>{event.event_type}</span>
                  </div>
                  <div className="inv-flag-ctx-row">
                    <span>User:</span>
                    <span className="mono">{event.user_id || '--'}</span>
                  </div>
                </div>

                <div className="inv-flag-field">
                  <label>Severity</label>
                  <select
                    value={flagForm.severity}
                    onChange={(e) => setFlagForm((f) => ({ ...f, severity: e.target.value }))}
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                  </select>
                </div>

                <div className="inv-flag-field">
                  <label>Reason *</label>
                  <textarea
                    placeholder="Describe why this incident requires admin attention..."
                    value={flagForm.reason}
                    onChange={(e) => setFlagForm((f) => ({ ...f, reason: e.target.value }))}
                    rows={3}
                  />
                </div>

                <div className="inv-flag-field">
                  <label>Recommended Action</label>
                  <select
                    value={flagForm.recommendation}
                    onChange={(e) => setFlagForm((f) => ({ ...f, recommendation: e.target.value }))}
                  >
                    <option value="BLOCK_USER">Block User</option>
                    <option value="LOCK_ACCOUNT">Lock Account</option>
                    <option value="RESTRICT_ACCESS">Restrict Access</option>
                    <option value="REDIRECT_HONEYPOT">Redirect to Honeypot</option>
                    <option value="CONTINUE_MONITORING">Continue Monitoring</option>
                  </select>
                </div>

                <div className="inv-flag-field">
                  <label>Evidence / Supporting Details</label>
                  <textarea
                    placeholder="Provide evidence or supporting indicators..."
                    value={flagForm.evidence}
                    onChange={(e) => setFlagForm((f) => ({ ...f, evidence: e.target.value }))}
                    rows={3}
                  />
                </div>
              </div>

              <div className="sec-modal-footer">
                <button
                  className="sa-btn sa-btn-subtle"
                  onClick={() => setShowFlagModal(false)}
                  disabled={flagSubmitting}
                >
                  Cancel
                </button>
                <button
                  className="sa-btn sa-btn-primary"
                  onClick={handleFlagSubmit}
                  disabled={flagSubmitting || !flagForm.reason.trim()}
                >
                  <Flag size={14} />
                  <span>{flagSubmitting ? 'Submitting...' : 'Submit Flag'}</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </ClientLayout>
  );
}
