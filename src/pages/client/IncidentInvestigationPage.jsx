import React, { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import {
  Shield, ShieldAlert, AlertTriangle, Activity, Clock, Globe, User, Terminal,
  FileText, Flag, CheckCircle2, Lock, ArrowLeft, Info, Layers, Eye, Flame,
  Send, X, ChevronRight, Gauge, Brain, Sparkles, GitCommit, Ban, ShieldOff,
  UserCheck, CornerDownRight, Check,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import { getSessionUser } from '../../services/authApi';
import {
  fetchIncidentById,
  fetchSecurityEventById,
  fetchEventTimeline,
  fetchInvestigationNotes,
  addInvestigationNote,
  updateIncident,
  updateEventStatus,
  submitAnalystFlag,
  blockEntity,
} from '../../services/securityApi';
import { subscribeToRealtimeEvent } from '../../services/realtimeClient';

function formatTime(t) {
  if (!t) return '--';
  const d = new Date(t);
  return isNaN(d.getTime()) ? String(t) : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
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

const STATUS_CONFIG = {
  OPEN: { bg: 'rgba(255, 61, 79, 0.15)', color: '#FF3D4F', label: 'OPEN' },
  INVESTIGATING: { bg: 'rgba(22, 184, 255, 0.15)', color: '#16B8FF', label: 'INVESTIGATING' },
  CONTAINED: { bg: 'rgba(255, 176, 32, 0.15)', color: '#FFB020', label: 'CONTAINED' },
  RESOLVED: { bg: 'rgba(0, 230, 118, 0.15)', color: '#00FF88', label: 'RESOLVED' },
  FALSE_POSITIVE: { bg: 'rgba(160, 181, 170, 0.15)', color: '#A0B5AA', label: 'FALSE POSITIVE' },
};

export default function IncidentInvestigationPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const user = getSessionUser() || { name: 'User', role: 'ANALYST' };
  const isAdmin = user.role === 'ADMIN';
  const isAnalyst = user.role === 'ANALYST';

  const [incident, setIncident] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [flags, setFlags] = useState([]);
  const [notes, setNotes] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [noteText, setNoteText] = useState('');
  const [submittingNote, setSubmittingNote] = useState(false);
  const [showBlockIpModal, setShowBlockIpModal] = useState(false);
  const [blockReason, setBlockReason] = useState('');
  const [blockDuration, setBlockDuration] = useState('24');
  const [ipBlocking, setIpBlocking] = useState(false);
  const [actionMsg, setActionMsg] = useState(null);
  const [statusUpdating, setStatusUpdating] = useState(false);
  const [resolutionNotes, setResolutionNotes] = useState('');
  const [showResolveModal, setShowResolveModal] = useState(false);

  // Load incident details, associated timeline, flags, and notes
  const loadIncidentData = useCallback(async () => {
    if (!id) {
      setError('No incident identifier provided.');
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);

    try {
      // 1. Try fetching full incident record
      const incRes = await fetchIncidentById(id);
      if (incRes.ok && incRes.data?.success && incRes.data.incident) {
        setIncident(incRes.data.incident);
        setTimeline(incRes.data.events || []);
        setFlags(incRes.data.flags || []);
        setNotes(incRes.data.notes || []);
        setLoading(false);
        return;
      }

      // 2. Fallback: query as single security event
      const [evRes, tlRes, notesRes] = await Promise.all([
        fetchSecurityEventById(id),
        fetchEventTimeline(id),
        fetchInvestigationNotes(id),
      ]);

      if (evRes.ok && evRes.data?.success && evRes.data.event) {
        const ev = evRes.data.event;
        setIncident({
          id: ev.id,
          incident_id: `INC-${String(ev.event_id || ev.id).slice(-4).toUpperCase()}`,
          title: `Security Anomaly Case — ${ev.user_id || ev.ip_address || 'Entity'}`,
          description: ev.metadata?.reason || `Forensic investigation case for ${ev.event_type}.`,
          severity: ev.severity || 'HIGH',
          status: ev.status === 'RESOLVED' ? 'RESOLVED' : (ev.status === 'FLAGGED' ? 'INVESTIGATING' : 'OPEN'),
          risk_score: ev.risk_score || 75,
          threat_confidence: ev.threat_confidence || 80,
          target_user: ev.user_id,
          source_ip: ev.ip_address,
          website_id: ev.website_id,
          website_name: ev.website_name || 'Protected App',
          created_at: ev.timestamp,
          updated_at: ev.timestamp,
        });
        setTimeline(tlRes.ok && tlRes.data?.success ? tlRes.data.timeline || [] : [ev]);
        setNotes(notesRes.ok && notesRes.data?.success ? notesRes.data.notes || [] : []);
      } else {
        setError(incRes.data?.error || evRes.data?.error || 'The requested incident record could not be located.');
      }
    } catch {
      setError('Network error loading incident investigation data.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadIncidentData();
  }, [loadIncidentData]);

  // Real-time updates
  useEffect(() => {
    const unsub = subscribeToRealtimeEvent('SECURITY_EVENT', () => {
      loadIncidentData();
    });
    return unsub;
  }, [loadIncidentData]);

  async function handleAddNote() {
    if (!noteText.trim()) return;
    setSubmittingNote(true);
    try {
      const res = await addInvestigationNote(incident?.id || id, noteText.trim());
      if (res.ok && res.data?.success) {
        setNotes((prev) => [...prev, { ...res.data.note, author_name: user.name, author_role: user.role }]);
        setNoteText('');
        setActionMsg({ type: 'success', text: 'Investigation note added.' });
      } else {
        setActionMsg({ type: 'error', text: res.data?.error || 'Failed to add note.' });
      }
    } catch {
      setActionMsg({ type: 'error', text: 'Network error adding note.' });
    } finally {
      setSubmittingNote(false);
    }
  }

  async function handleStatusUpdate(newStatus) {
    setStatusUpdating(true);
    setActionMsg(null);
    try {
      const res = await updateIncident(incident?.id || id, {
        status: newStatus,
        resolution_notes: resolutionNotes.trim() || undefined,
        admin_decision: newStatus === 'RESOLVED' ? 'ADMIN_RESOLVED' : (newStatus === 'CONTAINED' ? 'ADMIN_CONTAINED' : undefined),
      });

      if (res.ok && res.data?.success) {
        setIncident((prev) => ({ ...prev, ...res.data.incident, status: newStatus }));
        setShowResolveModal(false);
        setActionMsg({ type: 'success', text: `Incident status transitioned to ${newStatus}.` });
      } else {
        setActionMsg({ type: 'error', text: res.data?.error || 'Failed to update status.' });
      }
    } catch {
      setActionMsg({ type: 'error', text: 'Network error updating incident.' });
    } finally {
      setStatusUpdating(false);
    }
  }

  async function handleBlockIpSubmit() {
    if (!incident?.source_ip) return;
    if (!blockReason.trim()) {
      setActionMsg({ type: 'error', text: 'Please provide a justification for blocking this IP.' });
      return;
    }
    setIpBlocking(true);
    try {
      const isPerm = blockDuration === 'PERMANENT';
      const res = await blockEntity({
        target_type: 'IP',
        target_value: incident.source_ip,
        website_id: incident.website_id || 'ALL',
        reason: blockReason.trim(),
        incident_ref: incident.incident_id || incident.id,
        duration_hours: isPerm ? null : Number(blockDuration),
        is_permanent: isPerm,
      });

      if (res.ok && res.data?.success) {
        setShowBlockIpModal(false);
        setBlockReason('');
        setActionMsg({ type: 'success', text: `Source IP ${incident.source_ip} restricted across tenant applications.` });
      } else {
        setActionMsg({ type: 'error', text: res.data?.error || 'Failed to execute IP restriction.' });
      }
    } catch {
      setActionMsg({ type: 'error', text: 'Network error authorizing IP block.' });
    } finally {
      setIpBlocking(false);
    }
  }

  if (loading) {
    return (
      <ClientLayout pageTitle="Incident Investigation">
        <div className="inv-loading-state" style={{ textAlign: 'center', padding: '60px 20px', color: 'var(--sa-text-muted)' }}>
          <Activity size={32} className="sa-spin" style={{ marginBottom: 12, display: 'inline-block' }} />
          <div>Loading incident case forensic records...</div>
        </div>
      </ClientLayout>
    );
  }

  if (error || !incident) {
    return (
      <ClientLayout pageTitle="Incident Investigation">
        <div className="inv-error-state" style={{ textAlign: 'center', padding: '60px 20px', color: 'var(--sa-text)' }}>
          <ShieldAlert size={40} style={{ color: '#FF3D4F', marginBottom: 12 }} />
          <h3 style={{ fontSize: '1.2rem', marginBottom: 6 }}>Incident Case Not Found</h3>
          <p style={{ color: 'var(--sa-text-muted)', maxWidth: 450, margin: '0 auto 20px' }}>
            {error || 'The requested incident investigation record could not be loaded or access is restricted.'}
          </p>
          <button className="sa-btn sa-btn-primary" onClick={() => navigate('/security/incidents')}>
            <ArrowLeft size={14} /> <span>Back to Incidents List</span>
          </button>
        </div>
      </ClientLayout>
    );
  }

  const statusBadge = STATUS_CONFIG[incident.status] || STATUS_CONFIG.OPEN;
  const primaryEvent = timeline.length > 0 ? timeline[0] : {};
  let metadata = {};
  try {
    if (typeof primaryEvent.metadata === 'string') {
      metadata = JSON.parse(primaryEvent.metadata || '{}');
    } else if (primaryEvent.metadata && typeof primaryEvent.metadata === 'object') {
      metadata = primaryEvent.metadata;
    }
  } catch {
    metadata = {};
  }

  const rawRules = metadata?.detectionRules || metadata?.threatIntelligence?.triggeredRules;
  const triggeredRules = Array.isArray(rawRules) ? rawRules : [];

  return (
    <ClientLayout pageTitle="Incident Investigation">
      <div className="inv-page">
        {/* Breadcrumb Header */}
        <div className="inv-breadcrumb">
          <Link to="/security/incidents" className="inv-back-link">
            <ArrowLeft size={14} />
            <span>All Incidents</span>
          </Link>
          <ChevronRight size={12} className="inv-bc-sep" />
          <span className="inv-bc-current">Investigation Case</span>
          <ChevronRight size={12} className="inv-bc-sep" />
          <span className="inv-bc-id" style={{ color: 'var(--sa-green-bright)', fontWeight: 700 }}>
            {incident.incident_id || incident.id}
          </span>
        </div>

        {/* Incident Case Header Card */}
        <div className="inv-header-card">
          <div className="inv-header-left">
            <div className="inv-header-badges">
              <span className={`sec-severity-badge sev-${(incident.severity || 'high').toLowerCase()}`}>
                {incident.severity || 'HIGH'}
              </span>
              <span style={{
                fontSize: '0.72rem',
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: 4,
                background: statusBadge.bg,
                color: statusBadge.color,
                border: `1px solid ${statusBadge.color}`,
              }}>
                {statusBadge.label}
              </span>
              <span style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)' }}>
                Opened {formatTime(incident.created_at)}
              </span>
            </div>
            <h1 className="inv-header-title">{incident.title}</h1>
            <div className="inv-header-meta">
              <span><User size={13} /> Target: <strong>{incident.target_user || 'Unknown'}</strong></span>
              <span><Globe size={13} /> App: <strong>{incident.website_name || incident.website_id}</strong></span>
              <span><Layers size={13} /> Source IP: <strong>{incident.source_ip || 'Not captured'}</strong></span>
              <span><Activity size={13} /> Evidence: <strong>{timeline.length} events</strong></span>
            </div>
          </div>
          <div className="inv-header-right">
            <div className="inv-trust-mini">
              <div className="inv-trust-num" style={{ color: (incident.risk_score || 75) >= 70 ? '#FF3D4F' : '#FFB020' }}>
                {incident.risk_score || 75}
              </div>
              <div className="inv-trust-label">Risk<br/>Score</div>
            </div>
            <div className="inv-confidence-mini">
              <div className="inv-confidence-num">{incident.threat_confidence || 80}%</div>
              <div className="inv-confidence-label">Threat<br/>Confidence</div>
            </div>
          </div>
        </div>

        {/* Action / Alert Message */}
        {actionMsg && (
          <div className={`inv-action-msg ${actionMsg.type}`}>
            {actionMsg.type === 'success' ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}
            <span>{actionMsg.text}</span>
            <button onClick={() => setActionMsg(null)} className="inv-msg-close"><X size={14} /></button>
          </div>
        )}

        {/* Case Narrative / Description */}
        <div className="inv-callout danger" style={{ background: 'rgba(255, 61, 79, 0.06)', borderColor: 'rgba(255, 61, 79, 0.35)', marginBottom: 20 }}>
          <ShieldAlert size={18} style={{ color: '#FF4D5E' }} />
          <div>
            <div className="inv-callout-title" style={{ color: '#FFD2D7' }}>Case Assessment & Executive Summary</div>
            <div className="inv-callout-val" style={{ color: 'var(--sa-text)', fontSize: '0.9rem', fontWeight: 500 }}>
              {incident.description}
            </div>
            {incident.resolution_notes && (
              <div style={{ marginTop: 8, padding: '8px 12px', background: 'rgba(0, 0, 0, 0.4)', borderRadius: 4, borderLeft: '3px solid #00FF88' }}>
                <strong style={{ color: '#00FF88', fontSize: '0.78rem' }}>Admin Resolution Note:</strong>
                <div style={{ color: 'var(--sa-text)', fontSize: '0.82rem', marginTop: 2 }}>{incident.resolution_notes}</div>
              </div>
            )}
          </div>
        </div>

        {/* Dual Column Layout */}
        <div className="inv-main-grid">
          {/* Left Column: Forensic Evidence Timeline & Triggered Rules */}
          <div className="inv-col-left">
            {/* Deterministic Rule Detection Box */}
            {triggeredRules.length > 0 && (
              <div className="inv-section-card" style={{ borderColor: 'rgba(255, 61, 79, 0.35)' }}>
                <div className="inv-section-title" style={{ color: '#FF4D5E' }}>
                  <Flame size={15} /> Triggered Detection Rules ({triggeredRules.length})
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  {triggeredRules.map((rule, rIdx) => (
                    <div key={rIdx} style={{ background: 'rgba(1, 5, 6, 0.7)', padding: '10px 12px', borderRadius: 6, border: '1px solid rgba(255, 61, 79, 0.2)' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                        <span style={{ fontWeight: 700, color: '#FFD2D7', fontSize: '0.86rem' }}>
                          {rule.ruleName || rule.ruleId}
                        </span>
                        <span className={`sec-severity-badge sev-${(rule.severity || 'high').toLowerCase()}`}>
                          {rule.severity || 'HIGH'}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-sub)' }}>
                        {rule.description}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Correlated Security Events (Chronological Timeline) */}
            <div className="inv-section-card">
              <div className="inv-section-title"><GitCommit size={15} /> Correlated Evidence Timeline ({timeline.length})</div>
              {timeline.length > 0 ? (
                <div className="inv-timeline">
                  {timeline.map((tl, i) => {
                    const tlTime = tl.timestamp ? new Date(tl.timestamp) : null;
                    const formattedTlTime = tlTime && !isNaN(tlTime.getTime()) ? tlTime.toLocaleTimeString() : '--';
                    const tlFail = tl.result === 'FAILURE' || (tl.event_type || '').includes('FAIL');
                    return (
                      <div key={tl.id || i} className="inv-tl-entry">
                        <div className={`inv-tl-dot ${tlFail ? 'fail' : 'success'}`} />
                        <div className="inv-tl-content">
                          <div className="inv-tl-row">
                            <span className="inv-tl-time">{formattedTlTime}</span>
                            <span className={`inv-tl-type ${tlFail ? 'fail' : 'success'}`}>{tl.event_type || 'EVENT'}</span>
                            <span className={`sec-severity-badge sev-${(tl.severity || 'low').toLowerCase()}`}>{tl.severity || 'LOW'}</span>
                          </div>
                          <div className="inv-tl-meta">
                            {tl.user_id && <span>User: {tl.user_id}</span>}
                            {tl.endpoint && <span>{tl.method || 'POST'} {tl.endpoint}</span>}
                            {tl.ip_address && <span>IP: {tl.ip_address}</span>}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="inv-empty-state">
                  <GitCommit size={20} />
                  <span>No related events recorded.</span>
                </div>
              )}
            </div>

            {/* Sanitized Telemetry View */}
            <div className="inv-section-card">
              <div className="inv-section-title"><Terminal size={15} /> Primary Event Telemetry</div>
              <pre className="inv-json-viewer">
                {JSON.stringify({
                  incident_id: incident.incident_id,
                  website_id: incident.website_id,
                  target_user: incident.target_user,
                  source_ip: incident.source_ip,
                  severity: incident.severity,
                  status: incident.status,
                  event_count: timeline.length,
                  first_seen: incident.created_at,
                  last_seen: incident.updated_at,
                  metadata: metadata,
                }, null, 2)}
              </pre>
            </div>
          </div>

          {/* Right Column: Linked Analyst Flags, Investigation Notes, and Response Actions */}
          <div className="inv-col-right">
            {/* Linked Analyst Escalation Flags */}
            <div className="inv-section-card">
              <div className="inv-section-title"><Flag size={15} /> Associated Analyst Flags ({flags.length})</div>
              {flags.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  {flags.map((fl) => (
                    <div key={fl.id} style={{ background: 'rgba(4, 15, 9, 0.8)', border: '1px solid rgba(255, 176, 32, 0.25)', borderRadius: 6, padding: '10px 12px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                        <span style={{ fontWeight: 600, color: '#FFB020', fontSize: '0.82rem' }}>
                          Flag: {fl.incident_ref || 'INC'}
                        </span>
                        <span style={{ fontSize: '0.7rem', padding: '1px 6px', borderRadius: 3, background: 'rgba(255, 176, 32, 0.15)', color: '#FFB020' }}>
                          {fl.status}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--sa-text)', fontStyle: 'italic', marginBottom: 6 }}>
                        "{fl.reason}"
                      </div>
                      <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)' }}>
                        Raised by: <strong style={{ color: 'var(--sa-text)' }}>{fl.raised_by_name || 'SOC Analyst'}</strong> · {formatRelative(fl.created_at)}
                      </div>
                      {fl.admin_notes && (
                        <div style={{ marginTop: 6, fontSize: '0.74rem', color: '#16B8FF' }}>
                          Admin Review: {fl.admin_notes}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="inv-empty-state small">
                  <Flag size={16} />
                  <span>No analyst flags linked to this case yet.</span>
                </div>
              )}
            </div>

            {/* Investigation Notes Feed */}
            <div className="inv-section-card">
              <div className="inv-section-title"><FileText size={15} /> Investigation Notes ({notes.length})</div>
              <div className="inv-notes-list">
                {notes.length > 0 ? (
                  notes.map((n, i) => (
                    <div key={n.id || i} className="inv-note-item">
                      <div className="inv-note-header">
                        <div className="inv-note-avatar">
                          {String(n.author_name || 'U').charAt(0).toUpperCase()}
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
                    <span>No investigation notes yet. Contribute findings below.</span>
                  </div>
                )}
              </div>
              <div className="inv-note-compose">
                <textarea
                  className="inv-note-textarea"
                  placeholder="Record forensic observation, containment action, or root-cause notes..."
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
                  <span>{submittingNote ? 'Posting...' : 'Add Note'}</span>
                </button>
              </div>
            </div>

            {/* Security Response & Case Management Actions */}
            <div className="inv-section-card inv-actions-card">
              <div className="inv-section-title"><Shield size={15} /> Case Management & Mitigation</div>
              <div className="inv-actions-body">
                {isAnalyst && (
                  <div>
                    <p className="inv-actions-desc">
                      As a SOC Analyst, transition this incident to active investigation or escalate findings to Client Admin.
                    </p>
                    {incident.status === 'OPEN' && (
                      <button
                        className="sa-btn sa-btn-primary"
                        style={{ width: '100%', marginBottom: 8 }}
                        onClick={() => handleStatusUpdate('INVESTIGATING')}
                        disabled={statusUpdating}
                      >
                        <Activity size={14} />
                        <span>Begin Active Investigation</span>
                      </button>
                    )}
                  </div>
                )}

                {isAdmin && (
                  <div>
                    <p className="inv-actions-desc">
                      As a Client Admin, authorize network containment or resolve this incident case.
                    </p>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {incident.source_ip && (
                        <button
                          className="sa-btn sa-btn-danger"
                          style={{ width: '100%' }}
                          onClick={() => {
                            setBlockReason(`Containment for incident ${incident.incident_id} (${incident.title})`);
                            setShowBlockIpModal(true);
                          }}
                        >
                          <Ban size={14} />
                          <span>Block Source IP ({incident.source_ip})</span>
                        </button>
                      )}

                      {incident.status !== 'RESOLVED' && (
                        <button
                          className="sa-btn sa-btn-primary"
                          style={{ width: '100%' }}
                          onClick={() => setShowResolveModal(true)}
                        >
                          <CheckCircle2 size={14} />
                          <span>Resolve Incident Case</span>
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Admin Resolve Modal */}
      {showResolveModal && (
        <div className="sec-modal-backdrop" onClick={() => !statusUpdating && setShowResolveModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div className="sec-modal-title">Resolve Security Incident</div>
              <button className="sec-modal-close" onClick={() => !statusUpdating && setShowResolveModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              <div className="sec-form-group">
                <label>Resolution Summary & Mitigation Justification</label>
                <textarea
                  className="sec-modal-textarea"
                  value={resolutionNotes}
                  onChange={(e) => setResolutionNotes(e.target.value)}
                  placeholder="Describe root cause, actions executed, and remediation verification..."
                  rows={3}
                  autoFocus
                />
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowResolveModal(false)} disabled={statusUpdating}>
                Cancel
              </button>
              <button className="sa-btn sa-btn-primary" onClick={() => handleStatusUpdate('RESOLVED')} disabled={statusUpdating}>
                <CheckCircle2 size={14} />
                <span>Confirm & Resolve Case</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Admin IP Block Modal */}
      {showBlockIpModal && (
        <div className="sec-modal-backdrop" onClick={() => !ipBlocking && setShowBlockIpModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div className="sec-modal-title">Authorize Network IP Restriction</div>
              <button className="sec-modal-close" onClick={() => !ipBlocking && setShowBlockIpModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              <div className="sec-form-group">
                <label>Target Source IP</label>
                <input className="sec-modal-input" value={incident.source_ip || ''} readOnly />
              </div>
              <div className="sec-form-group">
                <label>Restriction Duration</label>
                <select
                  className="sec-modal-select"
                  value={blockDuration}
                  onChange={(e) => setBlockDuration(e.target.value)}
                >
                  <option value="1">1 Hour</option>
                  <option value="24">24 Hours (Standard)</option>
                  <option value="168">7 Days</option>
                  <option value="PERMANENT">Permanent</option>
                </select>
              </div>
              <div className="sec-form-group">
                <label>Administrative Justification</label>
                <textarea
                  className="sec-modal-textarea"
                  value={blockReason}
                  onChange={(e) => setBlockReason(e.target.value)}
                  placeholder="Reason for restriction..."
                  rows={3}
                />
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowBlockIpModal(false)} disabled={ipBlocking}>
                Cancel
              </button>
              <button className="sa-btn sa-btn-danger" onClick={handleBlockIpSubmit} disabled={ipBlocking || !blockReason.trim()}>
                <Ban size={14} />
                <span>{ipBlocking ? 'Blocking...' : 'Confirm Block'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </ClientLayout>
  );
}
