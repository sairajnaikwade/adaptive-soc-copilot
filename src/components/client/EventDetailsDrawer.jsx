import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  X,
  Shield,
  ShieldAlert,
  AlertTriangle,
  Clock,
  Globe,
  User,
  Activity,
  Terminal,
  FileText,
  Flag,
  CheckCircle2,
  Lock,
  ArrowRight,
  Info,
  Layers,
  ExternalLink,
} from 'lucide-react';
import { getSessionUser } from '../../services/authApi';
import { updateEventStatus, submitAnalystFlag } from '../../services/securityApi';

export default function EventDetailsDrawer({
  event,
  onClose,
  onStatusUpdated,
}) {
  const navigate = useNavigate();
  const [updating, setUpdating] = useState(false);
  const [showFlagModal, setShowFlagModal] = useState(false);
  const [flagReason, setFlagReason] = useState('');
  const [flagRecommendation, setFlagRecommendation] = useState('LOCK_ACCOUNT');
  const [flagEvidence, setFlagEvidence] = useState('');
  const [error, setError] = useState(null);

  if (!event) return null;

  const user = getSessionUser() || { role: 'ANALYST', name: 'User' };
  const isAnalyst = user.role === 'ANALYST';
  const isAdmin = user.role === 'ADMIN';

  const metadata = typeof event.metadata === 'string'
    ? JSON.parse(event.metadata || '{}')
    : (event.metadata || {});

  const reason = metadata.reason || event.reason || (event.result === 'FAILURE' ? 'INVALID_CREDENTIALS' : null);

  async function handleQuickStatusChange(newStatus, comment = null) {
    setUpdating(true);
    setError(null);
    try {
      const { ok, data } = await updateEventStatus(event.id || event.event_id, newStatus, comment);
      if (ok && data.success) {
        if (onStatusUpdated) onStatusUpdated({ ...event, status: newStatus, flag_reason: comment || event.flag_reason });
        setShowFlagModal(false);
      } else {
        setError(data?.error || 'Failed to update event status.');
      }
    } catch {
      setError('Network error while updating status.');
    } finally {
      setUpdating(false);
    }
  }

  async function handleStructuredFlagSubmit() {
    if (!flagReason.trim()) {
      setError('Please provide a reason for flagging this event.');
      return;
    }
    setUpdating(true);
    setError(null);
    try {
      const { ok, data } = await submitAnalystFlag({
        eventId: event.id || event.event_id,
        reason: flagReason,
        recommendation: flagRecommendation,
        evidence: flagEvidence,
      });

      if (ok && data?.success) {
        if (onStatusUpdated) {
          onStatusUpdated({
            ...event,
            status: 'FLAGGED',
            flag_reason: flagReason,
            flag_recommendation: flagRecommendation,
          });
        }
        setShowFlagModal(false);
      } else {
        setError(data?.error || 'Failed to submit analyst flag.');
      }
    } catch {
      setError('Network error while submitting flag.');
    } finally {
      setUpdating(false);
    }
  }

  function handleOpenInvestigation() {
    if (onClose) onClose();
    navigate(`/security/investigate/${encodeURIComponent(event.id || event.event_id)}`);
  }

  function formatTime(t) {
    if (!t) return '--';
    const d = new Date(t);
    return isNaN(d.getTime()) ? t : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
  }

  return (
    <>
      <div className="sec-drawer-backdrop" onClick={onClose} aria-hidden="true">
        <div className="sec-drawer" onClick={(e) => e.stopPropagation()}>
          {/* Header */}
          <div className="sec-drawer-header">
            <div className="sec-drawer-header-left">
              <div className="sec-drawer-title-row">
                <span className={`sec-event-badge ${
                  event.event_type === 'LOGIN_FAILURE' ? 'type-login-failure' :
                  event.event_type === 'LOGIN_SUCCESS' ? 'type-login-success' : 'type-generic'
                }`}>
                  {event.event_type}
                </span>
                <span className={`sec-severity-badge sev-${(event.severity || 'low').toLowerCase()}`}>
                  {event.severity || 'LOW'}
                </span>
                <span className={`sec-status-badge st-${(event.status || 'new').toLowerCase()}`}>
                  {event.status || 'NEW'}
                </span>
              </div>
              <h2 className="sec-drawer-title">Event Forensic Details</h2>
              <span className="sec-prop-value mono" style={{ fontSize: '0.78rem', color: 'var(--sa-text-muted)' }}>
                ID: {event.event_id || event.id}
              </span>
            </div>
            <button className="sec-drawer-close" onClick={onClose} title="Close drawer">
              <X size={18} />
            </button>
          </div>

          {/* Body */}
          <div className="sec-drawer-body">
            {error && (
              <div className="sa-alert sa-alert-error" style={{ marginBottom: 12 }}>
                <AlertTriangle size={15} />
                <span>{error}</span>
              </div>
            )}

            {/* Failure Reason Callout if Applicable */}
            {reason && (
              <div className="sec-detail-box box-danger">
                <div className="sec-detail-box-title" style={{ color: '#FF6B7A' }}>
                  <ShieldAlert size={14} />
                  <span>Security Anomaly / Failure Reason</span>
                </div>
                <div style={{ fontSize: '1rem', fontWeight: 700, color: '#FFD2D7', fontFamily: 'var(--sa-font-mono)' }}>
                  {reason}
                </div>
                {event.event_type === 'LOGIN_FAILURE' && (
                  <div style={{ fontSize: '0.78rem', color: 'var(--sa-text-sub)', marginTop: 6 }}>
                    A failed authentication event was ingested from the client application. Credentials were not exposed.
                  </div>
                )}
              </div>
            )}

            {/* Analyst Flag Details if Present */}
            {(event.flag_reason || event.status === 'FLAGGED') && (
              <div className="sec-detail-box" style={{ borderColor: 'rgba(255, 176, 32, 0.4)', background: 'rgba(255, 176, 32, 0.06)' }}>
                <div className="sec-detail-box-title" style={{ color: '#FFB020' }}>
                  <Flag size={14} />
                  <span>Analyst Flag & Triage Note</span>
                </div>
                <div style={{ fontSize: '0.88rem', color: 'var(--sa-text)', fontStyle: 'italic', marginBottom: 6 }}>
                  "{event.flag_reason || 'Flagged for security review.'}"
                </div>
                {event.flag_recommendation && (
                  <div style={{ fontSize: '0.8rem', color: '#FFD700', marginBottom: 6 }}>
                    Recommendation: <strong>{event.flag_recommendation}</strong>
                  </div>
                )}
                <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)' }}>
                  Flagged by: <strong style={{ color: 'var(--sa-text)' }}>{event.flagged_by_name || 'SOC Analyst'}</strong>
                  {event.flagged_at && ` on ${formatTime(event.flagged_at)}`}
                </div>
              </div>
            )}

            {/* Core Identification */}
            <div className="sec-detail-box">
              <div className="sec-detail-box-title">
                <Layers size={14} />
                <span>Application & Target Context</span>
              </div>
              <div className="sec-grid-props">
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Application Name</span>
                  <span className="sec-prop-value">{event.website_name || 'Protected App'}</span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Website ID</span>
                  <span className="sec-prop-value mono" style={{ color: 'var(--sa-green-bright)' }}>
                    {event.website_id}
                  </span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Endpoint URL</span>
                  <span className="sec-prop-value mono">{event.endpoint || '/api/auth/login'}</span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">HTTP Method</span>
                  <span className="sec-prop-value">
                    <span className="sec-method-badge">{event.method || 'POST'}</span>
                  </span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Result</span>
                  <span className="sec-prop-value">
                    <span className={`sec-result-badge ${event.result === 'FAILURE' ? 'res-failure' : 'res-success'}`}>
                      {event.result}
                    </span>
                  </span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Resource Type</span>
                  <span className="sec-prop-value">{event.resource_type || 'AUTHENTICATION'}</span>
                </div>
              </div>
            </div>

            {/* Identity & Network Origin */}
            <div className="sec-detail-box">
              <div className="sec-detail-box-title">
                <User size={14} />
                <span>Identity & Origin Telemetry</span>
              </div>
              <div className="sec-grid-props">
                <div className="sec-prop-item">
                  <span className="sec-prop-label">User Identifier</span>
                  <span className="sec-prop-value mono">{event.user_id || '--'}</span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Claimed Role</span>
                  <span className="sec-prop-value">{event.role || '--'}</span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Source IP Address</span>
                  <span className="sec-prop-value mono">{event.ip_address || '--'}</span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Event Timestamp</span>
                  <span className="sec-prop-value">{formatTime(event.timestamp)}</span>
                </div>
              </div>
              {event.user_agent && (
                <div className="sec-prop-item" style={{ marginTop: 12 }}>
                  <span className="sec-prop-label">User Agent</span>
                  <span className="sec-prop-value mono" style={{ fontSize: '0.76rem', color: 'var(--sa-text-sub)' }}>
                    {event.user_agent}
                  </span>
                </div>
              )}
            </div>

            {/* Sanitized Raw JSON Inspector */}
            <div className="sec-detail-box">
              <div className="sec-detail-box-title">
                <Terminal size={14} />
                <span>Sanitized Ingestion Telemetry</span>
              </div>
              <pre className="sec-json-viewer">
                {JSON.stringify(
                  {
                    event_id: event.event_id,
                    website_id: event.website_id,
                    event_type: event.event_type,
                    timestamp: event.timestamp,
                    user_id: event.user_id,
                    role: event.role,
                    resource_type: event.resource_type,
                    endpoint: event.endpoint,
                    method: event.method,
                    result: event.result,
                    severity: event.severity,
                    status: event.status,
                    ip_address: event.ip_address,
                    metadata: metadata,
                  },
                  null,
                  2
                )}
              </pre>
            </div>
          </div>

          {/* Footer / Analyst & Admin Actions */}
          <div className="sec-drawer-footer">
            <div className="sec-analyst-notice">
              <Info size={14} />
              <span>
                {isAnalyst
                  ? 'Analyst Mode: Triage, investigate & flag for Admin action.'
                  : 'Admin Mode: Review telemetry & execute mitigation actions.'}
              </span>
            </div>

            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              {/* Deep Investigation Page Link */}
              <button
                className="sa-btn sa-btn-subtle"
                onClick={handleOpenInvestigation}
                title="Open full incident investigation page"
              >
                <Activity size={14} />
                <span>Full Investigation</span>
                <ExternalLink size={12} style={{ marginLeft: 2 }} />
              </button>

              {/* Analyst: Flag for Review */}
              {event.status !== 'FLAGGED' && (
                <button
                  className="sa-btn"
                  style={{ background: 'rgba(255, 176, 32, 0.16)', color: '#FFB020', borderColor: 'rgba(255, 176, 32, 0.4)' }}
                  onClick={() => setShowFlagModal(true)}
                  disabled={updating}
                >
                  <Flag size={14} />
                  <span>Flag Event</span>
                </button>
              )}

              {/* Admin: Mark Resolved */}
              {isAdmin && event.status !== 'RESOLVED' && (
                <button
                  className="sa-btn sa-btn-primary"
                  onClick={() => handleQuickStatusChange('RESOLVED')}
                  disabled={updating}
                >
                  <CheckCircle2 size={14} />
                  <span>Mark Resolved</span>
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Flagging Reason Dialog Modal */}
      {showFlagModal && (
        <div className="sec-modal-backdrop" onClick={() => setShowFlagModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <h3 className="sec-modal-title">Flag Event for Admin Review</h3>
              <button className="sec-drawer-close" onClick={() => setShowFlagModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div>
                <label className="sec-prop-label" style={{ display: 'block', marginBottom: 6 }}>
                  Recommended Action for Admin:
                </label>
                <select
                  className="sa-input"
                  style={{ width: '100%' }}
                  value={flagRecommendation}
                  onChange={(e) => setFlagRecommendation(e.target.value)}
                >
                  <option value="LOCK_ACCOUNT">🔒 Lock User Account (Temporary 30m)</option>
                  <option value="BLOCK_IP">🚫 Block Source IP Address</option>
                  <option value="RESTRICT_ACCESS">⚠️ Restrict Access / Enforce Step-up MFA</option>
                  <option value="HONEYPOT_REDIRECT">🍯 Redirect Session to Honeypot Trap</option>
                  <option value="CONTINUE_MONITORING">👁️ Continue Elevated Monitoring</option>
                </select>
              </div>

              <div>
                <label className="sec-prop-label" style={{ display: 'block', marginBottom: 6 }}>
                  Analyst Triage Findings / Reason: *
                </label>
                <textarea
                  className="sec-textarea"
                  placeholder="e.g., Multiple failed authentication attempts with rotating credentials from anomalous ASN."
                  value={flagReason}
                  onChange={(e) => setFlagReason(e.target.value)}
                  rows={3}
                  autoFocus
                />
              </div>

              <div>
                <label className="sec-prop-label" style={{ display: 'block', marginBottom: 6 }}>
                  Supporting Forensic Evidence (Optional):
                </label>
                <textarea
                  className="sec-textarea"
                  placeholder="e.g., IP geo-located outside normal user operational baseline; user agent mismatch."
                  value={flagEvidence}
                  onChange={(e) => setFlagEvidence(e.target.value)}
                  rows={2}
                />
              </div>
            </div>
            <div className="sec-modal-footer">
              <button
                className="sa-btn sa-btn-subtle"
                onClick={() => setShowFlagModal(false)}
                disabled={updating}
              >
                Cancel
              </button>
              <button
                className="sa-btn sa-btn-primary"
                onClick={handleStructuredFlagSubmit}
                disabled={updating || !flagReason.trim()}
              >
                <Flag size={14} />
                <span>{updating ? 'Submitting Flag…' : 'Submit Flag to Admin'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
