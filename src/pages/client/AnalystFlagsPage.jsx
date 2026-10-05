import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Flag, Shield, ShieldAlert, AlertTriangle, CheckCircle2, XCircle,
  Clock, User, Eye, ChevronRight, Info, Lock, Ban, ShieldOff, Flame,
  RefreshCw, Filter, X,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import { getSessionUser } from '../../services/authApi';
import { fetchAnalystFlags, reviewAnalystFlag } from '../../services/securityApi';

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
  BLOCK_USER: { label: 'Block User', icon: Ban, color: '#EF4444' },
  LOCK_ACCOUNT: { label: 'Lock Account', icon: Lock, color: '#F59E0B' },
  RESTRICT_ACCESS: { label: 'Restrict Access', icon: ShieldOff, color: '#06B6D4' },
  REDIRECT_HONEYPOT: { label: 'Redirect to Honeypot', icon: Flame, color: '#EC4899' },
  CONTINUE_MONITORING: { label: 'Continue Monitoring', icon: Eye, color: '#22C55E' },
};

const STATUS_STYLES = {
  PENDING: { bg: 'rgba(255, 176, 32, 0.12)', color: '#FFB020', label: 'PENDING' },
  APPROVED: { bg: 'rgba(34, 197, 94, 0.12)', color: '#22C55E', label: 'APPROVED' },
  REJECTED: { bg: 'rgba(239, 68, 68, 0.12)', color: '#EF4444', label: 'REJECTED' },
  ACTIONED: { bg: 'rgba(6, 182, 212, 0.12)', color: '#06B6D4', label: 'ACTIONED' },
};

export default function AnalystFlagsPage() {
  const navigate = useNavigate();
  const user = getSessionUser() || { name: 'User', role: 'ANALYST' };
  const isAdmin = user.role === 'ADMIN';

  const [flags, setFlags] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filterStatus, setFilterStatus] = useState('ALL');
  const [reviewModal, setReviewModal] = useState(null);
  const [adminNotes, setAdminNotes] = useState('');
  const [reviewing, setReviewing] = useState(false);
  const [actionMsg, setActionMsg] = useState(null);

  const loadFlags = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchAnalystFlags(filterStatus);
      if (res.ok && res.data.success) {
        setFlags(res.data.flags || []);
      }
    } catch { /* silent */ } finally {
      setLoading(false);
    }
  }, [filterStatus]);

  useEffect(() => {
    loadFlags();
  }, [loadFlags]);

  async function handleReview(flagId, status) {
    setReviewing(true);
    try {
      const res = await reviewAnalystFlag(flagId, status, adminNotes);
      if (res.ok && res.data.success) {
        setReviewModal(null);
        setAdminNotes('');
        setActionMsg({ type: 'success', text: `Flag ${status.toLowerCase()} successfully.` });
        loadFlags();
      } else {
        setActionMsg({ type: 'error', text: res.data?.error || 'Review failed.' });
      }
    } catch {
      setActionMsg({ type: 'error', text: 'Network error.' });
    } finally {
      setReviewing(false);
    }
  }

  const pendingCount = flags.filter(f => f.status === 'PENDING').length;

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
              <h1 className="flags-page-title">Analyst Flags</h1>
              <p className="flags-page-sub">
                {isAdmin
                  ? 'Review analyst escalations and authorize security response actions.'
                  : 'Track your escalated flags and admin decisions.'}
              </p>
            </div>
          </div>
          <div className="flags-header-right">
            {pendingCount > 0 && (
              <div className="flags-pending-badge">
                <AlertTriangle size={14} />
                <span>{pendingCount} Pending Review</span>
              </div>
            )}
            <button className="sa-btn sa-btn-subtle" onClick={loadFlags} disabled={loading}>
              <RefreshCw size={14} className={loading ? 'sa-spin' : ''} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Action Message */}
        {actionMsg && (
          <div className={`inv-action-msg ${actionMsg.type}`}>
            {actionMsg.type === 'success' ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}
            <span>{actionMsg.text}</span>
            <button onClick={() => setActionMsg(null)} className="inv-msg-close"><X size={14} /></button>
          </div>
        )}

        {/* Filter Pills */}
        <div className="flags-filters">
          {['ALL', 'PENDING', 'APPROVED', 'REJECTED', 'ACTIONED'].map((s) => (
            <button
              key={s}
              className={`client-pill-btn ${filterStatus === s ? 'active' : ''}`}
              onClick={() => setFilterStatus(s)}
            >
              {s === 'ALL' ? 'All Flags' : s}
            </button>
          ))}
        </div>

        {/* Flag Cards */}
        <div className="flags-list">
          {loading ? (
            <div className="inv-loading-state">
              <RefreshCw size={22} className="sa-spin" />
              <span>Loading flags...</span>
            </div>
          ) : flags.length === 0 ? (
            <div className="inv-empty-state">
              <Flag size={28} />
              <h3>No Flags Found</h3>
              <p style={{ color: 'var(--sa-text-sub)' }}>
                {filterStatus !== 'ALL'
                  ? `No flags with status "${filterStatus}".`
                  : isAdmin ? 'No analyst escalations at this time.' : 'You haven\'t flagged any incidents yet.'}
              </p>
            </div>
          ) : (
            flags.map((flag) => {
              const recInfo = RECOMMENDATION_LABELS[flag.recommendation] || RECOMMENDATION_LABELS.CONTINUE_MONITORING;
              const RecIcon = recInfo.icon;
              const statusStyle = STATUS_STYLES[flag.status] || STATUS_STYLES.PENDING;

              return (
                <div key={flag.id} className={`flag-card severity-${(flag.severity || 'high').toLowerCase()}`}>
                  <div className="flag-card-header">
                    <div className="flag-card-header-left">
                      <span className="flag-incident-ref">{flag.incident_ref}</span>
                      <span className={`sec-severity-badge sev-${(flag.severity || 'high').toLowerCase()}`}>
                        {flag.severity}
                      </span>
                      <span
                        className="flag-status-pill"
                        style={{ background: statusStyle.bg, color: statusStyle.color }}
                      >
                        {statusStyle.label}
                      </span>
                    </div>
                    <span className="flag-card-time">{formatRelative(flag.created_at)}</span>
                  </div>

                  <div className="flag-card-body">
                    <div className="flag-card-meta-grid">
                      <div className="flag-meta-item">
                        <span className="flag-meta-label">Raised by</span>
                        <span className="flag-meta-val">{flag.raised_by_name || 'Analyst'}</span>
                      </div>
                      <div className="flag-meta-item">
                        <span className="flag-meta-label">Target</span>
                        <span className="flag-meta-val mono">{flag.target_user || '--'}</span>
                      </div>
                      <div className="flag-meta-item">
                        <span className="flag-meta-label">Event Type</span>
                        <span className="flag-meta-val">{flag.event_type || '--'}</span>
                      </div>
                      <div className="flag-meta-item">
                        <span className="flag-meta-label">Website</span>
                        <span className="flag-meta-val">{flag.website_name || flag.website_id || '--'}</span>
                      </div>
                    </div>

                    <div className="flag-reason-box">
                      <div className="flag-reason-title">Reason:</div>
                      <div className="flag-reason-text">{flag.reason}</div>
                    </div>

                    <div className="flag-recommendation-row">
                      <span className="flag-rec-label">RECOMMENDED ACTION:</span>
                      <span className="flag-rec-badge" style={{ color: recInfo.color }}>
                        <RecIcon size={14} />
                        {recInfo.label}
                      </span>
                    </div>

                    {flag.evidence && (
                      <div className="flag-evidence-box">
                        <span className="flag-evidence-label">Evidence:</span>
                        <span className="flag-evidence-text">{flag.evidence}</span>
                      </div>
                    )}

                    {/* Admin review notes */}
                    {flag.reviewed_by_name && (
                      <div className="flag-admin-review">
                        <CheckCircle2 size={13} />
                        <span>
                          Reviewed by <strong>{flag.reviewed_by_name}</strong> on {formatTime(flag.reviewed_at)}
                        </span>
                        {flag.admin_notes && <div className="flag-admin-notes">{flag.admin_notes}</div>}
                      </div>
                    )}
                  </div>

                  <div className="flag-card-actions">
                    <Link
                      to={`/security/investigate/${flag.event_id}`}
                      className="sa-btn sa-btn-subtle sa-btn-sm"
                    >
                      <Eye size={13} />
                      <span>View Event</span>
                    </Link>

                    {isAdmin && flag.status === 'PENDING' && (
                      <button
                        className="sa-btn sa-btn-primary sa-btn-sm"
                        onClick={() => { setReviewModal(flag); setAdminNotes(''); }}
                      >
                        <Shield size={13} />
                        <span>Review & Decide</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* ── Admin Review Modal ── */}
        {reviewModal && (
          <div className="sec-modal-backdrop" onClick={() => setReviewModal(null)}>
            <div className="sec-modal-card inv-flag-modal" onClick={(e) => e.stopPropagation()}>
              <div className="sec-modal-header">
                <h3 className="sec-modal-title">
                  <Shield size={16} style={{ color: '#00E676' }} />
                  Review Flag: {reviewModal.incident_ref}
                </h3>
                <button className="sec-drawer-close" onClick={() => setReviewModal(null)}>
                  <X size={16} />
                </button>
              </div>

              <div className="sec-modal-body">
                <div className="inv-flag-context">
                  <div className="inv-flag-ctx-row">
                    <span>Raised by:</span>
                    <span>{reviewModal.raised_by_name}</span>
                  </div>
                  <div className="inv-flag-ctx-row">
                    <span>Severity:</span>
                    <span className={`sec-severity-badge sev-${(reviewModal.severity || 'high').toLowerCase()}`}>
                      {reviewModal.severity}
                    </span>
                  </div>
                  <div className="inv-flag-ctx-row">
                    <span>Reason:</span>
                    <span>{reviewModal.reason}</span>
                  </div>
                  <div className="inv-flag-ctx-row">
                    <span>Recommendation:</span>
                    <span style={{ color: (RECOMMENDATION_LABELS[reviewModal.recommendation] || {}).color }}>
                      {(RECOMMENDATION_LABELS[reviewModal.recommendation] || {}).label}
                    </span>
                  </div>
                  {reviewModal.evidence && (
                    <div className="inv-flag-ctx-row">
                      <span>Evidence:</span>
                      <span>{reviewModal.evidence}</span>
                    </div>
                  )}
                </div>

                <div className="inv-flag-field">
                  <label>Admin Notes (Optional)</label>
                  <textarea
                    placeholder="Add your decision notes..."
                    value={adminNotes}
                    onChange={(e) => setAdminNotes(e.target.value)}
                    rows={3}
                  />
                </div>
              </div>

              <div className="sec-modal-footer" style={{ gap: 8 }}>
                <button
                  className="sa-btn sa-btn-subtle"
                  onClick={() => setReviewModal(null)}
                  disabled={reviewing}
                >
                  Cancel
                </button>
                <button
                  className="sa-btn"
                  style={{ background: 'rgba(239, 68, 68, 0.15)', color: '#EF4444', border: '1px solid rgba(239, 68, 68, 0.3)' }}
                  onClick={() => handleReview(reviewModal.id, 'REJECTED')}
                  disabled={reviewing}
                >
                  <XCircle size={14} />
                  <span>Reject</span>
                </button>
                <button
                  className="sa-btn sa-btn-primary"
                  onClick={() => handleReview(reviewModal.id, 'APPROVED')}
                  disabled={reviewing}
                >
                  <CheckCircle2 size={14} />
                  <span>{reviewing ? 'Processing...' : 'Approve & Action'}</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </ClientLayout>
  );
}
