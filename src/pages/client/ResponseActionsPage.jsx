import React, { useState, useEffect } from 'react';
import ClientLayout from '../../components/client/ClientLayout';
import {
  Shield,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  RefreshCw,
  Clock,
  User,
  Globe,
  Ban,
  Lock,
  Flame,
  Send,
  Eye,
  Check,
  X,
  Layers,
  ArrowRight,
} from 'lucide-react';
import {
  fetchResponseActions,
  submitResponseAction,
  reviewResponseAction,
  fetchProtectedWebsites,
} from '../../services/securityApi';
import { getSessionUser } from '../../services/authApi';

function formatTimestamp(isoStr) {
  if (!isoStr) return '—';
  try {
    const d = new Date(isoStr);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

export default function ResponseActionsPage() {
  const currentUser = getSessionUser() || { role: 'ANALYST', name: 'User' };
  const isAdmin = currentUser.role === 'ADMIN';

  const [actions, setActions] = useState([]);
  const [summary, setSummary] = useState({});
  const [websites, setWebsites] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState(null);

  // Filters
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [typeFilter, setTypeFilter] = useState('ALL');

  // New recommendation modal / form state
  const [actionType, setActionType] = useState('BLOCK_IP');
  const [targetType, setTargetType] = useState('IP');
  const [targetValue, setTargetValue] = useState('');
  const [websiteId, setWebsiteId] = useState('ALL');
  const [reason, setReason] = useState('');
  const [incidentRef, setIncidentRef] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Review state
  const [reviewingId, setReviewingId] = useState(null);
  const [reviewNotes, setReviewNotes] = useState('');

  async function loadData() {
    setLoading(true);
    setError(null);
    try {
      const [actRes, webRes] = await Promise.all([
        fetchResponseActions({
          status: statusFilter !== 'ALL' ? statusFilter : undefined,
          action_type: typeFilter !== 'ALL' ? typeFilter : undefined,
          limit: 60,
        }),
        fetchProtectedWebsites(),
      ]);

      if (actRes.success) {
        setActions(actRes.actions || []);
        setSummary(actRes.summary || {});
      }
      if (webRes.success) {
        setWebsites(webRes.websites || []);
      }
    } catch (err) {
      setError(err.message || 'Failed to load response containment actions.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, [statusFilter, typeFilter]);

  async function handleRecommend(e) {
    e.preventDefault();
    if (!targetValue.trim()) {
      setError('Target value (IP or Account) is required.');
      return;
    }
    if (!reason.trim()) {
      setError('Forensic justification is required.');
      return;
    }

    setSubmitting(true);
    setError(null);
    setSuccessMsg(null);

    try {
      const res = await submitResponseAction({
        action_type: actionType,
        target_type: targetType,
        target_value: targetValue.trim(),
        website_id: websiteId,
        incident_ref: incidentRef.trim() || null,
        reason: reason.trim(),
        execute_immediately: isAdmin,
      });

      if (res.success) {
        setSuccessMsg(
          isAdmin
            ? 'Response action authorized and containment executed.'
            : 'Response recommendation submitted for Client Admin authorization.'
        );
        setTargetValue('');
        setReason('');
        setIncidentRef('');
        loadData();
      } else {
        setError(res.error || 'Failed to submit response action.');
      }
    } catch (err) {
      setError(err.message || 'Error communicating with response engine.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleReview(id, decision) {
    if (!isAdmin) {
      setError('Only Client Administrators can review and authorize containment actions.');
      return;
    }

    setError(null);
    setSuccessMsg(null);
    try {
      const res = await reviewResponseAction(id, {
        decision,
        admin_notes: reviewNotes || (decision === 'APPROVE' ? 'Authorized by Admin' : 'Declined by Admin'),
      });

      if (res.success) {
        setSuccessMsg(
          decision === 'APPROVE'
            ? 'Action approved and containment executed to ERP webhook.'
            : 'Action recommendation rejected.'
        );
        setReviewingId(null);
        setReviewNotes('');
        loadData();
      } else {
        setError(res.error || 'Failed to process review.');
      }
    } catch (err) {
      setError(err.message || 'Error processing response action.');
    }
  }

  return (
    <ClientLayout title="Automated Response Engine">
      <div className="sa-page-container" style={{ padding: '24px 32px' }}>
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
          <div>
            <h1 style={{ fontSize: '1.45rem', fontWeight: 700, margin: '0 0 6px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 10 }}>
              <Shield size={26} style={{ color: '#00FF88' }} />
              Automated Response & Containment Governance
            </h1>
            <p style={{ margin: 0, fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)' }}>
              Orchestrate containment actions (IP Blocks, Account Locks, Deception Routing) with strict Client Admin authorization and HMAC-verified ERP synchronization.
            </p>
          </div>
          <button
            onClick={loadData}
            disabled={loading}
            className="sa-btn sa-btn-outline"
            style={{ display: 'flex', alignItems: 'center', gap: 6 }}
          >
            <RefreshCw size={14} className={loading ? 'sa-spin' : ''} /> Refresh
          </button>
        </div>

        {/* Alerts */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 20 }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}
        {successMsg && (
          <div className="sa-alert sa-alert-success" style={{ marginBottom: 20 }}>
            <CheckCircle2 size={16} /> <span>{successMsg}</span>
          </div>
        )}

        {/* Governance Metrics */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16, marginBottom: 24 }}>
          <div className="sec-table-card" style={{ padding: 18 }}>
            <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
              Pending Approvals
            </div>
            <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#FFB020' }}>
              {loading ? '…' : summary.pending_approvals || 0}
            </div>
            <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', marginTop: 4 }}>
              Awaiting Admin sign-off
            </div>
          </div>

          <div className="sec-table-card" style={{ padding: 18 }}>
            <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
              Enforced Containments
            </div>
            <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#00FF88' }}>
              {loading ? '…' : summary.executed_actions || 0}
            </div>
            <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', marginTop: 4 }}>
              Successfully executed
            </div>
          </div>

          <div className="sec-table-card" style={{ padding: 18 }}>
            <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
              Rejected Proposals
            </div>
            <div style={{ fontSize: '1.6rem', fontWeight: 700, color: 'rgba(255,255,255,0.5)' }}>
              {loading ? '…' : summary.rejected_actions || 0}
            </div>
            <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.4)', marginTop: 4 }}>
              Declined recommendations
            </div>
          </div>

          <div className="sec-table-card" style={{ padding: 18 }}>
            <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
              ERP Sync Failures
            </div>
            <div style={{ fontSize: '1.6rem', fontWeight: 700, color: (summary.failed_syncs || 0) > 0 ? '#FF3D4F' : '#16B8FF' }}>
              {loading ? '…' : summary.failed_syncs || 0}
            </div>
            <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', marginTop: 4 }}>
              Webhook delivery errors
            </div>
          </div>
        </div>

        {/* Two-Column: Action Recommendation Form & Execution Queue */}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.7fr', gap: 24, alignItems: 'start' }}>
          {/* Containment Proposer */}
          <div className="sec-table-card" style={{ padding: 22 }}>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: '0 0 16px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Send size={16} style={{ color: '#16B8FF' }} /> Propose Containment Action
            </h3>

            <form onSubmit={handleRecommend}>
              <div style={{ marginBottom: 14 }}>
                <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                  Response Action Strategy
                </label>
                <select
                  value={actionType}
                  onChange={(e) => {
                    const val = e.target.value;
                    setActionType(val);
                    if (val === 'BLOCK_IP') setTargetType('IP');
                    else if (val === 'LOCK_ACCOUNT') setTargetType('ACCOUNT');
                  }}
                  className="sa-input"
                  style={{ width: '100%', fontSize: '0.82rem' }}
                >
                  <option value="BLOCK_IP">BLOCK_IP — Perimeter Firewall IP Containment</option>
                  <option value="LOCK_ACCOUNT">LOCK_ACCOUNT — Administrative Account Suspension</option>
                  <option value="REDIRECT_HONEYPOT">REDIRECT_HONEYPOT — Route Adversary to Decoy Trap</option>
                  <option value="RESTRICT_ACCESS">RESTRICT_ACCESS — Apply Zero-Trust Step-Up Rule</option>
                  <option value="CONTINUE_MONITORING">CONTINUE_MONITORING — Log High-Frequency Audits</option>
                </select>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 14 }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                    Target Type
                  </label>
                  <select
                    value={targetType}
                    onChange={(e) => setTargetType(e.target.value)}
                    className="sa-input"
                    style={{ width: '100%', fontSize: '0.82rem' }}
                  >
                    <option value="IP">IP Address</option>
                    <option value="ACCOUNT">User Account</option>
                    <option value="SESSION">Active Session</option>
                  </select>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                    Scope to Website
                  </label>
                  <select
                    value={websiteId}
                    onChange={(e) => setWebsiteId(e.target.value)}
                    className="sa-input"
                    style={{ width: '100%', fontSize: '0.82rem' }}
                  >
                    <option value="ALL">All Protected Websites</option>
                    {websites.map((w) => (
                      <option key={w.website_id} value={w.website_id}>
                        {w.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 14 }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                    Target Entity Identifier *
                  </label>
                  <input
                    type="text"
                    value={targetValue}
                    onChange={(e) => setTargetValue(e.target.value)}
                    placeholder={targetType === 'IP' ? 'e.g. 192.168.1.10' : 'e.g. admin@corp.io'}
                    className="sa-input"
                    style={{ width: '100%', fontSize: '0.82rem' }}
                    required
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                    Incident Reference
                  </label>
                  <input
                    type="text"
                    value={incidentRef}
                    onChange={(e) => setIncidentRef(e.target.value)}
                    placeholder="e.g. INC-4891"
                    className="sa-input"
                    style={{ width: '100%', fontSize: '0.82rem' }}
                  />
                </div>
              </div>

              <div style={{ marginBottom: 18 }}>
                <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                  Forensic Justification & Decision Audit *
                </label>
                <textarea
                  rows={3}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Describe adversary behavior, observed breach vectors, and why this containment level is proportionate..."
                  className="sa-input"
                  style={{ width: '100%', fontSize: '0.82rem', resize: 'vertical' }}
                  required
                />
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="sa-btn sa-btn-primary"
                style={{ width: '100%', justifyContent: 'center', display: 'flex', alignItems: 'center', gap: 6 }}
              >
                {submitting ? <RefreshCw size={14} className="sa-spin" /> : <Shield size={14} />}
                {isAdmin ? 'Authorize & Execute Containment' : 'Submit for Admin Approval'}
              </button>
            </form>
          </div>

          {/* Action Queue */}
          <div className="sec-table-card">
            <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h2 className="sec-table-title" style={{ fontSize: '1rem', fontWeight: 600 }}>
                Response Actions Queue & Audit Log
              </h2>
              <div style={{ display: 'flex', gap: 8 }}>
                {['ALL', 'PENDING_APPROVAL', 'EXECUTED', 'REJECTED'].map((s) => (
                  <button
                    key={s}
                    onClick={() => setStatusFilter(s)}
                    style={{
                      background: statusFilter === s ? 'rgba(22, 184, 255, 0.2)' : 'transparent',
                      color: statusFilter === s ? '#16B8FF' : 'rgba(255,255,255,0.6)',
                      border: `1px solid ${statusFilter === s ? '#16B8FF' : 'rgba(255,255,255,0.1)'}`,
                      borderRadius: 4,
                      padding: '3px 8px',
                      fontSize: '0.72rem',
                      cursor: 'pointer',
                    }}
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>

            <div className="sec-table-wrap">
              <table className="sec-table">
                <thead>
                  <tr>
                    <th>Action Strategy</th>
                    <th>Target Entity</th>
                    <th>Status</th>
                    <th>ERP Sync</th>
                    <th>Proposer</th>
                    <th style={{ textAlign: 'right' }}>Governance</th>
                  </tr>
                </thead>
                <tbody>
                  {loading ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
                        <RefreshCw size={20} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                        <div>Loading response action audit logs…</div>
                      </td>
                    </tr>
                  ) : actions.length === 0 ? (
                    <tr>
                      <td colSpan={6} style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
                        No response actions in this queue. Propose a containment strategy to initiate the workflow.
                      </td>
                    </tr>
                  ) : (
                    actions.map((act) => {
                      const isPending = act.status === 'PENDING_APPROVAL';
                      const isExecuted = act.status === 'EXECUTED';
                      const isRejected = act.status === 'REJECTED';

                      const statusColor = isExecuted ? '#00FF88' : isPending ? '#FFB020' : '#FF3D4F';

                      return (
                        <tr key={act.id}>
                          <td>
                            <div style={{ fontWeight: 600, color: '#fff', fontSize: '0.82rem' }}>
                              {act.action_type}
                            </div>
                            <div style={{ fontSize: '0.7rem', color: 'rgba(255,255,255,0.5)' }}>
                              Ref: {act.incident_ref || 'Ad-Hoc'}
                            </div>
                          </td>
                          <td>
                            <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.8rem', fontWeight: 600, color: '#fff' }}>
                              {act.target_value}
                            </div>
                            <div style={{ fontSize: '0.7rem', color: 'rgba(255,255,255,0.5)' }}>
                              Scope: {act.website_name || act.website_id}
                            </div>
                          </td>
                          <td>
                            <span
                              style={{
                                fontSize: '0.72rem',
                                fontWeight: 700,
                                padding: '2px 6px',
                                borderRadius: 4,
                                background: `${statusColor}20`,
                                color: statusColor,
                                border: `1px solid ${statusColor}40`,
                              }}
                            >
                              {act.status}
                            </span>
                          </td>
                          <td>
                            <span
                              style={{
                                fontSize: '0.7rem',
                                color:
                                  act.erp_sync_status === 'SYNCED'
                                    ? '#00FF88'
                                    : act.erp_sync_status === 'SYNC_FAILED'
                                    ? '#FF3D4F'
                                    : 'rgba(255,255,255,0.5)',
                              }}
                            >
                              {act.erp_sync_status}
                            </span>
                          </td>
                          <td>
                            <div style={{ fontSize: '0.78rem', color: '#fff' }}>
                              {act.recommended_by_name}
                            </div>
                            <div style={{ fontSize: '0.68rem', color: 'rgba(255,255,255,0.4)' }}>
                              {act.recommended_by_role}
                            </div>
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            {isPending && isAdmin ? (
                              <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
                                <button
                                  onClick={() => handleReview(act.id, 'APPROVE')}
                                  className="sa-btn"
                                  style={{
                                    fontSize: '0.7rem',
                                    padding: '3px 8px',
                                    background: 'rgba(0, 255, 136, 0.2)',
                                    color: '#00FF88',
                                    border: '1px solid #00FF88',
                                  }}
                                >
                                  Approve
                                </button>
                                <button
                                  onClick={() => handleReview(act.id, 'REJECT')}
                                  className="sa-btn"
                                  style={{
                                    fontSize: '0.7rem',
                                    padding: '3px 8px',
                                    background: 'rgba(255, 61, 79, 0.2)',
                                    color: '#FF3D4F',
                                    border: '1px solid #FF3D4F',
                                  }}
                                >
                                  Reject
                                </button>
                              </div>
                            ) : (
                              <span style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.4)' }}>
                                {isExecuted ? `Approved by ${act.reviewed_by_name || 'Admin'}` : act.status}
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </ClientLayout>
  );
}
