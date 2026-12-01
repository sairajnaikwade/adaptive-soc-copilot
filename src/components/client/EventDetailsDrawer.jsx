import React, { useState, useEffect } from 'react';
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
  Ban,
  Brain,
  Sparkles,
  Gauge,
  Flame,
} from 'lucide-react';
import { getSessionUser } from '../../services/authApi';
import { updateEventStatus, submitAnalystFlag, blockEntity } from '../../services/securityApi';

function formatTime(t) {
  if (!t) return '--';
  const d = new Date(t);
  return isNaN(d.getTime()) ? String(t) : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
}

export default function EventDetailsDrawer({
  event,
  onClose,
  onStatusUpdated,
}) {
  const navigate = useNavigate();
  const [updating, setUpdating] = useState(false);
  const [showFlagModal, setShowFlagModal] = useState(false);
  const [showBlockIpModal, setShowBlockIpModal] = useState(false);
  const [flagReason, setFlagReason] = useState('');
  const [flagRecommendation, setFlagRecommendation] = useState('LOCK_ACCOUNT');
  const [flagSeverity, setFlagSeverity] = useState('HIGH');
  const [flagEvidence, setFlagEvidence] = useState('');
  const [blockReason, setBlockReason] = useState('');
  const [blockDuration, setBlockDuration] = useState('24');
  const [conflictBlock, setConflictBlock] = useState(null);
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState(null);

  useEffect(() => {
    function handleKeyDown(e) {
      if (e.key === 'Escape' && !updating) {
        if (showFlagModal) {
          setShowFlagModal(false);
        } else if (showBlockIpModal) {
          setShowBlockIpModal(false);
        } else if (onClose) {
          onClose();
        }
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [showFlagModal, showBlockIpModal, updating, onClose]);

  if (!event) return null;

  const user = getSessionUser() || { role: 'ANALYST', name: 'User' };
  const isAnalyst = user.role === 'ANALYST';
  const isAdmin = user.role === 'ADMIN';

  let metadata = {};
  try {
    if (typeof event.metadata === 'string') {
      metadata = JSON.parse(event.metadata || '{}');
    } else if (event.metadata && typeof event.metadata === 'object') {
      metadata = event.metadata;
    }
  } catch {
    metadata = {};
  }

  const reason = metadata?.reason || event.reason || (event.result === 'FAILURE' ? 'INVALID_CREDENTIALS' : null);
  const rawRules = metadata?.detectionRules || metadata?.threatIntelligence?.triggeredRules;
  const triggeredRules = Array.isArray(rawRules) ? rawRules : [];
  const ml = metadata?.mlAnalysis || metadata?.threatIntelligence?.mlAnalysis;
  const isMlObject = ml && typeof ml === 'object';
  const isAnom = isMlObject && (ml.is_anomaly === true || ml.decision === 'ANOMALOUS' || (typeof ml.anomaly_score === 'number' && ml.anomaly_score < 0));
  const featureSummary = (isMlObject && ml.feature_summary && typeof ml.feature_summary === 'object') ? ml.feature_summary : null;
  const featureContributions = (isMlObject && Array.isArray(ml.feature_contributions)) ? ml.feature_contributions : [];

  async function handleQuickStatusChange(newStatus, comment = null) {
    setUpdating(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const targetId = event.id || event.event_id;
      const { ok, data } = await updateEventStatus(targetId, newStatus, comment);
      if (ok && data?.success) {
        setSuccessMsg(`Event marked as ${newStatus}.`);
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
    setSuccessMsg(null);
    try {
      const targetId = event.id || event.event_id;
      const { ok, data } = await submitAnalystFlag({
        eventId: targetId,
        severity: flagSeverity,
        reason: flagReason,
        recommendation: flagRecommendation,
        evidence: flagEvidence,
      });

      if (ok && data?.success) {
        setSuccessMsg(`Flag submitted to Admin (${data.flag?.incident_ref || 'INC'}).`);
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

  async function handleBlockIpSubmit() {
    if (!event.ip_address) return;
    if (!blockReason.trim()) {
      setError('Please provide a justification for blocking this IP.');
      return;
    }
    setUpdating(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const isPerm = blockDuration === 'PERMANENT' || blockDuration === '0';
      const durationHours = isPerm ? null : Number(blockDuration);

      const { ok, status, data } = await blockEntity({
        target_type: 'IP',
        target_value: event.ip_address,
        website_id: event.website_id || 'ALL',
        reason: blockReason.trim(),
        incident_ref: event.event_id || event.id || null,
        duration_hours: durationHours,
        is_permanent: isPerm,
      });

      if (ok && data?.success) {
        setSuccessMsg(`Source IP ${event.ip_address} has been actively blocked.${data.sync_status === 'SYNCED' ? ' Enforced across ERP layer.' : ''}`);
        setShowBlockIpModal(false);
        setConflictBlock(null);
        setBlockReason('');
      } else {
        if (status === 409 || data?.existing_block) {
          setConflictBlock(data?.existing_block || {
            target_value: event.ip_address,
            website_name: event.website_name || event.website_id || 'All Apps',
            sync_status: 'ACTIVE',
          });
        }
        setError(data?.error || 'Failed to block IP address.');
      }
    } catch {
      setError('Network error while submitting IP block.');
    } finally {
      setUpdating(false);
    }
  }

  function handleOpenInvestigation() {
    const targetId = event.id || event.event_id;
    if (onClose) onClose();
    if (targetId) {
      navigate(`/security/investigate/${encodeURIComponent(targetId)}`);
    } else {
      navigate('/security/incidents');
    }
  }

  const displayEventType = event.event_type || 'SECURITY_EVENT';
  const displaySeverity = event.severity || 'LOW';
  const displayStatus = event.status || 'NEW';
  const displayId = event.event_id || event.id || '--';

  return (
    <>
      <div className="sec-drawer-backdrop" onClick={onClose} aria-hidden="true">
        <div className="sec-drawer" onClick={(e) => e.stopPropagation()}>
          {/* Header */}
          <div className="sec-drawer-header">
            <div className="sec-drawer-header-left">
              <div className="sec-drawer-title-row">
                <span className={`sec-event-badge ${
                  displayEventType === 'LOGIN_FAILURE' ? 'type-login-failure' :
                  displayEventType === 'LOGIN_SUCCESS' ? 'type-login-success' : 'type-generic'
                }`}>
                  {displayEventType}
                </span>
                <span className={`sec-severity-badge sev-${displaySeverity.toLowerCase()}`}>
                  {displaySeverity}
                </span>
                <span className={`sec-status-badge st-${displayStatus.toLowerCase()}`}>
                  {displayStatus}
                </span>
              </div>
              <h2 className="sec-drawer-title">Event Forensic Details</h2>
              <span className="sec-prop-value mono" style={{ fontSize: '0.78rem', color: 'var(--sa-text-muted)' }}>
                ID: {displayId}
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

            {successMsg && (
              <div className="sa-alert sa-alert-success" style={{ marginBottom: 12, background: 'rgba(0, 230, 118, 0.12)', color: '#00FF88', borderColor: 'rgba(0, 230, 118, 0.3)' }}>
                <CheckCircle2 size={15} />
                <span>{successMsg}</span>
              </div>
            )}

            {/* Failure Reason Callout if Applicable */}
            {reason && (
              <div className="sec-detail-box box-danger">
                <div className="sec-detail-box-title" style={{ color: '#FF6B7A' }}>
                  <ShieldAlert size={14} />
                  <span>Security Anomaly / Detection Reason</span>
                </div>
                <div style={{ fontSize: '0.95rem', fontWeight: 700, color: '#FFD2D7', fontFamily: 'var(--sa-font-mono)' }}>
                  {reason}
                </div>
                {displayEventType === 'LOGIN_FAILURE' && (
                  <div style={{ fontSize: '0.78rem', color: 'var(--sa-text-sub)', marginTop: 6 }}>
                    A failed authentication event was ingested from the client application. Credentials were not exposed.
                  </div>
                )}
              </div>
            )}

            {/* Rule-Based Threat Detections & Evidence Box */}
            {triggeredRules.length > 0 && (
              <div className="sec-detail-box" style={{ borderColor: 'rgba(255, 61, 79, 0.4)', background: 'rgba(255, 61, 79, 0.05)' }}>
                <div className="sec-detail-box-title" style={{ color: '#FF4D5E' }}>
                  <Flame size={14} />
                  <span>Deterministic Rule Detections ({triggeredRules.length})</span>
                </div>
                {triggeredRules.map((rule, rIdx) => {
                  if (!rule) return null;
                  const ruleName = rule.ruleName || rule.ruleId || 'Detection Rule';
                  const ruleSev = rule.severity || 'HIGH';
                  const evidence = rule.evidence || {};
                  const targetedAccounts = Array.isArray(evidence.targetedAccounts)
                    ? evidence.targetedAccounts.join(', ')
                    : (evidence.targetedAccounts ? String(evidence.targetedAccounts) : null);

                  return (
                    <div key={rIdx} style={{ background: 'rgba(1, 5, 6, 0.6)', border: '1px solid rgba(255, 61, 79, 0.2)', borderRadius: 6, padding: '10px 12px', marginTop: 8 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                        <span style={{ fontWeight: 700, fontSize: '0.85rem', color: '#FFD2D7' }}>
                          {ruleName}
                        </span>
                        <span className={`sec-severity-badge sev-${ruleSev.toLowerCase()}`} style={{ fontSize: '0.7rem' }}>
                          {ruleSev}
                        </span>
                      </div>
                      {rule.description && (
                        <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-sub)', marginBottom: 8 }}>
                          {rule.description}
                        </div>
                      )}

                      {/* Evidence Highlights */}
                      {evidence && (
                        <div style={{ background: 'rgba(0, 0, 0, 0.3)', borderRadius: 4, padding: '8px 10px', fontSize: '0.76rem' }}>
                          <div style={{ color: 'var(--sa-green-bright)', fontWeight: 600, marginBottom: 4, fontSize: '0.74rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                            Supporting Evidence
                          </div>
                          {evidence.failedAttemptCount !== undefined && (
                            <div style={{ color: 'var(--sa-text)', marginBottom: 2 }}>
                              • <strong>Attempts:</strong> {evidence.failedAttemptCount} failures (threshold: {rule.threshold || 5} within {rule.windowMinutes || 5}m)
                            </div>
                          )}
                          {evidence.sourceIp && (
                            <div style={{ color: 'var(--sa-text)', marginBottom: 2 }}>
                              • <strong>Source IP:</strong> <span className="mono" style={{ color: 'var(--sa-green-bright)' }}>{evidence.sourceIp}</span>
                            </div>
                          )}
                          {targetedAccounts && (
                            <div style={{ color: 'var(--sa-text)', marginBottom: 2 }}>
                              • <strong>Targeted Account(s):</strong> <span className="mono">{targetedAccounts}</span>
                            </div>
                          )}
                          {evidence.multiAccountContext && (
                            <div style={{ color: '#FFB020', marginBottom: 2, fontStyle: 'italic' }}>
                              • {evidence.multiAccountContext}
                            </div>
                          )}
                          {evidence.distributedContext && (
                            <div style={{ color: '#FFB020', marginBottom: 2, fontStyle: 'italic' }}>
                              • {evidence.distributedContext}
                            </div>
                          )}
                          {evidence.windowStart && evidence.windowEnd && (
                            <div style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', marginTop: 4 }}>
                              Window: {formatTime(evidence.windowStart)} → {formatTime(evidence.windowEnd)}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            {/* AI / ML Behaviour Analysis (Isolation Forest) Box */}
            {isMlObject && (
              <div className="sec-detail-box" style={{ borderColor: isAnom ? 'rgba(255, 61, 79, 0.4)' : 'rgba(0, 230, 118, 0.3)', background: isAnom ? 'rgba(255, 61, 79, 0.05)' : 'rgba(0, 230, 118, 0.04)' }}>
                <div className="sec-detail-box-title" style={{ color: isAnom ? '#FF6B7A' : 'var(--sa-green-bright)' }}>
                  <Brain size={14} />
                  <span>AI / ML Behaviour Analysis ({ml.model_name || 'IsolationForest-v1.0'})</span>
                </div>
                
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8, flexWrap: 'wrap', gap: 8 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className={`sec-severity-badge ${isAnom ? 'sev-high' : 'sev-low'}`} style={{ fontSize: '0.74rem' }}>
                      {ml.decision || (isAnom ? 'ANOMALOUS' : 'NORMAL')}
                    </span>
                    <span style={{ fontSize: '0.82rem', color: 'var(--sa-text-muted)' }}>
                      Anomaly Score: <strong style={{ color: isAnom ? '#FF4D5E' : 'var(--sa-green-bright)', fontFamily: 'var(--sa-font-mono)' }}>
                        {typeof ml.anomaly_score === 'number' ? `${(ml.anomaly_score * 100).toFixed(1)}%` : (isAnom ? '85.0%' : '0.0%')}
                      </strong>
                    </span>
                  </div>
                  {ml.inference_time_ms !== undefined && (
                    <span style={{ fontSize: '0.72rem', color: 'var(--sa-text-sub)' }}>
                      Latency: {ml.inference_time_ms}ms
                    </span>
                  )}
                </div>

                {/* ML Feature Summary */}
                {featureSummary && (
                  <div style={{ background: 'rgba(0, 0, 0, 0.3)', borderRadius: 4, padding: '8px 10px', fontSize: '0.76rem', marginBottom: 8 }}>
                    <div style={{ color: 'var(--sa-text-muted)', fontWeight: 600, marginBottom: 4, fontSize: '0.72rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      Evaluated Behavioural Features
                    </div>
                    <div className="sec-grid-props" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(130px, 1fr))', gap: 6 }}>
                      <div className="sec-prop-item">
                        <span className="sec-prop-label">IP Failures (5m)</span>
                        <span className="sec-prop-value mono">{featureSummary.failed_logins_ip_5m ?? '--'}</span>
                      </div>
                      <div className="sec-prop-item">
                        <span className="sec-prop-label">Account Failures</span>
                        <span className="sec-prop-value mono">{featureSummary.failed_logins_account_5m ?? '--'}</span>
                      </div>
                      <div className="sec-prop-item">
                        <span className="sec-prop-label">Distinct Accounts</span>
                        <span className="sec-prop-value mono">{featureSummary.distinct_accounts_ip_5m ?? '--'}</span>
                      </div>
                      <div className="sec-prop-item">
                        <span className="sec-prop-label">Failure Ratio</span>
                        <span className="sec-prop-value mono">{featureSummary.failure_ratio_ip_5m !== undefined ? `${(featureSummary.failure_ratio_ip_5m * 100).toFixed(0)}%` : '--'}</span>
                      </div>
                    </div>
                  </div>
                )}

                {/* ML Feature Contributions / Factors */}
                {featureContributions.length > 0 && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    {featureContributions.map((fc, fIdx) => {
                      if (!fc) return null;
                      return (
                        <div key={fIdx} style={{ fontSize: '0.75rem', color: 'var(--sa-text-sub)' }}>
                          • <strong style={{ color: fc.impact === 'CRITICAL' ? '#FF4D5E' : (fc.impact === 'HIGH' ? '#FF8080' : (fc.impact === 'MEDIUM' ? '#FFB020' : 'var(--sa-text)')) }}>{fc.factor || 'Factor'}:</strong> {fc.description || fc.value || ''}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* Analyst Flag Details if Present */}
            {(event.flag_reason || displayStatus === 'FLAGGED') && (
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

            {/* Academic Integrity Forensic Evidence & Diff */}
            {(metadata?.category === 'ACADEMIC_INTEGRITY' || [
              'UNAUTHORIZED_MARKS_MODIFICATION',
              'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
              'BULK_MARKS_MODIFICATION',
              'BULK_ATTENDANCE_MODIFICATION',
              'UNAUTHORIZED_EXAM_RESULT_MODIFICATION',
              'UNAUTHORIZED_STUDENT_DELETION',
              'UNAUTHORIZED_STUDENT_RECORD_ACCESS',
            ].includes((event.event_type || '').toUpperCase())) && (
              <div className="sec-detail-box" style={{ borderColor: 'rgba(255, 61, 79, 0.5)', background: 'rgba(255, 61, 79, 0.05)' }}>
                <div className="sec-detail-box-title" style={{ color: '#FF3D4F', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <ShieldAlert size={14} />
                    <span>Academic Integrity Forensics &amp; Diff</span>
                  </div>
                  <span style={{ fontSize: '0.68rem', fontWeight: 800, padding: '2px 8px', borderRadius: 4, background: '#FF3D4F', color: '#fff' }}>
                    CRITICAL INTEGRITY VIOLATION
                  </span>
                </div>

                <div style={{ fontSize: '0.82rem', color: 'var(--sa-text-muted)', marginBottom: 12 }}>
                  {metadata.detection_reason || reason || 'Confirmed unauthorized academic operation detected on protected student records.'}
                </div>

                <div className="sec-grid-props" style={{ marginBottom: 12 }}>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Actor Identity</span>
                    <span className="sec-prop-value mono" style={{ color: '#FFB020' }}>
                      {metadata.actor?.email || metadata.actor?.user_id || event.user_id || 'Unknown Actor'} ({metadata.actor?.role || event.role || 'STUDENT'})
                    </span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Target Student</span>
                    <span className="sec-prop-value mono" style={{ color: '#00FF88' }}>
                      {metadata.target?.email || metadata.target?.student_id || metadata.target?.user_id || metadata.target_student || '--'}
                    </span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Operation / Action</span>
                    <span className="sec-prop-value bold" style={{ color: 'var(--sa-text)' }}>
                      {metadata.operation || metadata.action || event.event_type}
                    </span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Subject / Exam Context</span>
                    <span className="sec-prop-value mono">
                      {metadata.subject || metadata.subject_id || metadata.class_id || metadata.exam_id || metadata.record?.subject_id || '--'}
                    </span>
                  </div>
                  {metadata.total_records !== undefined && (
                    <div className="sec-prop-item">
                      <span className="sec-prop-label">Records Affected</span>
                      <span className="sec-prop-value bold mono" style={{ color: '#FF3D4F' }}>
                        {metadata.total_records} record(s)
                      </span>
                    </div>
                  )}
                </div>

                {/* Before / After Evidence Table */}
                {(metadata.changes || metadata.before_after) && (
                  <div style={{ background: 'rgba(0, 0, 0, 0.4)', borderRadius: 6, padding: '10px 12px', border: '1px solid rgba(255, 255, 255, 0.08)', marginBottom: 10 }}>
                    <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--sa-text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 6 }}>
                      Before / After Evidence Comparison
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 8, fontSize: '0.8rem', alignItems: 'center' }}>
                      <div>
                        <span style={{ fontSize: '0.7rem', color: 'var(--sa-text-sub)', display: 'block' }}>Field</span>
                        <strong className="mono" style={{ color: 'var(--sa-text)' }}>
                          {(metadata.changes?.field || metadata.before_after?.field || 'Record State')}
                        </strong>
                      </div>
                      <div>
                        <span style={{ fontSize: '0.7rem', color: 'var(--sa-text-sub)', display: 'block' }}>Before Value</span>
                        <span className="mono" style={{ background: 'rgba(255, 61, 79, 0.2)', color: '#FF8080', padding: '2px 6px', borderRadius: 4, fontWeight: 700 }}>
                          {String(metadata.changes?.previous_value ?? metadata.changes?.before ?? metadata.before_after?.previous_value ?? 'N/A')}
                        </span>
                      </div>
                      <div>
                        <span style={{ fontSize: '0.7rem', color: 'var(--sa-text-sub)', display: 'block' }}>After Value</span>
                        <span className="mono" style={{ background: 'rgba(0, 255, 136, 0.2)', color: '#00FF88', padding: '2px 6px', borderRadius: 4, fontWeight: 700 }}>
                          {String(metadata.changes?.new_value ?? metadata.changes?.after ?? metadata.before_after?.new_value ?? 'N/A')}
                        </span>
                      </div>
                    </div>
                  </div>
                )}

                <div style={{ fontSize: '0.74rem', color: '#16B8FF', background: 'rgba(22, 184, 255, 0.08)', padding: '6px 10px', borderRadius: 4, borderLeft: '3px solid #16B8FF', marginBottom: 10 }}>
                  <strong>Response Policy:</strong> Automatic ERP account blocking is <strong>DISABLED</strong> for academic integrity events to permit human investigation.
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="sa-btn sa-btn-sm"
                    style={{ background: 'rgba(255, 61, 79, 0.2)', border: '1px solid #FF3D4F', color: '#fff', fontSize: '0.78rem' }}
                    onClick={() => {
                      if (onClose) onClose();
                      navigate('/security/incidents');
                    }}
                  >
                    <span>View in Incident Dashboard</span>
                    <ArrowRight size={13} style={{ marginLeft: 4 }} />
                  </button>
                </div>
              </div>
            )}

            {/* Financial Security Forensic Evidence & Diff */}
            {(metadata?.category === 'FINANCIAL_INTEGRITY' || [
              'FEE_STATUS_TAMPERING',
              'PAYMENT_TAMPERING',
              'UNAUTHORIZED_FEE_MODIFICATION',
              'UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION',
            ].includes((event.event_type || '').toUpperCase())) && (
              <div className="sec-detail-box" style={{ borderColor: 'rgba(255, 176, 32, 0.5)', background: 'rgba(255, 176, 32, 0.05)' }}>
                <div className="sec-detail-box-title" style={{ color: '#FFB020', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <ShieldAlert size={14} />
                    <span>Financial &amp; Fee Integrity Forensics</span>
                  </div>
                  <span style={{ fontSize: '0.68rem', fontWeight: 800, padding: '2px 8px', borderRadius: 4, background: '#FFB020', color: '#000' }}>
                    FINANCIAL TAMPERING VIOLATION
                  </span>
                </div>

                <div style={{ fontSize: '0.82rem', color: 'var(--sa-text-muted)', marginBottom: 12 }}>
                  {metadata.reason || metadata.detection_reason || 'Unauthorized modification attempt on student fee records or payment gateway parameters.'}
                </div>

                <div className="sec-grid-props" style={{ marginBottom: 12 }}>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Actor Identity</span>
                    <span className="sec-prop-value mono" style={{ color: '#FFB020' }}>
                      {metadata.actor?.user_id || event.user_id || 'Unknown Actor'} ({metadata.actor?.role || event.role || 'STUDENT'})
                    </span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Target Student</span>
                    <span className="sec-prop-value mono" style={{ color: '#00FF88' }}>
                      {metadata.student_id || metadata.target?.student_id || metadata.target_student || '--'}
                    </span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Fee Record ID</span>
                    <span className="sec-prop-value mono">
                      {metadata.fee_id || metadata.fee_record_id || '--'}
                    </span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Endpoint / Method</span>
                    <span className="sec-prop-value mono">
                      {event.method || 'POST'} {event.endpoint || '/api/fees/manage'}
                    </span>
                  </div>
                </div>

                {/* Status & Amount Delta Diff */}
                <div style={{ background: 'rgba(0, 0, 0, 0.4)', borderRadius: 6, padding: '10px 12px', border: '1px solid rgba(255, 255, 255, 0.08)', marginBottom: 10 }}>
                  <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--sa-text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: 6 }}>
                    Payment Tampering Delta Diff
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 8, fontSize: '0.8rem', alignItems: 'center' }}>
                    <div>
                      <span style={{ fontSize: '0.7rem', color: 'var(--sa-text-sub)', display: 'block' }}>Payment Status</span>
                      <strong className="mono" style={{ color: '#FF4D5E' }}>
                        {metadata.previous_status || 'PENDING'} → {metadata.attempted_status || 'PAID'}
                      </strong>
                    </div>
                    <div>
                      <span style={{ fontSize: '0.7rem', color: 'var(--sa-text-sub)', display: 'block' }}>Amount Override</span>
                      <strong className="mono" style={{ color: '#FFB020' }}>
                        ₹{metadata.previous_amount ?? 0} → ₹{metadata.attempted_amount ?? (metadata.paid_amount ?? 65000)}
                      </strong>
                    </div>
                    <div>
                      <span style={{ fontSize: '0.7rem', color: 'var(--sa-text-sub)', display: 'block' }}>Policy Enforcement</span>
                      <strong style={{ color: '#00FF88' }}>
                        REJECTED (HTTP {event.result === 'FAILURE' ? '403' : 'DENIED'})
                      </strong>
                    </div>
                  </div>
                </div>

                <div style={{ padding: '6px 10px', background: 'rgba(0, 255, 136, 0.08)', borderRadius: 4, fontSize: '0.75rem', color: '#00FF88', marginBottom: 10 }}>
                  🛡️ <strong>Response Policy:</strong> Automatic ERP block countdown is disabled for financial integrity events. Authorized Client Admins preserve manual block/unblock authority.
                </div>
              </div>
            )}

            {/* Document Security Forensics */}
            {(metadata?.category === 'DOCUMENT_SECURITY' || [
              'DOCUMENT_DOWNLOAD',
              'CONFIDENTIAL_DOCUMENT_ACCESS',
              'SUSPICIOUS_BULK_DOWNLOAD',
              'UNAUTHORIZED_DOCUMENT_ACCESS',
              'QUESTION_PAPER_ACCESS',
            ].includes((event.event_type || '').toUpperCase())) && (
              <div className="sec-detail-box" style={{ borderColor: 'rgba(0, 229, 255, 0.5)', background: 'rgba(0, 229, 255, 0.05)' }}>
                <div className="sec-detail-box-title" style={{ color: '#00E5FF', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <Layers size={14} />
                    <span>Document Security Forensics</span>
                  </div>
                  <span style={{ fontSize: '0.68rem', fontWeight: 800, padding: '2px 8px', borderRadius: 4, background: event.event_type === 'QUESTION_PAPER_ACCESS' ? '#FF3D4F' : '#00E5FF', color: event.event_type === 'QUESTION_PAPER_ACCESS' ? '#fff' : '#000' }}>
                    {event.event_type || 'DOCUMENT_EVENT'}
                  </span>
                </div>

                <div className="sec-grid-props" style={{ marginBottom: 10 }}>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Document ID</span>
                    <span className="sec-prop-value mono">{metadata.document_id || '--'}</span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Document Name</span>
                    <span className="sec-prop-value">{metadata.document_name || '--'}</span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Classification</span>
                    <span className="sec-prop-value bold" style={{ color: metadata.confidential || event.event_type === 'QUESTION_PAPER_ACCESS' ? '#FF4D5E' : '#00FF88' }}>
                      {metadata.confidential || event.event_type === 'QUESTION_PAPER_ACCESS' ? 'RESTRICTED / CONFIDENTIAL' : 'PUBLIC / ACADEMIC'}
                    </span>
                  </div>
                  {metadata.count !== undefined && (
                    <div className="sec-prop-item">
                      <span className="sec-prop-label">Velocity Count</span>
                      <span className="sec-prop-value mono bold" style={{ color: '#FFB020' }}>
                        {metadata.count} files in {metadata.window_seconds || 15}s
                      </span>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Brute-Force Burst Forensics */}
            {(metadata?.category === 'BRUTE_FORCE' || event.event_type === 'BRUTE_FORCE_ATTACK_DETECTED') && (
              <div className="sec-detail-box" style={{ borderColor: 'rgba(255, 77, 94, 0.5)', background: 'rgba(255, 77, 94, 0.05)' }}>
                <div className="sec-detail-box-title" style={{ color: '#FF4D5E', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <ShieldAlert size={14} />
                    <span>Brute-Force Attack Velocity Forensics</span>
                  </div>
                  <span style={{ fontSize: '0.68rem', fontWeight: 800, padding: '2px 8px', borderRadius: 4, background: '#FF4D5E', color: '#fff' }}>
                    THRESHOLD EXCEEDED (&gt;10 / 30s)
                  </span>
                </div>

                <div className="sec-grid-props">
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Failed Attempts</span>
                    <span className="sec-prop-value bold mono" style={{ color: '#FF4D5E' }}>
                      {metadata.attempt_count || '11+'} attempts
                    </span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Rolling Window</span>
                    <span className="sec-prop-value mono">30 seconds</span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Target Account</span>
                    <span className="sec-prop-value mono" style={{ color: '#FFB020' }}>
                      {event.user_id || metadata.target_user || 'Target Account'}
                    </span>
                  </div>
                  <div className="sec-prop-item">
                    <span className="sec-prop-label">Source IP</span>
                    <span className="sec-prop-value mono">{event.ip_address || '--'}</span>
                  </div>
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
                    {event.website_id || '--'}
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
                      {event.result || 'UNKNOWN'}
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
                  <span className="sec-prop-value mono">{event.user_id || event.user_identifier || '--'}</span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Claimed Role</span>
                  <span className="sec-prop-value">{event.role || '--'}</span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Source IP Address</span>
                  <span className="sec-prop-value mono" style={{ color: event.ip_address ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)' }}>
                    {event.ip_address || 'Not captured'}
                  </span>
                </div>
                <div className="sec-prop-item">
                  <span className="sec-prop-label">Event Timestamp</span>
                  <span className="sec-prop-value">{formatTime(event.timestamp || event.created_at)}</span>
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
                    event_id: displayId,
                    website_id: event.website_id,
                    event_type: displayEventType,
                    timestamp: event.timestamp || event.created_at,
                    user_id: event.user_id || event.user_identifier,
                    role: event.role,
                    resource_type: event.resource_type,
                    endpoint: event.endpoint,
                    method: event.method,
                    result: event.result,
                    severity: displaySeverity,
                    status: displayStatus,
                    ip_address: event.ip_address,
                    risk_score: event.risk_score,
                    threat_confidence: event.threat_confidence,
                    metadata: metadata,
                  },
                  null,
                  2
                )}
              </pre>
            </div>
          </div>

          {/* Footer / Analyst & Admin Actions with Strict Separation */}
          <div className="sec-drawer-footer">
            <div className="sec-analyst-notice">
              <Info size={14} />
              <span>
                {isAnalyst
                  ? 'Analyst Mode: Triage, investigate & flag for Admin action.'
                  : 'Admin Mode: Review telemetry & execute authorized response actions.'}
              </span>
            </div>

            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              {/* Deep Investigation Page Link (Available to both) */}
              <button
                className="sa-btn sa-btn-subtle"
                onClick={handleOpenInvestigation}
                title="Open full incident investigation page"
              >
                <Activity size={14} />
                <span>Full Investigation</span>
                <ExternalLink size={12} style={{ marginLeft: 2 }} />
              </button>

              {/* ANALYST ONLY: Flag Event for Admin Review (Admin is never shown this) */}
              {isAnalyst && displayStatus !== 'FLAGGED' && (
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

              {/* ADMIN ONLY: Block Source IP (if IP available) */}
              {isAdmin && event.ip_address && (
                <button
                  className="sa-btn"
                  style={{ background: 'rgba(255, 61, 79, 0.16)', color: '#FF4D5E', borderColor: 'rgba(255, 61, 79, 0.4)' }}
                  onClick={() => {
                    setBlockReason(`Suspicious activity on event ${displayId} (${displayEventType})`);
                    setShowBlockIpModal(true);
                  }}
                  disabled={updating}
                >
                  <Ban size={14} />
                  <span>Block IP</span>
                </button>
              )}

              {/* ADMIN ONLY: Mark Resolved */}
              {isAdmin && displayStatus !== 'RESOLVED' && (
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

      {/* Flagging Reason Dialog Modal (Analyst Only) */}
      {showFlagModal && (
        <div
          className="sec-modal-backdrop"
          onClick={() => !updating && setShowFlagModal(false)}
          role="dialog"
          aria-modal="true"
          aria-labelledby="flag-modal-title"
        >
          <div
            className="sec-modal-card sec-flag-modal"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div className="sec-modal-header">
              <div className="sec-modal-header-left">
                <div className="sec-modal-icon-badge warning">
                  <Flag size={18} />
                </div>
                <div className="sec-modal-title-group">
                  <h3 id="flag-modal-title" className="sec-modal-title">
                    Flag Event for Admin Review
                  </h3>
                  <p className="sec-modal-subtitle">
                    Escalate this event to your Client Admin for review and action.
                  </p>
                </div>
              </div>
              <button
                type="button"
                className="sec-modal-close"
                onClick={() => !updating && setShowFlagModal(false)}
                aria-label="Close dialog"
                disabled={updating}
              >
                <X size={16} />
              </button>
            </div>

            {/* Modal Body */}
            <div className="sec-modal-body">
              {error && (
                <div className="sa-alert sa-alert-error" style={{ marginBottom: 12 }}>
                  <AlertTriangle size={15} />
                  <span>{error}</span>
                </div>
              )}
              {/* Event Context Strip */}
              <div className="sec-flag-context-strip">
                <div className="sec-flag-ctx-cell">
                  <span className="sec-flag-ctx-label">Event Ref</span>
                  <span className="sec-flag-ctx-val mono">{displayId}</span>
                </div>
                <div className="sec-flag-ctx-cell">
                  <span className="sec-flag-ctx-label">Event Type</span>
                  <span className="sec-flag-ctx-val">{displayEventType}</span>
                </div>
                <div className="sec-flag-ctx-cell">
                  <span className="sec-flag-ctx-label">Target User</span>
                  <span className="sec-flag-ctx-val mono">{event.user_id || event.user_identifier || 'anonymous'}</span>
                </div>
                {event.ip_address && (
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Source IP</span>
                    <span className="sec-flag-ctx-val mono">{event.ip_address}</span>
                  </div>
                )}
              </div>

              {/* Form Grid Fields */}
              <div className="sec-modal-form-grid">
                {/* Assessed Severity */}
                <div className="sec-form-group">
                  <label htmlFor="drawer-flag-severity" className="sec-form-label">
                    Assessed Severity <span className="sec-req-star">*</span>
                  </label>
                  <div className="sec-select-wrap">
                    <select
                      id="drawer-flag-severity"
                      className="sec-modal-select"
                      value={flagSeverity}
                      onChange={(e) => setFlagSeverity(e.target.value)}
                      disabled={updating}
                    >
                      <option value="CRITICAL">🔴 CRITICAL</option>
                      <option value="HIGH">🟠 HIGH</option>
                      <option value="MEDIUM">🟡 MEDIUM</option>
                      <option value="LOW">🟢 LOW</option>
                    </select>
                  </div>
                </div>

                {/* Recommended Action for Admin */}
                <div className="sec-form-group">
                  <label htmlFor="drawer-flag-recommendation" className="sec-form-label">
                    Recommended Action for Admin <span className="sec-req-star">*</span>
                  </label>
                  <div className="sec-select-wrap">
                    <select
                      id="drawer-flag-recommendation"
                      className="sec-modal-select"
                      value={flagRecommendation}
                      onChange={(e) => setFlagRecommendation(e.target.value)}
                      disabled={updating}
                    >
                      <option value="BLOCK_IP">🚫 Block Source IP Address</option>
                      <option value="LOCK_ACCOUNT">🔒 Lock User Account (Temporary 30m)</option>
                      <option value="RESTRICT_ACCESS">⚠️ Restrict Access / Enforce Step-up MFA</option>
                      <option value="REDIRECT_HONEYPOT">🍯 Redirect Session to Honeypot Trap</option>
                      <option value="CONTINUE_MONITORING">👁️ Continue Elevated Monitoring</option>
                    </select>
                  </div>
                  <span className="sec-form-hint">
                    Advisory recommendation. The Client Admin reviews and authorizes actual mitigation.
                  </span>
                </div>

                {/* Analyst Triage Findings / Reason (Required) */}
                <div className="sec-form-group">
                  <label htmlFor="drawer-flag-reason" className="sec-form-label">
                    Analyst Triage Findings / Reason <span className="sec-req-star">*</span>
                  </label>
                  <textarea
                    id="drawer-flag-reason"
                    className="sec-modal-textarea reason"
                    placeholder="Describe the anomalous behaviour, pattern of suspicious activity, or reason for administrative escalation..."
                    value={flagReason}
                    onChange={(e) => setFlagReason(e.target.value)}
                    disabled={updating}
                    autoFocus
                  />
                </div>

                {/* Supporting Forensic Evidence (Optional) */}
                <div className="sec-form-group">
                  <label htmlFor="drawer-flag-evidence" className="sec-form-label">
                    Supporting Forensic Evidence <span className="sec-opt-tag">(Optional)</span>
                  </label>
                  <textarea
                    id="drawer-flag-evidence"
                    className="sec-modal-textarea evidence"
                    placeholder="Specific telemetry details, anomalous ASN, payload trace, or user agent discrepancy observed..."
                    value={flagEvidence}
                    onChange={(e) => setFlagEvidence(e.target.value)}
                    disabled={updating}
                  />
                </div>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="sec-modal-footer">
              <button
                type="button"
                className="sa-btn sa-btn-subtle sec-modal-btn-cancel"
                onClick={() => setShowFlagModal(false)}
                disabled={updating}
              >
                Cancel
              </button>
              <button
                type="button"
                className="sa-btn sa-btn-primary sec-modal-btn-submit"
                onClick={handleStructuredFlagSubmit}
                disabled={updating || !flagReason.trim()}
              >
                <Flag size={15} />
                <span>{updating ? 'Submitting Flag…' : 'Submit Flag to Admin'}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Admin Quick IP Block Modal */}
      {showBlockIpModal && (
        <div
          className="sec-modal-backdrop"
          onClick={() => !updating && setShowBlockIpModal(false)}
          role="dialog"
          aria-modal="true"
        >
          <div className="sec-modal-card sec-flag-modal" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div className="sec-modal-header-left">
                <div className="sec-modal-icon-badge danger">
                  <Ban size={18} />
                </div>
                <div className="sec-modal-title-group">
                  <h3 className="sec-modal-title">Authorize Source IP Restriction</h3>
                  <p className="sec-modal-subtitle">
                    Deploy network-level restriction across protected applications.
                  </p>
                </div>
              </div>
              <button
                type="button"
                className="sec-modal-close"
                onClick={() => !updating && setShowBlockIpModal(false)}
                disabled={updating}
              >
                <X size={16} />
              </button>
            </div>

            <div className="sec-modal-body">
              {error && (
                <div className="sa-alert sa-alert-error" style={{ marginBottom: 12 }}>
                  <AlertTriangle size={15} />
                  <span>{error}</span>
                </div>
              )}

              {/* Active Duplicate Restriction Info Card */}
              {conflictBlock && (
                <div className="sec-conflict-card">
                  <div className="sec-conflict-header">
                    <ShieldAlert size={16} />
                    <span>Existing Active Restriction Found</span>
                  </div>
                  <div className="sec-conflict-grid">
                    <div>Target: <strong>{conflictBlock.target_value || event.ip_address}</strong></div>
                    <div>Scope: <strong>{conflictBlock.website_name || conflictBlock.website_id || 'All Tenant Apps'}</strong></div>
                    <div>Status: <strong>{conflictBlock.sync_status || 'ACTIVE'}</strong></div>
                    <div>Expiry: <strong>{conflictBlock.expires_at ? formatTime(conflictBlock.expires_at) : 'Permanent'}</strong></div>
                  </div>
                  <button
                    type="button"
                    className="sec-conflict-action"
                    onClick={() => {
                      setShowBlockIpModal(false);
                      if (onClose) onClose();
                      navigate('/security/blocked-entities');
                    }}
                  >
                    <span>Manage / Unblock in Blocked Entities</span>
                    <ArrowRight size={14} />
                  </button>
                </div>
              )}

              {/* Context strip */}
              <div className="sec-flag-context-strip">
                <div className="sec-flag-ctx-cell">
                  <span className="sec-flag-ctx-label">Target IP</span>
                  <span className="sec-flag-ctx-val mono">{event.ip_address}</span>
                </div>
                <div className="sec-flag-ctx-cell">
                  <span className="sec-flag-ctx-label">Protected Scope</span>
                  <span className="sec-flag-ctx-val">{event.website_name || event.website_id || 'All Apps'}</span>
                </div>
                <div className="sec-flag-ctx-cell">
                  <span className="sec-flag-ctx-label">Associated Event</span>
                  <span className="sec-flag-ctx-val mono">{displayId}</span>
                </div>
              </div>

              <div className="sec-modal-form-grid">
                {/* Duration */}
                <div className="sec-form-group">
                  <label htmlFor="drawer-ip-block-duration" className="sec-form-label">
                    Restriction Duration <span className="sec-req-star">*</span>
                  </label>
                  <div className="sec-select-wrap">
                    <select
                      id="drawer-ip-block-duration"
                      className="sec-modal-select"
                      value={blockDuration}
                      onChange={(e) => setBlockDuration(e.target.value)}
                      disabled={updating}
                    >
                      <option value="0.25">⏱️ 15 Minutes (Rapid Cool-off)</option>
                      <option value="0.5">⏱️ 30 Minutes</option>
                      <option value="1">⏱️ 1 Hour</option>
                      <option value="24">📅 24 Hours (1 Day - Standard)</option>
                      <option value="168">📅 7 Days</option>
                      <option value="PERMANENT">⛔ Permanent Block (Explicit authorization)</option>
                    </select>
                  </div>
                </div>

                {/* Justification */}
                <div className="sec-form-group">
                  <label htmlFor="drawer-ip-block-reason" className="sec-form-label">
                    Administrative Justification / Reason <span className="sec-req-star">*</span>
                  </label>
                  <textarea
                    id="drawer-ip-block-reason"
                    className="sec-modal-textarea reason"
                    placeholder="e.g., Confirmed brute-force attack origin targeting authentication endpoints."
                    value={blockReason}
                    onChange={(e) => setBlockReason(e.target.value)}
                    disabled={updating}
                    autoFocus
                  />
                </div>
              </div>
            </div>

            <div className="sec-modal-footer">
              <button
                type="button"
                className="sa-btn sa-btn-subtle sec-modal-btn-cancel"
                onClick={() => setShowBlockIpModal(false)}
                disabled={updating}
              >
                Cancel
              </button>
              <button
                type="button"
                className="sa-btn sec-modal-btn-submit"
                style={{ background: '#FF3D4F', color: '#FFFFFF', border: 'none' }}
                onClick={handleBlockIpSubmit}
                disabled={updating || !blockReason.trim()}
              >
                <Ban size={15} />
                <span>{updating ? 'Authorizing Block…' : 'Confirm & Block IP'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
