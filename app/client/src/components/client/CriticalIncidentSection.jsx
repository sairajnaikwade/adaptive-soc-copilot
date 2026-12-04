import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  Clock,
  CheckCircle2,
  Lock,
  Unlock,
  User,
  Globe,
  ArrowRight,
  Shield,
  Activity,
  Flame,
  AlertCircle,
  Eye,
  Check,
  Crosshair,
  RefreshCw,
  X,
} from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
import CriticalCountdownTimer from './CriticalCountdownTimer';
import {
  acknowledgeIncident,
  blockIncidentAccount,
  unblockIncidentAccount,
  releaseIncidentHoneypot,
  divertIncidentToHoneypot,
} from '../../services/securityApi';

/**
 * ElapsedTimeBadge
 * Live timer showing elapsed time since exact-session diversion into Honeypot
 */
function ElapsedTimeBadge({ timestamp }) {
  const [elapsed, setElapsed] = useState('00:00');

  useEffect(() => {
    function calculateElapsed() {
      if (!timestamp) return '00:00';
      const startMs = new Date(timestamp).getTime();
      if (isNaN(startMs)) return '00:00';
      const diffSec = Math.max(0, Math.floor((Date.now() - startMs) / 1000));
      const mins = Math.floor(diffSec / 60);
      const secs = diffSec % 60;
      return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
    }

    setElapsed(calculateElapsed());
    const timer = setInterval(() => {
      setElapsed(calculateElapsed());
    }, 1000);

    return () => clearInterval(timer);
  }, [timestamp]);

  return (
    <div
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 6,
        padding: '4px 10px',
        borderRadius: 6,
        background: 'rgba(255, 61, 79, 0.15)',
        border: '1px solid rgba(255, 61, 79, 0.45)',
        color: '#FF647C',
        fontWeight: 800,
        fontSize: '0.82rem',
        letterSpacing: '0.04em',
        fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
        boxShadow: '0 0 10px rgba(255, 61, 79, 0.25)',
      }}
      title={`Active Honeypot Session Duration: ${elapsed} elapsed since ERP diversion`}
    >
      <Clock size={13} strokeWidth={2.4} />
      <span>{elapsed}</span>
      <span style={{ fontSize: '0.68rem', fontWeight: 600, opacity: 0.85 }}>HONEYPOT DURATION</span>
    </div>
  );
}

/**
 * Derives user-friendly category name mapped to the five agreed categories
 */
function getIncidentCategory(inc, evidenceObj) {
  const evType = (
    evidenceObj.event_type ||
    evidenceObj.eventType ||
    inc.event_type ||
    inc.title ||
    ''
  ).toUpperCase();

  if (
    evType.includes('MARKS') ||
    evType.includes('ATTENDANCE') ||
    evType.includes('EXAM_RESULT') ||
    evType.includes('STUDENT')
  ) {
    return 'Academic Integrity';
  }
  if (
    evType.includes('FEE') ||
    evType.includes('PAYMENT') ||
    evType.includes('FINANCIAL')
  ) {
    return 'Financial Security';
  }
  if (
    evType.includes('DOCUMENT') ||
    evType.includes('QUESTION_PAPER')
  ) {
    return 'Document Security';
  }
  if (
    evType.includes('LOGIN') ||
    evType.includes('AUTH') ||
    evType.includes('BRUTE_FORCE')
  ) {
    return 'Authentication Security';
  }
  if (
    evType.includes('ADMIN_ACCESS') ||
    evType.includes('STAFF_ACCESS') ||
    evType.includes('PRIVILEGE') ||
    evType.includes('API_ACCESS')
  ) {
    return 'Unauthorized Access';
  }
  return evidenceObj.category || 'Academic Integrity';
}

export default function CriticalIncidentSection({
  stats = {},
  incidents = [],
  user = {},
  onActionComplete,
}) {
  const navigate = useNavigate();
  const isAdmin = user?.role === 'ADMIN';
  const isAnalyst = user?.role === 'ANALYST';

  const [acknowledgingId, setAcknowledgingId] = useState(null);
  const [releasingId, setReleasingId] = useState(null);
  const [blockingId, setBlockingId] = useState(null);
  const [unblockingId, setUnblockingId] = useState(null);
  const [actionMessage, setActionMessage] = useState(null);
  const [completedIncidentIds, setCompletedIncidentIds] = useState(new Set());

  // Manual Honeypot Diversion Modal State
  const [divertModalIncident, setDivertModalIncident] = useState(null);
  const [diverting, setDiverting] = useState(false);
  const [divertReason, setDivertReason] = useState('Critical security tampering containment authorized by Analyst');
  const [divertError, setDivertError] = useState(null);

  // ---------------------------------------------------------------------------
  // 1. DISPLAY RULES
  // Show cards in the Honeypot Response section ONLY for:
  // - Eligible incidents with an active 60-second automated acknowledgement countdown.
  // - Incidents successfully diverted to Honeypot and awaiting Analyst release.
  //
  // Do NOT show:
  // - Completed/handled incidents (RELEASED, RESOLVED, BLOCKED).
  // - Detection-only incidents.
  // - Normal login/logout events.
  // - Brute-force alerts without confirmed Honeypot eligibility.
  // - Student deletion or record-access alerts.
  // - Conditional investigation events that have not entered the automated countdown.
  // - Historical or resolved incidents.
  // ---------------------------------------------------------------------------
  const activeHoneypotIncidents = incidents.filter((inc) => {
    // Immediate removal if completed locally upon confirmed ERP success
    if (completedIncidentIds.has(inc.id) || completedIncidentIds.has(inc.incident_id)) {
      return false;
    }

    let evidenceObj = {};
    try {
      evidenceObj = typeof inc.evidence === 'string' ? JSON.parse(inc.evidence || '{}') : (inc.evidence || {});
    } catch {
      evidenceObj = {};
    }

    let divDetails = {};
    try {
      divDetails = typeof inc.diversion_details === 'string' ? JSON.parse(inc.diversion_details || '{}') : (inc.diversion_details || {});
    } catch {
      divDetails = {};
    }

    // Exclude historical audit cases
    const isHistorical =
      inc.incident_id === 'INC-AUDIT-001' ||
      (inc.title || '').includes('Historical') ||
      evidenceObj.historical_test_case === true;
    if (isHistorical) return false;

    // Exclude resolved, released, or confirmed blocked incidents
    if (
      inc.status === 'RESOLVED' ||
      inc.status === 'RELEASED' ||
      inc.status === 'BLOCKED' ||
      inc.status === 'MANUALLY_BLOCKED' ||
      inc.status === 'AUTO_BLOCKED' ||
      inc.diversion_status === 'RELEASED'
    ) {
      return false;
    }

    // Exclude acknowledged incidents (countdown has been stopped)
    if (inc.status === 'ACKNOWLEDGED' || inc.diversion_status === 'CANCELLED') {
      return false;
    }

    // Condition 1: Eligible incidents with active 60-second automated acknowledgement countdown
    const isPending = inc.status === 'PENDING_ACKNOWLEDGEMENT';
    const isDetectionOnly =
      evidenceObj.detection_only === true ||
      evidenceObj.auto_diversion_eligible === false;
    const hasDeadline = Boolean(inc.acknowledgement_deadline);

    if (isPending && !isDetectionOnly && hasDeadline) {
      return true;
    }

    // Condition 2: Incidents successfully diverted to Honeypot and awaiting Analyst release
    // (Only after ERP confirms successful diversion; never based on SOC dispatch alone)
    const isDivertedState =
      inc.status === 'DIVERTED_TO_HONEYPOT' ||
      inc.diversion_status === 'DIVERTED';

    const erpConfirmed =
      inc.erp_confirmation_status === 'CONFIRMED' ||
      divDetails.erp_confirmation_status === 'CONFIRMED' ||
      divDetails.erp_response?.success === true;

    if (isDivertedState && erpConfirmed) {
      return true;
    }

    return false;
  });

  // ---------------------------------------------------------------------------
  // Action Handlers
  // ---------------------------------------------------------------------------
  async function handleAcknowledge(incidentId, andInvestigate = false) {
    setAcknowledgingId(incidentId);
    setActionMessage(null);
    try {
      const res = await acknowledgeIncident(incidentId);
      if (res.ok && res.data?.success) {
        setCompletedIncidentIds((prev) => new Set(prev).add(incidentId));
        setActionMessage({
          type: 'success',
          text: `Incident ${res.data.incident?.incident_id || ''} acknowledged. Automatic 60-second Honeypot diversion cancelled.`,
        });
        if (onActionComplete) onActionComplete();
        if (andInvestigate) {
          navigate(`/security/incidents/${incidentId}`);
        }
      } else {
        setActionMessage({
          type: 'error',
          text: res.data?.error || 'Failed to acknowledge incident.',
        });
      }
    } catch {
      setActionMessage({ type: 'error', text: 'Network error acknowledging incident.' });
    } finally {
      setAcknowledgingId(null);
    }
  }

  async function handleStopHoneypot(incidentId, sessionId, targetUser) {
    if (!isAdmin && !isAnalyst) {
      alert('Only Client Administrators or Security Analysts may release Honeypot sessions.');
      return;
    }

    const reason = window.prompt(
      `Enter justification for releasing session from Honeypot containment for account '${targetUser}':`,
      'Analyst investigation completed; session remediation confirmed'
    );
    if (!reason || reason.trim().length === 0) return;

    setReleasingId(incidentId);
    setActionMessage(null);

    try {
      const res = await releaseIncidentHoneypot(incidentId, {
        reason: reason.trim(),
        session_id: sessionId,
      });

      if (res.ok && res.data?.success) {
        // Immediately remove card upon confirmed ERP release
        setCompletedIncidentIds((prev) => new Set(prev).add(incidentId));
        setActionMessage({
          type: 'success',
          text: `Honeypot containment successfully released and confirmed by ERP. Access restored for session '${sessionId || 'active session'}'.`,
        });
        // Background refresh to maintain consistency
        if (onActionComplete) onActionComplete();
      } else {
        // Keep card visible on failure and show error
        setActionMessage({
          type: 'error',
          text: res.data?.error || 'ERP response API failed or refused to release Honeypot session.',
        });
      }
    } catch {
      setActionMessage({ type: 'error', text: 'Network error executing Honeypot release.' });
    } finally {
      setReleasingId(null);
    }
  }

  // ---------------------------------------------------------------------------
  // Manual Honeypot Diversion Handlers
  // ---------------------------------------------------------------------------
  function openDivertModal(inc) {
    if (!isAdmin && !isAnalyst) {
      alert('Only Client Administrators or Security Analysts may divert sessions to Honeypot.');
      return;
    }
    setDivertModalIncident(inc);
    setDivertReason(`Containment and session deception for ${inc.incident_id || 'incident'}`);
    setDivertError(null);
  }

  async function handleConfirmDivert() {
    if (!divertModalIncident || diverting) return;
    const inc = divertModalIncident;

    let evidenceObj = {};
    try {
      evidenceObj = typeof inc.evidence === 'string' ? JSON.parse(inc.evidence || '{}') : (inc.evidence || {});
    } catch {
      evidenceObj = {};
    }

    const sessionId = (
      evidenceObj.active_session_id ||
      evidenceObj.session_id ||
      evidenceObj.session_identifier ||
      evidenceObj.correlated_session_id ||
      evidenceObj.actor?.session_id ||
      ''
    ).trim();

    if (!sessionId) {
      setDivertError('Cannot divert: No active ERP session identified for this alert.');
      return;
    }

    const trimmedReason = divertReason.trim();
    if (!trimmedReason) {
      setDivertError('Please provide a justification for redirecting this session to Honeypot.');
      return;
    }

    setDiverting(true);
    setDivertError(null);
    setActionMessage(null);

    try {
      const res = await divertIncidentToHoneypot(inc.id, {
        reason: trimmedReason,
        session_id: sessionId,
      });

      if (res.ok && res.data?.success) {
        setDivertModalIncident(null);
        setDivertError(null);
        setActionMessage({
          type: 'success',
          text: `Honeypot diversion confirmed by ERP (Status: APPLIED). Session '${sessionId}' successfully diverted to decoy portal.`,
        });
        if (onActionComplete) onActionComplete();
      } else {
        const errMsg = res.data?.error || res.data?.message || 'ERP response API failed or refused diversion.';
        setDivertError(errMsg);
      }
    } catch {
      setDivertError('Network error dispatching signed Honeypot diversion to ERP.');
    } finally {
      setDiverting(false);
    }
  }

  async function handleManualBlock(incidentId, externalUserId) {
    if (!isAdmin) {
      alert('Only Client Administrators have authority to block user accounts.');
      return;
    }
    const reason = window.prompt(
      `Enter justification for blocking user account '${externalUserId}':`,
      'Security incident mitigation authorized by Client Admin'
    );
    if (!reason || reason.trim().length === 0) return;

    setBlockingId(incidentId);
    setActionMessage(null);
    try {
      const res = await blockIncidentAccount(incidentId, {
        reason: reason.trim(),
        duration_hours: 24,
        is_permanent: false,
      });
      if (res.ok && res.data?.success) {
        // Immediately remove card upon confirmed ERP block
        setCompletedIncidentIds((prev) => new Set(prev).add(incidentId));
        setActionMessage({
          type: 'success',
          text: `Account '${externalUserId}' successfully blocked and confirmed by ERP response API.`,
        });
        // Background refresh to maintain consistency
        if (onActionComplete) onActionComplete();
      } else {
        // Keep card visible on failure and show error
        setActionMessage({
          type: 'error',
          text: res.data?.error || 'ERP response API failed or refused to block account.',
        });
      }
    } catch {
      setActionMessage({ type: 'error', text: 'Network error executing manual block.' });
    } finally {
      setBlockingId(null);
    }
  }

  async function handleManualUnblock(incidentId, externalUserId) {
    if (!isAdmin) {
      alert('Only Client Administrators have authority to unblock user accounts.');
      return;
    }
    const reason = window.prompt(
      `Enter justification for unblocking user account '${externalUserId}':`,
      'Investigation complete; threat contained'
    );
    if (!reason || reason.trim().length === 0) return;

    setUnblockingId(incidentId);
    setActionMessage(null);
    try {
      const res = await unblockIncidentAccount(incidentId, { reason: reason.trim() });
      if (res.ok && res.data?.success) {
        setActionMessage({
          type: 'success',
          text: `Account '${externalUserId}' unblocked and confirmed by ERP.`,
        });
        if (onActionComplete) onActionComplete();
      } else {
        setActionMessage({
          type: 'error',
          text: res.data?.error || 'ERP response API failed to unblock account.',
        });
      }
    } catch {
      setActionMessage({ type: 'error', text: 'Network error executing unblock.' });
    } finally {
      setUnblockingId(null);
    }
  }

  return (
    <section className="client-card critical-incident-section" aria-label="Honeypot Response Workflow">
      {/* Header */}
      <div className="client-card-header" style={{ borderBottom: '1px solid rgba(255, 61, 79, 0.25)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div
            style={{
              width: 36,
              height: 36,
              borderRadius: 8,
              background: 'rgba(255, 61, 79, 0.15)',
              border: '1px solid rgba(255, 61, 79, 0.4)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#FF3D4F',
            }}
          >
            <ShieldAlert size={18} />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <h2 className="client-card-title" style={{ color: '#F0FAF5', margin: 0 }}>
                Honeypot Incident Response &amp; Session Deception
              </h2>
              {stats.pendingAcknowledgement > 0 && (
                <span
                  style={{
                    background: '#FF3D4F',
                    color: '#FFF',
                    fontSize: '0.68rem',
                    fontWeight: 800,
                    padding: '2px 8px',
                    borderRadius: 10,
                    letterSpacing: '0.04em',
                    animation: 'pulse 1.8s infinite',
                  }}
                >
                  {stats.pendingAcknowledgement} PENDING ACTION
                </span>
              )}
            </div>
            <p className="client-card-subtitle" style={{ color: '#A0B5AA', margin: '2px 0 0', fontSize: '0.8rem' }}>
              Autonomous 60-second acknowledgement countdown and confirmed ERP decoy session containment
            </p>
          </div>
        </div>

        <Link
          to="/security/incidents"
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 6,
            color: '#00FF88',
            fontSize: '0.82rem',
            fontWeight: 700,
            textDecoration: 'none',
          }}
        >
          <span>View All Cases</span>
          <ArrowRight size={14} />
        </Link>
      </div>

      <div style={{ padding: '20px' }}>
        {/* Action Notification Banner */}
        {actionMessage && (
          <div
            style={{
              padding: '12px 16px',
              borderRadius: 8,
              marginBottom: 16,
              fontSize: '0.85rem',
              fontWeight: 600,
              display: 'flex',
              alignItems: 'center',
              gap: 10,
              background: actionMessage.type === 'success' ? 'rgba(0, 230, 118, 0.12)' : 'rgba(255, 61, 79, 0.15)',
              border: `1px solid ${actionMessage.type === 'success' ? 'rgba(0, 230, 118, 0.35)' : 'rgba(255, 61, 79, 0.4)'}`,
              color: actionMessage.type === 'success' ? '#00FF88' : '#FF3D4F',
            }}
          >
            {actionMessage.type === 'success' ? <CheckCircle2 size={16} /> : <AlertCircle size={16} />}
            <span>{actionMessage.text}</span>
          </div>
        )}

        {/* 6 Metric Counter Tiles */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))',
            gap: 12,
            marginBottom: 20,
          }}
        >
          {/* 1. Critical Incidents */}
          <div
            style={{
              background: 'rgba(2, 13, 8, 0.75)',
              border: '1px solid rgba(255, 61, 79, 0.3)',
              borderRadius: 8,
              padding: '12px 14px',
            }}
          >
            <div style={{ fontSize: '0.68rem', fontWeight: 700, color: '#A0B5AA', letterSpacing: '0.08em' }}>
              CRITICAL CASES
            </div>
            <div style={{ fontSize: '1.4rem', fontWeight: 900, color: '#FF3D4F', marginTop: 4 }}>
              {stats.totalCritical || 0}
            </div>
          </div>

          {/* 2. Pending Acknowledgement */}
          <div
            style={{
              background: stats.pendingAcknowledgement > 0 ? 'rgba(255, 61, 79, 0.1)' : 'rgba(2, 13, 8, 0.75)',
              border: `1px solid ${stats.pendingAcknowledgement > 0 ? '#FF3D4F' : 'rgba(255, 176, 32, 0.3)'}`,
              borderRadius: 8,
              padding: '12px 14px',
            }}
          >
            <div style={{ fontSize: '0.68rem', fontWeight: 700, color: '#FFB020', letterSpacing: '0.08em' }}>
              PENDING 60s ACKNOWLEDGEMENT
            </div>
            <div style={{ fontSize: '1.4rem', fontWeight: 900, color: '#FFB020', marginTop: 4 }}>
              {stats.pendingAcknowledgement || 0}
            </div>
          </div>

          {/* 3. Acknowledged */}
          <div
            style={{
              background: 'rgba(2, 13, 8, 0.75)',
              border: '1px solid rgba(22, 184, 255, 0.3)',
              borderRadius: 8,
              padding: '12px 14px',
            }}
          >
            <div style={{ fontSize: '0.68rem', fontWeight: 700, color: '#16B8FF', letterSpacing: '0.08em' }}>
              ACKNOWLEDGED
            </div>
            <div style={{ fontSize: '1.4rem', fontWeight: 900, color: '#16B8FF', marginTop: 4 }}>
              {stats.acknowledgedCount || 0}
            </div>
          </div>

          {/* 4. Diverted to Honeypot */}
          <div
            style={{
              background: 'rgba(2, 13, 8, 0.75)',
              border: '1px solid rgba(255, 61, 79, 0.3)',
              borderRadius: 8,
              padding: '12px 14px',
            }}
          >
            <div style={{ fontSize: '0.68rem', fontWeight: 700, color: '#FF647C', letterSpacing: '0.08em' }}>
              DIVERTED TO HONEYPOT
            </div>
            <div style={{ fontSize: '1.4rem', fontWeight: 900, color: '#FF647C', marginTop: 4 }}>
              {stats.divertedCount || 0}
            </div>
          </div>

          {/* 5. Manual Blocks */}
          <div
            style={{
              background: 'rgba(2, 13, 8, 0.75)',
              border: '1px solid rgba(255, 176, 32, 0.3)',
              borderRadius: 8,
              padding: '12px 14px',
            }}
          >
            <div style={{ fontSize: '0.68rem', fontWeight: 700, color: '#FFB020', letterSpacing: '0.08em' }}>
              MANUAL BLOCKS
            </div>
            <div style={{ fontSize: '1.4rem', fontWeight: 900, color: '#FFB020', marginTop: 4 }}>
              {stats.manualBlockedCount || 0}
            </div>
          </div>

          {/* 6. Failed Responses */}
          <div
            style={{
              background: 'rgba(2, 13, 8, 0.75)',
              border: '1px solid rgba(160, 181, 170, 0.25)',
              borderRadius: 8,
              padding: '12px 14px',
            }}
          >
            <div style={{ fontSize: '0.68rem', fontWeight: 700, color: '#A0B5AA', letterSpacing: '0.08em' }}>
              RESPONSE FAILURES
            </div>
            <div style={{ fontSize: '1.4rem', fontWeight: 900, color: '#A0B5AA', marginTop: 4 }}>
              {stats.failedResponseCount || 0}
            </div>
          </div>
        </div>

        {/* Live Active Honeypot Cards */}
        {activeHoneypotIncidents.length === 0 ? (
          <div
            style={{
              padding: '24px',
              textAlign: 'center',
              background: 'rgba(2, 13, 8, 0.4)',
              border: '1px dashed rgba(0, 230, 118, 0.2)',
              borderRadius: 8,
              color: '#A0B5AA',
              fontSize: '0.85rem',
            }}
          >
            <CheckCircle2 size={24} style={{ color: '#00FF88', margin: '0 auto 8px', display: 'block' }} />
            <span>No active Honeypot response countdowns or active decoy sessions requiring action. All protected applications are within normal parameters.</span>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {activeHoneypotIncidents.slice(0, 5).map((inc) => {
              const isPending = inc.status === 'PENDING_ACKNOWLEDGEMENT';

              let evidenceObj = {};
              try {
                evidenceObj = typeof inc.evidence === 'string' ? JSON.parse(inc.evidence || '{}') : (inc.evidence || {});
              } catch {
                evidenceObj = {};
              }

              let divDetails = {};
              try {
                divDetails = typeof inc.diversion_details === 'string' ? JSON.parse(inc.diversion_details || '{}') : (inc.diversion_details || {});
              } catch {
                divDetails = {};
              }

              const erpConfirmed =
                inc.erp_confirmation_status === 'CONFIRMED' ||
                divDetails.erp_confirmation_status === 'CONFIRMED' ||
                divDetails.erp_response?.success === true;

              const isDivertedActive =
                (inc.status === 'DIVERTED_TO_HONEYPOT' || inc.diversion_status === 'DIVERTED') &&
                erpConfirmed;

              const extUser = inc.external_user_id || inc.target_user || 'Unknown User';
              const exactSessionId =
                divDetails.target_session ||
                divDetails.correlated_session ||
                evidenceObj.active_session_id ||
                evidenceObj.session_id ||
                evidenceObj.session_identifier ||
                evidenceObj.correlated_session_id ||
                evidenceObj.actor?.session_id ||
                inc.honeypot_session_id ||
                'Exact Active Session';

              const divertedAtTimestamp =
                inc.diverted_at ||
                divDetails.diverted_at ||
                divDetails.redirected_at ||
                inc.updated_at;

              const categoryName = getIncidentCategory(inc, evidenceObj);

              // Mutually Exclusive Status State (strictly one of):
              // PENDING_ACKNOWLEDGEMENT, ACKNOWLEDGED, DIVERTED_TO_HONEYPOT, DIVERSION_FAILED, RELEASED, RESOLVED
              let mutuallyExclusiveStatus = 'PENDING_ACKNOWLEDGEMENT';
              if (inc.status === 'RESOLVED' || inc.diversion_status === 'RELEASED') {
                mutuallyExclusiveStatus = 'RESOLVED';
              } else if (inc.status === 'RELEASED') {
                mutuallyExclusiveStatus = 'RELEASED';
              } else if (inc.status === 'ACKNOWLEDGED' || inc.diversion_status === 'CANCELLED') {
                mutuallyExclusiveStatus = 'ACKNOWLEDGED';
              } else if (isDivertedActive) {
                mutuallyExclusiveStatus = 'DIVERTED_TO_HONEYPOT';
              } else if (inc.status === 'DIVERSION_FAILED' || inc.diversion_status === 'FAILED') {
                mutuallyExclusiveStatus = 'DIVERSION_FAILED';
              } else if (isPending) {
                mutuallyExclusiveStatus = 'PENDING_ACKNOWLEDGEMENT';
              } else {
                mutuallyExclusiveStatus = inc.status || 'PENDING_ACKNOWLEDGEMENT';
              }

              return (
                <div
                  key={inc.id || inc.incident_id}
                  style={{
                    background: isPending
                      ? 'rgba(255, 61, 79, 0.06)'
                      : 'rgba(255, 61, 79, 0.03)',
                    border: `1px solid ${isPending ? 'rgba(255, 61, 79, 0.4)' : 'rgba(255, 100, 124, 0.4)'}`,
                    borderRadius: 8,
                    padding: '16px 18px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 12,
                  }}
                >
                  {/* Card Header */}
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <span
                        style={{
                          background: 'rgba(255, 61, 79, 0.18)',
                          color: '#FF3D4F',
                          fontSize: '0.72rem',
                          fontWeight: 800,
                          padding: '3px 8px',
                          borderRadius: 4,
                          border: '1px solid rgba(255, 61, 79, 0.4)',
                        }}
                      >
                        {inc.severity || 'CRITICAL'}
                      </span>
                      <span style={{ color: '#FFF', fontWeight: 800, fontSize: '0.9rem' }}>
                        {inc.incident_id}
                      </span>
                      <span style={{ color: '#6B8F75', fontSize: '0.8rem' }}>•</span>
                      <span style={{ color: '#00FF88', fontWeight: 600, fontSize: '0.82rem' }}>
                        {inc.website_name || inc.website_id}
                      </span>
                      <span style={{ color: '#6B8F75', fontSize: '0.8rem' }}>•</span>
                      <span style={{ color: '#16B8FF', fontWeight: 700, fontSize: '0.78rem' }}>
                        {categoryName}
                      </span>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      {/* Live 60s Countdown Timer ONLY during PENDING_ACKNOWLEDGEMENT */}
                      {isPending && inc.acknowledgement_deadline && (
                        <CriticalCountdownTimer
                          deadline={inc.acknowledgement_deadline}
                          status={inc.status}
                          onExpire={onActionComplete}
                        />
                      )}

                      {/* Live Elapsed Duration Timer ONLY after successful ERP diversion */}
                      {isDivertedActive && (
                        <ElapsedTimeBadge timestamp={divertedAtTimestamp} />
                      )}

                      {/* Mutually Exclusive Status Badge */}
                      {isPending && (
                        <span
                          style={{
                            background: 'rgba(255, 176, 32, 0.15)',
                            color: '#FFB020',
                            border: '1px solid rgba(255, 176, 32, 0.4)',
                            fontSize: '0.72rem',
                            fontWeight: 800,
                            padding: '3px 8px',
                            borderRadius: 4,
                          }}
                        >
                          PENDING ACKNOWLEDGEMENT
                        </span>
                      )}

                      {isDivertedActive && (
                        <span
                          style={{
                            background: 'rgba(255, 61, 79, 0.2)',
                            color: '#FF647C',
                            border: '1px solid rgba(255, 61, 79, 0.5)',
                            fontSize: '0.72rem',
                            fontWeight: 800,
                            padding: '3px 8px',
                            borderRadius: 4,
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 5,
                          }}
                        >
                          <span
                            style={{
                              width: 6,
                              height: 6,
                              borderRadius: '50%',
                              background: '#FF3D4F',
                              display: 'inline-block',
                            }}
                          />
                          HONEYPOT ACTIVE
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Incident Subject & Evidence */}
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: 16, alignItems: 'center' }}>
                    <div>
                      <div style={{ fontSize: '0.88rem', color: '#F0FAF5', fontWeight: 700, marginBottom: 4 }}>
                        {inc.title}
                      </div>
                      <div style={{ fontSize: '0.78rem', color: '#A0B5AA', lineHeight: 1.5 }}>
                        {inc.description}
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginTop: 8, fontSize: '0.75rem', color: '#6B8F75', flexWrap: 'wrap' }}>
                        <span>
                          Affected Account: <strong style={{ color: '#FFB020' }}>{extUser}</strong>
                        </span>
                        {isDivertedActive && (
                          <>
                            <span>•</span>
                            <span>
                              Exact Diverted Session: <strong style={{ color: '#FF647C', fontFamily: 'monospace' }}>{exactSessionId}</strong>
                            </span>
                          </>
                        )}
                        <span>•</span>
                        <span>
                          Risk Score: <strong style={{ color: '#FF3D4F' }}>{inc.risk_score || 85}/100</strong>
                        </span>
                        <span>•</span>
                        <span>
                          Status: <strong style={{ color: isDivertedActive ? '#FF647C' : '#FFB020' }}>{mutuallyExclusiveStatus}</strong>
                        </span>
                      </div>
                    </div>

                    {/* Actions Button Group */}
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      {/* PENDING_ACKNOWLEDGEMENT State Actions */}
                      {isPending && (
                        <>
                          <button
                            className="sa-btn sa-btn-primary"
                            style={{
                              background: '#00CC66',
                              borderColor: '#00CC66',
                              color: '#010705',
                              fontWeight: 800,
                              fontSize: '0.78rem',
                              padding: '6px 12px',
                            }}
                            onClick={() => handleAcknowledge(inc.id, true)}
                            disabled={acknowledgingId === inc.id}
                            title="Acknowledge incident, cancel automated 60s Honeypot diversion, and open investigation"
                          >
                            <Check size={14} />
                            <span>{acknowledgingId === inc.id ? 'Acknowledging...' : 'Acknowledge & Investigate'}</span>
                          </button>

                          <button
                            className="sa-btn"
                            style={{
                              background: 'rgba(0, 230, 118, 0.1)',
                              borderColor: 'rgba(0, 230, 118, 0.3)',
                              color: '#00FF88',
                              fontWeight: 700,
                              fontSize: '0.78rem',
                              padding: '6px 10px',
                            }}
                            onClick={() => handleAcknowledge(inc.id, false)}
                            disabled={acknowledgingId === inc.id}
                            title="Acknowledge incident and cancel automated 60s Honeypot diversion"
                          >
                            <span>Acknowledge Only</span>
                          </button>

                          {/* Manual Honeypot Diversion Button (Admin & Analyst) */}
                          {(isAdmin || isAnalyst) && (
                            <button
                              className="sa-btn"
                              style={{
                                background: 'rgba(255, 107, 0, 0.15)',
                                borderColor: 'rgba(255, 107, 0, 0.4)',
                                color: '#FF8800',
                                fontWeight: 700,
                                fontSize: '0.78rem',
                                padding: '6px 12px',
                              }}
                              onClick={() => openDivertModal(inc)}
                              title="Immediately divert this attacker's exact ERP session into Honeypot sandbox"
                            >
                              <Crosshair size={14} />
                              <span>Divert to Honeypot</span>
                            </button>
                          )}
                        </>
                      )}

                      {/* HONEYPOT ACTIVE State Actions */}
                      {isDivertedActive && (
                        <button
                          className="sa-btn"
                          style={{
                            background: 'rgba(0, 230, 118, 0.15)',
                            borderColor: 'rgba(0, 230, 118, 0.4)',
                            color: '#00FF88',
                            fontWeight: 700,
                            fontSize: '0.78rem',
                            padding: '6px 12px',
                            cursor: (isAdmin || isAnalyst) ? 'pointer' : 'not-allowed',
                            opacity: (isAdmin || isAnalyst) ? 1 : 0.6,
                          }}
                          onClick={() => handleStopHoneypot(inc.id, exactSessionId, extUser)}
                          disabled={releasingId === inc.id || (!isAdmin && !isAnalyst)}
                          title="Release exact diverted session from Honeypot containment and restore ERP access"
                        >
                          <Shield size={13} />
                          <span>{releasingId === inc.id ? 'Releasing...' : 'Stop Honeypot / Restore Access'}</span>
                        </button>
                      )}

                      {/* Investigate Link (Always Available) */}
                      <Link
                        to={`/security/incidents/${inc.id}`}
                        className="sa-btn"
                        style={{
                          background: 'rgba(255, 255, 255, 0.05)',
                          borderColor: 'rgba(255, 255, 255, 0.15)',
                          color: '#C0E8D0',
                          fontSize: '0.78rem',
                          padding: '6px 10px',
                        }}
                      >
                        <Eye size={13} />
                        <span>Investigate</span>
                      </Link>

                      {/* Manual Block Button (Client Admin Only, separate feature) */}
                      {isAdmin && inc.status !== 'MANUALLY_BLOCKED' && (
                        <button
                          className="sa-btn"
                          style={{
                            background: 'rgba(255, 61, 79, 0.15)',
                            borderColor: 'rgba(255, 61, 79, 0.4)',
                            color: '#FF3D4F',
                            fontWeight: 700,
                            fontSize: '0.78rem',
                            padding: '6px 12px',
                          }}
                          onClick={() => handleManualBlock(inc.id, extUser)}
                          disabled={blockingId === inc.id}
                          title="Manually block user account in ERP"
                        >
                          <Lock size={13} />
                          <span>{blockingId === inc.id ? 'Blocking...' : 'Block Account (Admin)'}</span>
                        </button>
                      )}

                      {/* Manual Unblock Button (Client Admin Only) */}
                      {isAdmin && inc.status === 'MANUALLY_BLOCKED' && (
                        <button
                          className="sa-btn"
                          style={{
                            background: 'rgba(0, 230, 118, 0.15)',
                            borderColor: 'rgba(0, 230, 118, 0.4)',
                            color: '#00FF88',
                            fontWeight: 700,
                            fontSize: '0.78rem',
                            padding: '6px 12px',
                          }}
                          onClick={() => handleManualUnblock(inc.id, extUser)}
                          disabled={unblockingId === inc.id}
                          title="Unblock user account in ERP"
                        >
                          <Unlock size={13} />
                          <span>{unblockingId === inc.id ? 'Unblocking...' : 'Unblock Account'}</span>
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Confirmation Modal for Manual Honeypot Diversion */}
      {divertModalIncident && (() => {
        const inc = divertModalIncident;
        let evidenceObj = {};
        try {
          evidenceObj = typeof inc.evidence === 'string' ? JSON.parse(inc.evidence || '{}') : (inc.evidence || {});
        } catch {
          evidenceObj = {};
        }
        const attackerEmail = inc.external_user_id || inc.target_user || 'Unknown User';
        const correlatedSession = (
          evidenceObj.active_session_id ||
          evidenceObj.session_id ||
          evidenceObj.session_identifier ||
          evidenceObj.correlated_session_id ||
          evidenceObj.actor?.session_id ||
          ''
        ).trim();
        const targetWebsite = inc.website_id || 'WEB-003';
        const incidentDesc = inc.description || inc.title || 'Unauthorized tampering detected';
        const hasSession = Boolean(correlatedSession);

        return (
          <div className="sec-modal-backdrop" onClick={() => !diverting && setDivertModalIncident(null)}>
            <div className="sec-modal-card" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 520 }}>
              {/* Modal Header */}
              <div className="sec-modal-header">
                <div className="sec-modal-title" style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#FF6B00' }}>
                  <Crosshair size={18} />
                  <span>Confirm Manual Honeypot Diversion</span>
                </div>
                <button
                  className="sec-modal-close"
                  onClick={() => !diverting && setDivertModalIncident(null)}
                  disabled={diverting}
                  aria-label="Close modal"
                >
                  <X size={16} />
                </button>
              </div>

              {/* Modal Body */}
              <div className="sec-modal-body">
                <p style={{ fontSize: '0.82rem', color: 'var(--sa-text-muted)', marginBottom: 14 }}>
                  Authorizing manual diversion will dispatch a cryptographically signed HMAC command to isolate the attacker's exact active session into the College ERP decoy portal.
                </p>

                {/* Details Summary Table */}
                <div style={{
                  background: 'rgba(0, 0, 0, 0.25)',
                  border: '1px solid rgba(255, 255, 255, 0.08)',
                  borderRadius: 6,
                  padding: '12px 14px',
                  marginBottom: 14,
                  fontSize: '0.8rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 8,
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: 'var(--sa-text-muted)' }}>Attacker Account:</span>
                    <strong style={{ color: '#00FF88', fontFamily: 'monospace' }}>{attackerEmail}</strong>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: 'var(--sa-text-muted)' }}>Correlated ERP Session:</span>
                    {hasSession ? (
                      <span style={{
                        color: '#FFB020',
                        fontFamily: 'monospace',
                        background: 'rgba(255, 176, 32, 0.1)',
                        padding: '2px 6px',
                        borderRadius: 4,
                        border: '1px solid rgba(255, 176, 32, 0.25)',
                      }}>
                        {correlatedSession}
                      </span>
                    ) : (
                      <span style={{ color: '#FF4D5E', fontWeight: 600 }}>
                        None correlated
                      </span>
                    )}
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: 'var(--sa-text-muted)' }}>Target Tenant:</span>
                    <span style={{ color: '#F0FAF5', fontWeight: 600 }}>{targetWebsite} (College ERP)</span>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
                    <span style={{ color: 'var(--sa-text-muted)', flexShrink: 0 }}>Description:</span>
                    <span style={{ color: '#F0FAF5', textAlign: 'right' }}>{incidentDesc}</span>
                  </div>
                </div>

                {/* Warning when no active session exists */}
                {!hasSession && (
                  <div style={{
                    padding: '10px 12px',
                    background: 'rgba(255, 61, 79, 0.12)',
                    border: '1px solid rgba(255, 61, 79, 0.3)',
                    borderRadius: 6,
                    color: '#FF647C',
                    fontSize: '0.78rem',
                    marginBottom: 14,
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 8,
                  }}>
                    <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                    <div>
                      <strong>Cannot divert:</strong> No active ERP session was identified for this incident. An exact active session ID is required to isolate the session without affecting real users.
                    </div>
                  </div>
                )}

                {/* Error Banner with Retry Option */}
                {divertError && (
                  <div style={{
                    padding: '10px 12px',
                    background: 'rgba(255, 61, 79, 0.15)',
                    border: '1px solid #FF3D4F',
                    borderRadius: 6,
                    color: '#FF647C',
                    fontSize: '0.78rem',
                    marginBottom: 14,
                  }}>
                    <div style={{ fontWeight: 700, marginBottom: 2 }}>Diversion Failed</div>
                    <div>{divertError}</div>
                  </div>
                )}

                {/* Justification Textarea */}
                <div className="sec-form-group">
                  <label style={{ fontSize: '0.78rem', color: '#C0E8D0', fontWeight: 600, marginBottom: 4, display: 'block' }}>
                    Diversion Justification / Security Reason
                  </label>
                  <textarea
                    className="sec-modal-textarea"
                    value={divertReason}
                    onChange={(e) => setDivertReason(e.target.value)}
                    placeholder="State the security reason for diverting this session to Honeypot..."
                    rows={2}
                    disabled={diverting || !hasSession}
                    style={{ width: '100%', resize: 'vertical' }}
                  />
                </div>
              </div>

              {/* Modal Footer */}
              <div className="sec-modal-footer">
                <button
                  className="sa-btn sa-btn-subtle"
                  onClick={() => setDivertModalIncident(null)}
                  disabled={diverting}
                >
                  Cancel
                </button>
                <button
                  className="sa-btn"
                  style={{
                    background: hasSession ? '#FF6B00' : 'rgba(255, 107, 0, 0.2)',
                    borderColor: hasSession ? '#FF6B00' : 'transparent',
                    color: '#FFFFFF',
                    fontWeight: 700,
                    cursor: (hasSession && !diverting) ? 'pointer' : 'not-allowed',
                  }}
                  onClick={handleConfirmDivert}
                  disabled={!hasSession || diverting || !divertReason.trim()}
                >
                  {diverting ? (
                    <>
                      <RefreshCw size={14} className="sa-spin" style={{ marginRight: 6 }} />
                      <span>Diverting Session to ERP...</span>
                    </>
                  ) : divertError ? (
                    <>
                      <RefreshCw size={14} style={{ marginRight: 6 }} />
                      <span>Retry Diversion</span>
                    </>
                  ) : (
                    <>
                      <Crosshair size={14} style={{ marginRight: 6 }} />
                      <span>Confirm Honeypot Diversion</span>
                    </>
                  )}
                </button>
              </div>
            </div>
          </div>
        );
      })()}
    </section>
  );
}
