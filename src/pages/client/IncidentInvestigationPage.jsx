import React, { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import {
  Shield, ShieldAlert, AlertTriangle, Activity, Clock, Globe, User, Terminal,
  FileText, Flag, CheckCircle2, Lock, ArrowLeft, Info, Layers, Eye, Flame,
  Send, X, ChevronRight, Gauge, Brain, Sparkles, GitCommit, Ban, ShieldOff,
  UserCheck, CornerDownRight, Check, Key, Mail, RefreshCw, AlertOctagon, Crosshair,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import CriticalCountdownTimer from '../../components/client/CriticalCountdownTimer';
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
  acknowledgeIncident,
  blockIncidentAccount,
  unblockIncidentAccount,
  divertIncidentToHoneypot,
  releaseIncidentHoneypot,
  fetchIncidentResponses,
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
  PENDING_ACKNOWLEDGEMENT: { bg: 'rgba(255, 61, 79, 0.25)', color: '#FF3D4F', label: 'PENDING ACKNOWLEDGEMENT' },
  ACKNOWLEDGED: { bg: 'rgba(22, 184, 255, 0.2)', color: '#16B8FF', label: 'ACKNOWLEDGED' },
  AUTO_BLOCKED: { bg: 'rgba(255, 61, 79, 0.3)', color: '#FF3D4F', label: 'LEGACY BLOCKED' },
  MANUALLY_BLOCKED: { bg: 'rgba(255, 176, 32, 0.25)', color: '#FFB020', label: 'MANUALLY BLOCKED' },
  BLOCK_FAILED: { bg: 'rgba(255, 61, 79, 0.4)', color: '#FF3D4F', label: 'BLOCK FAILED' },
  BLOCKED: { bg: 'rgba(255, 61, 79, 0.3)', color: '#FF3D4F', label: 'BLOCKED' },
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
  const [responses, setResponses] = useState([]);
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

  // Critical Incident Response State
  const [acknowledging, setAcknowledging] = useState(false);
  const [blockingAccount, setBlockingAccount] = useState(false);
  const [unblockingAccount, setUnblockingAccount] = useState(false);
  const [showBlockAccountModal, setShowBlockAccountModal] = useState(false);
  const [showUnblockAccountModal, setShowUnblockAccountModal] = useState(false);
  const [accountBlockReason, setAccountBlockReason] = useState('');
  const [accountUnblockReason, setAccountUnblockReason] = useState('');
  const [blockModalError, setBlockModalError] = useState(null);
  const [unblockModalError, setUnblockModalError] = useState(null);

  // Honeypot Response State
  const [diverting, setDiverting] = useState(false);
  const [showDivertModal, setShowDivertModal] = useState(false);
  const [divertReason, setDivertReason] = useState('');
  const [divertModalError, setDivertModalError] = useState(null);

  // Honeypot Release State
  const [releasingHoneypot, setReleasingHoneypot] = useState(false);
  const [showReleaseModal, setShowReleaseModal] = useState(false);
  const [releaseReason, setReleaseReason] = useState('');
  const [releaseModalError, setReleaseModalError] = useState(null);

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
        setResponses(incRes.data.responses || []);
        setLoading(false);

        // Also fetch response history if not included
        if (!incRes.data.responses) {
          fetchIncidentResponses(id).then(rRes => {
            if (rRes.ok && rRes.data?.responses) {
              setResponses(rRes.data.responses);
            }
          }).catch(() => {});
        }
        return;
      }

      // 2. Fallback: query as single security event
      const [evRes, tlRes, notesRes, respRes] = await Promise.all([
        fetchSecurityEventById(id),
        fetchEventTimeline(id),
        fetchInvestigationNotes(id),
        fetchIncidentResponses(id).catch(() => ({ ok: false })),
      ]);

      if (respRes.ok && respRes.data?.responses) {
        setResponses(respRes.data.responses);
      }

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
    const unsubSec = subscribeToRealtimeEvent('SECURITY_EVENT', () => loadIncidentData());
    const unsubCrit = subscribeToRealtimeEvent('CRITICAL_INCIDENT_CREATED', () => loadIncidentData());
    const unsubAck = subscribeToRealtimeEvent('CRITICAL_INCIDENT_ACKNOWLEDGED', () => loadIncidentData());
    const unsubBlk = subscribeToRealtimeEvent('CRITICAL_INCIDENT_BLOCKED', () => loadIncidentData());
    const unsubResp = subscribeToRealtimeEvent('RESPONSE_ACTION', () => loadIncidentData());
    return () => {
      unsubSec();
      unsubCrit();
      unsubAck();
      unsubBlk();
      unsubResp();
    };
  }, [loadIncidentData]);

  async function handleAcknowledge() {
    setAcknowledging(true);
    setActionMsg(null);
    try {
      const res = await acknowledgeIncident(incident?.id || id, 'Manual acknowledgement from incident forensic workbench');
      if (res.ok && res.data?.success) {
        setActionMsg({ type: 'success', text: 'Critical incident acknowledged. Countdown timer stopped.' });
        loadIncidentData();
      } else {
        setActionMsg({ type: 'error', text: res.data?.error || 'Failed to acknowledge incident.' });
      }
    } catch {
      setActionMsg({ type: 'error', text: 'Network error acknowledging incident.' });
    } finally {
      setAcknowledging(false);
    }
  }

  async function handleBlockAccountSubmit() {
    if (blockingAccount) return;
    const trimmedReason = accountBlockReason.trim();
    if (!trimmedReason) {
      setBlockModalError('Please provide a justification for blocking this account in the ERP application.');
      return;
    }
    setBlockingAccount(true);
    setBlockModalError(null);
    setActionMsg(null);
    try {
      const res = await blockIncidentAccount(incident?.id || id, { reason: trimmedReason });
      if (res.ok && res.data?.success) {
        setShowBlockAccountModal(false);
        setAccountBlockReason('');
        setBlockModalError(null);
        setActionMsg({ type: 'success', text: 'Account block command dispatched to target ERP application.' });
        loadIncidentData();
      } else {
        const errorText = res.data?.error || 'Failed to block account in ERP.';
        setBlockModalError(errorText);
      }
    } catch {
      setBlockModalError('Network error executing ERP account block.');
    } finally {
      setBlockingAccount(false);
    }
  }

  async function handleUnblockAccountSubmit() {
    if (unblockingAccount) return;
    const trimmedReason = accountUnblockReason.trim();
    if (!trimmedReason) {
      setUnblockModalError('Please provide a justification for unblocking this account.');
      return;
    }
    setUnblockingAccount(true);
    setUnblockModalError(null);
    setActionMsg(null);
    try {
      const res = await unblockIncidentAccount(incident?.id || id, { reason: trimmedReason });
      if (res.ok && res.data?.success) {
        setShowUnblockAccountModal(false);
        setAccountUnblockReason('');
        setUnblockModalError(null);
        setActionMsg({ type: 'success', text: 'Account unblock command dispatched to target ERP application.' });
        loadIncidentData();
      } else {
        const errorText = res.data?.error || 'Failed to unblock account in ERP.';
        setUnblockModalError(errorText);
      }
    } catch {
      setUnblockModalError('Network error executing ERP account unblock.');
    } finally {
      setUnblockingAccount(false);
    }
  }

  async function handleDivertToHoneypotSubmit() {
    if (diverting) return;
    const trimmedReason = divertReason.trim();
    if (!trimmedReason) {
      setDivertModalError('Please provide a justification for redirecting this session to Honeypot.');
      return;
    }
    setDiverting(true);
    setDivertModalError(null);
    setActionMsg(null);
    try {
      const res = await divertIncidentToHoneypot(incident?.id || id, { reason: trimmedReason });
      if (res.ok && res.data?.success) {
        setShowDivertModal(false);
        setDivertReason('');
        setDivertModalError(null);
        setActionMsg({
          type: 'success',
          text: `Suspicious session diverted to Honeypot decoy environment (HPS Session: ${res.data.honeypot_session?.session_id || 'Active'}).`,
        });
        loadIncidentData();
      } else {
        setDivertModalError(res.data?.error || 'Failed to divert session to Honeypot.');
      }
    } catch {
      setDivertModalError('Network error executing Honeypot diversion.');
    } finally {
      setDiverting(false);
    }
  }

  async function handleReleaseHoneypotSubmit() {
    if (releasingHoneypot) return;
    const trimmedReason = releaseReason.trim();
    if (!trimmedReason) {
      setReleaseModalError('Please provide a justification for releasing this session/account from Honeypot.');
      return;
    }
    setReleasingHoneypot(true);
    setReleaseModalError(null);
    setActionMsg(null);
    try {
      const res = await releaseIncidentHoneypot(incident?.id || id, { reason: trimmedReason });
      if (res.ok && res.data?.success) {
        setShowReleaseModal(false);
        setReleaseReason('');
        setReleaseModalError(null);
        setActionMsg({
          type: 'success',
          text: `Target session/account released from Honeypot decoy portal. Response command dispatched to ERP.`,
        });
        loadIncidentData();
      } else {
        setReleaseModalError(res.data?.error || 'Failed to release from Honeypot.');
      }
    } catch {
      setReleaseModalError('Network error executing Honeypot release.');
    } finally {
      setReleasingHoneypot(false);
    }
  }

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
              {/* Account Status Badge */}
              {incident.account_status === 'PENDING_VERIFICATION' ? (
                <span style={{
                  fontSize: '0.72rem',
                  fontWeight: 700,
                  padding: '2px 8px',
                  borderRadius: 4,
                  background: 'rgba(255, 176, 32, 0.25)',
                  color: '#FFB020',
                  border: '1px solid #FFB020',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 4
                }}>
                  <AlertOctagon size={11} />
                  ACCOUNT: PENDING VERIFICATION
                </span>
              ) : (
                <span style={{
                  fontSize: '0.72rem',
                  fontWeight: 700,
                  padding: '2px 8px',
                  borderRadius: 4,
                  background: (incident.account_status === 'BLOCKED' || incident.status === 'AUTO_BLOCKED' || incident.status === 'MANUALLY_BLOCKED' || incident.status === 'BLOCKED')
                    ? 'rgba(255, 61, 79, 0.25)'
                    : 'rgba(0, 230, 118, 0.2)',
                  color: (incident.account_status === 'BLOCKED' || incident.status === 'AUTO_BLOCKED' || incident.status === 'MANUALLY_BLOCKED' || incident.status === 'BLOCKED')
                    ? '#FF3D4F'
                    : '#00FF88',
                  border: `1px solid ${(incident.account_status === 'BLOCKED' || incident.status === 'AUTO_BLOCKED' || incident.status === 'MANUALLY_BLOCKED' || incident.status === 'BLOCKED') ? '#FF3D4F' : '#00FF88'}`,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 4
                }}>
                  {(incident.account_status === 'BLOCKED' || incident.status === 'AUTO_BLOCKED' || incident.status === 'MANUALLY_BLOCKED' || incident.status === 'BLOCKED') ? <Lock size={11} /> : <CheckCircle2 size={11} />}
                  ACCOUNT: {(incident.account_status === 'BLOCKED' || incident.status === 'AUTO_BLOCKED' || incident.status === 'MANUALLY_BLOCKED' || incident.status === 'BLOCKED') ? 'BLOCKED' : 'ACTIVE'}
                </span>
              )}
            </div>
            <h1 className="inv-header-title">
              {incident.incident_id === 'INC-AUDIT-001'
                ? '[Historical Audit Case] Legacy Deadline Verification Case'
                : incident.title}
            </h1>
            <div className="inv-header-meta">
              <span><User size={13} /> Target: <strong>{incident.external_user_id || incident.target_user || 'Unknown'}</strong></span>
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

        {/* Academic Integrity Incident Banner */}
        {(() => {
          let evidenceObj = {};
          try {
            evidenceObj = typeof incident.evidence === 'string' ? JSON.parse(incident.evidence || '{}') : (incident.evidence || {});
          } catch { evidenceObj = {}; }
          
          const isAcademic = evidenceObj?.category === 'ACADEMIC_INTEGRITY' || [
            'UNAUTHORIZED_MARKS_MODIFICATION',
            'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
            'BULK_MARKS_MODIFICATION',
            'BULK_ATTENDANCE_MODIFICATION',
            'UNAUTHORIZED_EXAM_RESULT_MODIFICATION',
            'UNAUTHORIZED_STUDENT_DELETION',
            'UNAUTHORIZED_STUDENT_RECORD_ACCESS',
          ].some(t => (incident.title || '').includes(t) || (incident.description || '').includes(t));

          if (!isAcademic) return null;

          return (
            <div style={{
              background: 'linear-gradient(135deg, rgba(255, 61, 79, 0.15) 0%, rgba(15, 5, 8, 0.95) 100%)',
              border: '1px solid rgba(255, 61, 79, 0.5)',
              borderRadius: 8,
              padding: '16px 20px',
              marginBottom: 20,
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 14, flexWrap: 'wrap', marginBottom: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <div style={{
                    width: 40,
                    height: 40,
                    borderRadius: 8,
                    background: 'rgba(255, 61, 79, 0.25)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: '#FF3D4F',
                  }}>
                    <ShieldAlert size={22} />
                  </div>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <h3 style={{ fontSize: '1rem', fontWeight: 800, color: '#FF4D5E', margin: 0 }}>
                        ACADEMIC INTEGRITY VIOLATION DETECTED
                      </h3>
                      <span style={{ fontSize: '0.68rem', padding: '2px 8px', borderRadius: 4, background: '#FF3D4F', color: '#fff', fontWeight: 800 }}>
                        CRITICAL SEVERITY
                      </span>
                      <span style={{ fontSize: '0.68rem', padding: '2px 8px', borderRadius: 4, background: 'rgba(22, 184, 255, 0.2)', color: '#16B8FF', fontWeight: 700 }}>
                        AUTO-BLOCK DISABLED
                      </span>
                    </div>
                    <p style={{ margin: '4px 0 0', fontSize: '0.82rem', color: '#c0d4ca' }}>
                      Per institutional security policy, automatic ERP account blocking is <strong>DISABLED</strong> for academic integrity events to permit thorough human investigation. Authorized Client Admins may manually execute containment actions if necessary.
                    </p>
                  </div>
                </div>
              </div>

              {/* Forensic Details Grid */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12, background: 'rgba(0,0,0,0.4)', padding: '12px 14px', borderRadius: 6, fontSize: '0.8rem' }}>
                <div>
                  <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', textTransform: 'uppercase', display: 'block' }}>Actor Account</span>
                  <strong className="mono" style={{ color: '#FFB020' }}>
                    {evidenceObj.actor?.email || evidenceObj.actor?.user_id || incident.external_user_id || incident.target_user || 'Unknown'}
                  </strong>
                </div>
                <div>
                  <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', textTransform: 'uppercase', display: 'block' }}>Target Student</span>
                  <strong className="mono" style={{ color: '#00FF88' }}>
                    {evidenceObj.target?.email || evidenceObj.target?.student_id || evidenceObj.targetStudent || '--'}
                  </strong>
                </div>
                <div>
                  <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', textTransform: 'uppercase', display: 'block' }}>Subject / Exam Context</span>
                  <strong className="mono" style={{ color: 'var(--sa-text)' }}>
                    {evidenceObj.subject || evidenceObj.examId || evidenceObj.record?.subject_id || '--'}
                  </strong>
                </div>
                {evidenceObj.totalRecords && (
                  <div>
                    <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', textTransform: 'uppercase', display: 'block' }}>Total Records</span>
                    <strong className="mono" style={{ color: '#FF3D4F' }}>
                      {evidenceObj.totalRecords} records affected
                    </strong>
                  </div>
                )}
              </div>

              {/* Before / After Evidence */}
              {evidenceObj.changes && (
                <div style={{ marginTop: 10, background: 'rgba(0,0,0,0.5)', padding: '10px 14px', borderRadius: 6, display: 'flex', alignItems: 'center', gap: 16, fontSize: '0.82rem' }}>
                  <span style={{ color: 'var(--sa-text-muted)', fontWeight: 600 }}>Forensic Evidence:</span>
                  <span style={{ color: 'var(--sa-text-sub)' }}>Field: <strong className="mono" style={{ color: 'var(--sa-text)' }}>{evidenceObj.changes.field || 'Record State'}</strong></span>
                  <span style={{ color: 'var(--sa-text-sub)' }}>Before: <span className="mono" style={{ background: 'rgba(255, 61, 79, 0.2)', color: '#FF8080', padding: '2px 6px', borderRadius: 4, fontWeight: 700 }}>{String(evidenceObj.changes.previous_value ?? evidenceObj.changes.before ?? 'N/A')}</span></span>
                  <span style={{ color: 'var(--sa-text-sub)' }}>After: <span className="mono" style={{ background: 'rgba(0, 255, 136, 0.2)', color: '#00FF88', padding: '2px 6px', borderRadius: 4, fontWeight: 700 }}>{String(evidenceObj.changes.new_value ?? evidenceObj.changes.after ?? 'N/A')}</span></span>
                </div>
              )}
            </div>
          );
        })()}

        {/* Financial Security Incident Banner */}
        {(() => {
          let evidenceObj = {};
          try {
            evidenceObj = typeof incident.evidence === 'string' ? JSON.parse(incident.evidence || '{}') : (incident.evidence || {});
          } catch { evidenceObj = {}; }

          const isFinancial = evidenceObj?.category === 'FINANCIAL_INTEGRITY' || [
            'FEE_STATUS_TAMPERING',
            'PAYMENT_TAMPERING',
            'UNAUTHORIZED_FEE_MODIFICATION',
            'UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION',
          ].some(t => (incident.title || '').includes(t) || (incident.description || '').includes(t));

          if (!isFinancial) return null;

          return (
            <div style={{
              background: 'linear-gradient(135deg, rgba(255, 176, 32, 0.15) 0%, rgba(18, 12, 3, 0.95) 100%)',
              border: '1px solid rgba(255, 176, 32, 0.5)',
              borderRadius: 8,
              padding: '16px 20px',
              marginBottom: 20,
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 14, flexWrap: 'wrap', marginBottom: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <div style={{
                    width: 40,
                    height: 40,
                    borderRadius: 8,
                    background: 'rgba(255, 176, 32, 0.25)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: '#FFB020',
                  }}>
                    <ShieldAlert size={22} />
                  </div>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <h3 style={{ fontSize: '1rem', fontWeight: 800, color: '#FFB020', margin: 0 }}>
                        FINANCIAL &amp; FEE INTEGRITY VIOLATION DETECTED
                      </h3>
                      <span style={{ fontSize: '0.68rem', padding: '2px 8px', borderRadius: 4, background: '#FFB020', color: '#000', fontWeight: 800 }}>
                        CRITICAL FINANCIAL THREAT
                      </span>
                      <span style={{ fontSize: '0.68rem', padding: '2px 8px', borderRadius: 4, background: 'rgba(22, 184, 255, 0.2)', color: '#16B8FF', fontWeight: 700 }}>
                        AUTO-BLOCK DISABLED
                      </span>
                    </div>
                    <p style={{ margin: '4px 0 0', fontSize: '0.82rem', color: '#c0d4ca' }}>
                      Unauthorized attempt to alter fee status, payment amount, or gateway verification. Auto-block countdown is disabled to allow human accounting verification.
                    </p>
                  </div>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12, background: 'rgba(0,0,0,0.4)', padding: '12px 14px', borderRadius: 6, fontSize: '0.8rem' }}>
                <div>
                  <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', textTransform: 'uppercase', display: 'block' }}>Actor Identity</span>
                  <strong className="mono" style={{ color: '#FFB020' }}>
                    {evidenceObj.actor?.user_id || incident.external_user_id || 'Unknown Actor'} ({evidenceObj.actor?.role || 'STUDENT'})
                  </strong>
                </div>
                <div>
                  <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', textTransform: 'uppercase', display: 'block' }}>Target Student</span>
                  <strong className="mono" style={{ color: '#00FF88' }}>
                    {evidenceObj.targetStudent || evidenceObj.target?.student_id || incident.target_user || '--'}
                  </strong>
                </div>
                <div>
                  <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', textTransform: 'uppercase', display: 'block' }}>Attempted Status Override</span>
                  <strong className="mono" style={{ color: '#FF4D5E' }}>
                    {evidenceObj.previousStatus || 'PENDING'} → {evidenceObj.attemptedStatus || 'PAID'}
                  </strong>
                </div>
                <div>
                  <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.72rem', textTransform: 'uppercase', display: 'block' }}>Attempted Amount</span>
                  <strong className="mono" style={{ color: '#FFB020' }}>
                    ₹{evidenceObj.previousAmount ?? 0} → ₹{evidenceObj.attemptedAmount ?? 65000}
                  </strong>
                </div>
              </div>
            </div>
          );
        })()}

        {/* Brute-Force Incident Banner */}
        {(() => {
          let evidenceObj = {};
          try {
            evidenceObj = typeof incident.evidence === 'string' ? JSON.parse(incident.evidence || '{}') : (incident.evidence || {});
          } catch { evidenceObj = {}; }

          const isBruteForce = evidenceObj?.category === 'BRUTE_FORCE' || (incident.title || '').includes('Brute-Force');
          if (!isBruteForce) return null;

          return (
            <div style={{
              background: 'linear-gradient(135deg, rgba(255, 77, 94, 0.18) 0%, rgba(20, 4, 6, 0.95) 100%)',
              border: '1px solid rgba(255, 77, 94, 0.5)',
              borderRadius: 8,
              padding: '16px 20px',
              marginBottom: 20,
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <ShieldAlert size={24} style={{ color: '#FF4D5E' }} />
                <div>
                  <h3 style={{ fontSize: '1rem', fontWeight: 800, color: '#FF4D5E', margin: 0 }}>
                    BRUTE-FORCE ATTACK DETECTED (&gt;10 ATTEMPTS / 30 SECONDS)
                  </h3>
                  <p style={{ margin: '4px 0 0', fontSize: '0.82rem', color: '#c0d4ca' }}>
                    High-velocity password cracking or credential stuffing attack. Triggered upon attempt #{evidenceObj.attemptCount || 11}.
                  </p>
                </div>
              </div>
            </div>
          );
        })()}

        {/* Critical Incident Workflow Banner */}
        {incident.status === 'PENDING_ACKNOWLEDGEMENT' && (
          <div style={{
            background: 'linear-gradient(135deg, rgba(255, 61, 79, 0.22) 0%, rgba(20, 2, 4, 0.95) 100%)',
            border: '1px solid rgba(255, 61, 79, 0.6)',
            borderRadius: 8,
            padding: '16px 20px',
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 16,
            flexWrap: 'wrap',
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
              <div style={{
                width: 44,
                height: 44,
                borderRadius: 8,
                background: 'rgba(255, 61, 79, 0.25)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#FF3D4F',
                flexShrink: 0,
              }}>
                <AlertTriangle size={24} />
              </div>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <h3 style={{ fontSize: '1.05rem', fontWeight: 800, color: '#FF4D5E', margin: 0 }}>
                    CRITICAL INCIDENT: ACTION REQUIRED
                  </h3>
                  <span style={{
                    fontSize: '0.72rem',
                    padding: '2px 8px',
                    borderRadius: 4,
                    background: 'rgba(255, 61, 79, 0.3)',
                    color: '#FFD2D7',
                    fontWeight: 700,
                  }}>
                    60-SECOND SLA
                  </span>
                </div>
                <p style={{ margin: '4px 0 0', fontSize: '0.82rem', color: '#FFD2D7', maxWidth: 640 }}>
                  An authorized Client Admin or Analyst must acknowledge this incident within <strong>60 seconds</strong>. If not acknowledged before the timer expires, account <strong>{incident.external_user_id || incident.target_user || 'associated user'}</strong> will be <strong>AUTOMATICALLY DIVERTED TO HONEYPOT</strong> in the target ERP application.
                </p>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
              <CriticalCountdownTimer deadline={incident.acknowledgement_deadline} onExpire={loadIncidentData} />
              <button
                className="sa-btn"
                style={{
                  background: '#00FF88',
                  color: '#010804',
                  fontWeight: 700,
                  padding: '8px 18px',
                  borderRadius: 6,
                  border: 'none',
                  cursor: acknowledging ? 'wait' : 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 6,
                }}
                disabled={acknowledging}
                onClick={handleAcknowledge}
              >
                <Check size={16} />
                <span>{acknowledging ? 'Acknowledging...' : 'Acknowledge Incident'}</span>
              </button>
            </div>
          </div>
        )}

        {incident.status === 'ACKNOWLEDGED' && (
          <div style={{
            background: 'rgba(22, 184, 255, 0.1)',
            border: '1px solid rgba(22, 184, 255, 0.4)',
            borderRadius: 8,
            padding: '14px 18px',
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 16,
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <CheckCircle2 size={22} style={{ color: '#16B8FF', flexShrink: 0 }} />
              <div>
                <strong style={{ color: '#16B8FF', fontSize: '0.9rem' }}>Critical Incident Acknowledged</strong>
                <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-sub)', marginTop: 2 }}>
                  Acknowledged by <strong>{incident.acknowledged_by_name || 'Authorized Responder'}</strong> at {formatTime(incident.acknowledged_at)}.
                  The automatic Honeypot diversion countdown has stopped. The incident remains active for forensic investigation.
                </div>
              </div>
            </div>
          </div>
        )}

        {incident.status === 'DIVERTED_TO_HONEYPOT' && (
          <div style={{
            background: 'rgba(255, 61, 79, 0.12)',
            border: '1px solid rgba(255, 61, 79, 0.45)',
            borderRadius: 8,
            padding: '14px 18px',
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 16,
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <Crosshair size={22} style={{ color: '#FF4D5E', flexShrink: 0 }} />
              <div>
                <strong style={{ color: '#FF4D5E', fontSize: '0.9rem' }}>
                  Suspicious Session Diverted to Honeypot Deception Environment
                </strong>
                <div style={{ fontSize: '0.8rem', color: '#FFD2D7', marginTop: 2 }}>
                  Adversary session for <strong>{incident.external_user_id || incident.target_user}</strong> has been isolated in the synthetic decoy ERP. Honeypot Session ID: <code>{incident.honeypot_session_id || 'Active'}</code>.
                </div>
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <button
                className="sa-btn"
                style={{
                  background: 'rgba(0, 230, 118, 0.15)',
                  border: '1px solid #00E676',
                  color: '#00E676',
                  fontSize: '0.8rem',
                  fontWeight: 700,
                }}
                onClick={() => {
                  setReleaseReason(`Analyst verified resolution for incident ${incident.incident_id}`);
                  setReleaseModalError(null);
                  setShowReleaseModal(true);
                }}
              >
                <UserCheck size={14} style={{ marginRight: 6 }} />
                <span>Release from Honeypot</span>
              </button>
              <Link
                to="/security/honeypot"
                className="sa-btn"
                style={{
                  background: 'rgba(255, 61, 79, 0.2)',
                  border: '1px solid #FF3D4F',
                  color: '#FF647C',
                  fontSize: '0.8rem',
                  fontWeight: 700,
                  textDecoration: 'none',
                }}
              >
                <Eye size={14} style={{ marginRight: 6 }} />
                <span>Inspect Honeypot Activity</span>
              </Link>
            </div>
          </div>
        )}

        {incident.status === 'DIVERSION_FAILED' && (
          <div style={{
            background: 'rgba(255, 176, 32, 0.12)',
            border: '1px solid rgba(255, 176, 32, 0.45)',
            borderRadius: 8,
            padding: '14px 18px',
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 16,
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <AlertTriangle size={22} style={{ color: '#FFB020', flexShrink: 0 }} />
              <div>
                <strong style={{ color: '#FFB020', fontSize: '0.9rem' }}>
                  Automatic Honeypot Diversion Unsuccessful
                </strong>
                <div style={{ fontSize: '0.8rem', color: '#FFF0D0', marginTop: 2 }}>
                  60-second response deadline elapsed with no active suspicious session found for <strong>{incident.external_user_id || incident.target_user}</strong>. Manual investigation required.
                </div>
              </div>
            </div>
          </div>
        )}

        {incident.account_status === 'BLOCKED' && (
          <div style={{
            background: 'rgba(255, 61, 79, 0.12)',
            border: '1px solid rgba(255, 61, 79, 0.45)',
            borderRadius: 8,
            padding: '14px 18px',
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 16,
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <Ban size={22} style={{ color: '#FF3D4F', flexShrink: 0 }} />
              <div>
                <strong style={{ color: '#FF3D4F', fontSize: '0.9rem' }}>
                  Account Blocked in ERP
                </strong>
                <div style={{ fontSize: '0.8rem', color: '#FFD2D7', marginTop: 2 }}>
                  Target Account: <strong>{incident.external_user_id || incident.target_user}</strong> has been restricted in <strong>{incident.website_name || incident.website_id}</strong>.
                  {incident.status === 'AUTO_BLOCKED' && ' (Legacy enforcement record: restricted prior to 60-second Honeypot policy migration).'}
                </div>
              </div>
            </div>

            {isAdmin && (
              <button
                className="sa-btn sa-btn-subtle"
                style={{
                  background: 'rgba(0, 230, 118, 0.15)',
                  border: '1px solid rgba(0, 230, 118, 0.4)',
                  color: '#00FF88',
                  padding: '7px 14px',
                  fontSize: '0.82rem',
                }}
                onClick={() => {
                  setAccountUnblockReason(`Incident ${incident.incident_id} mitigated and investigated`);
                  setUnblockModalError(null);
                  setShowUnblockAccountModal(true);
                }}
              >
                <ShieldOff size={14} style={{ marginRight: 6 }} />
                <span>Unblock ERP Account</span>
              </button>
            )}
          </div>
        )}

        {incident.account_status !== 'BLOCKED' && incident.response_status === 'UNBLOCKED' && (
          <div style={{
            background: 'rgba(0, 230, 118, 0.1)',
            border: '1px solid rgba(0, 230, 118, 0.4)',
            borderRadius: 8,
            padding: '14px 18px',
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            gap: 12,
          }}>
            <CheckCircle2 size={22} style={{ color: '#00FF88', flexShrink: 0 }} />
            <div>
              <strong style={{ color: '#00FF88', fontSize: '0.9rem' }}>Account Restored in ERP</strong>
              <div style={{ fontSize: '0.8rem', color: 'var(--sa-text)', marginTop: 2 }}>
                Account access for <strong>{incident.external_user_id || incident.target_user}</strong> is ACTIVE. The security incident remains active for forensic investigation.
              </div>
            </div>
          </div>
        )}

        {incident.status === 'BLOCK_FAILED' && (
          <div style={{
            background: 'rgba(255, 176, 32, 0.12)',
            border: '1px solid rgba(255, 176, 32, 0.4)',
            borderRadius: 8,
            padding: '14px 18px',
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            gap: 12,
          }}>
            <AlertOctagon size={22} style={{ color: '#FFB020', flexShrink: 0 }} />
            <div>
              <strong style={{ color: '#FFB020', fontSize: '0.9rem' }}>ERP Account Block Dispatch Failed</strong>
              <div style={{ fontSize: '0.8rem', color: 'var(--sa-text)', marginTop: 2 }}>
                The automated block request could not be delivered to the ERP response endpoint. Check the ERP Response History audit below.
              </div>
            </div>
          </div>
        )}

        {incident.response_status === 'PENDING_VERIFICATION' && (
          <div style={{
            background: 'rgba(255, 176, 32, 0.12)',
            border: '1px solid rgba(255, 176, 32, 0.4)',
            borderRadius: 8,
            padding: '14px 18px',
            marginBottom: 20,
            display: 'flex',
            alignItems: 'center',
            gap: 12,
          }}>
            <AlertOctagon size={22} style={{ color: '#FFB020', flexShrink: 0 }} />
            <div>
              <strong style={{ color: '#FFB020', fontSize: '0.9rem' }}>ERP Response Timed Out — Status Pending Verification</strong>
              <div style={{ fontSize: '0.8rem', color: 'var(--sa-text)', marginTop: 2 }}>
                The request to the ERP system timed out. The operation outcome is UNKNOWN. The incident remains active for investigation until verified.
              </div>
            </div>
          </div>
        )}

        {/* Incident Assignment & Alert Dispatch Info */}
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
          gap: 12,
          marginBottom: 20,
        }}>
          <div style={{ background: 'rgba(4, 15, 9, 0.7)', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: 6, padding: '12px 14px' }}>
            <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', display: 'flex', alignItems: 'center', gap: 6 }}>
              <UserCheck size={13} style={{ color: '#16B8FF' }} /> Assigned Client Admin
            </div>
            <div style={{ fontSize: '0.88rem', fontWeight: 600, color: 'var(--sa-text)', marginTop: 4 }}>
              {incident.assigned_admin_name || incident.assigned_admin_email || 'Assigned Client Admin'}
            </div>
            {incident.assigned_admin_email && (
              <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)' }}>{incident.assigned_admin_email}</div>
            )}
          </div>

          <div style={{ background: 'rgba(4, 15, 9, 0.7)', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: 6, padding: '12px 14px' }}>
            <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', display: 'flex', alignItems: 'center', gap: 6 }}>
              <UserCheck size={13} style={{ color: '#00FF88' }} /> Assigned Client Analyst
            </div>
            <div style={{ fontSize: '0.88rem', fontWeight: 600, color: 'var(--sa-text)', marginTop: 4 }}>
              {incident.assigned_analyst_name || incident.assigned_analyst_email || 'Assigned Security Analyst'}
            </div>
            {incident.assigned_analyst_email && (
              <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)' }}>{incident.assigned_analyst_email}</div>
            )}
          </div>

          <div style={{ background: 'rgba(4, 15, 9, 0.7)', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: 6, padding: '12px 14px' }}>
            <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', display: 'flex', alignItems: 'center', gap: 6 }}>
              <Mail size={13} style={{ color: '#FFB020' }} /> Email Notification Dispatch
            </div>
            <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#00FF88', marginTop: 4, display: 'flex', alignItems: 'center', gap: 6 }}>
              <CheckCircle2 size={14} /> Critical Alert Dispatched
            </div>
            <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)' }}>
              Sent to assigned Admin & Analyst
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
                  target_user: incident.external_user_id || incident.target_user,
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

            {/* ERP Automated Response Audit History */}
            <div className="inv-section-card">
              <div className="inv-section-title">
                <Lock size={15} /> ERP Response API Execution Audit ({responses.length})
              </div>
              {responses.length > 0 ? (
                <div style={{ overflowX: 'auto' }}>
                  <table className="sec-table" style={{ fontSize: '0.8rem' }}>
                    <thead>
                      <tr>
                        <th>Response ID</th>
                        <th>Action</th>
                        <th>Target User</th>
                        <th>Status</th>
                        <th>HTTP</th>
                        <th>ERP Message</th>
                        <th>Timestamp</th>
                      </tr>
                    </thead>
                    <tbody>
                      {responses.map((resp) => {
                        const isSuccess = resp.status === 'SUCCESS';
                        return (
                          <tr key={resp.id || resp.response_id}>
                            <td style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.74rem', color: 'var(--sa-text-sub)' }}>
                              {resp.response_id}
                            </td>
                            <td>
                              <span style={{
                                padding: '2px 6px',
                                borderRadius: 4,
                                fontSize: '0.72rem',
                                fontWeight: 700,
                                background: resp.action === 'BLOCK_USER' ? 'rgba(255, 61, 79, 0.15)' : 'rgba(0, 230, 118, 0.15)',
                                color: resp.action === 'BLOCK_USER' ? '#FF4D5E' : '#00FF88',
                              }}>
                                {resp.action}
                              </span>
                            </td>
                            <td style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.78rem' }}>{resp.external_user_id}</td>
                            <td>
                              <span style={{
                                padding: '2px 6px',
                                borderRadius: 4,
                                fontSize: '0.72rem',
                                fontWeight: 600,
                                background: isSuccess ? 'rgba(0, 230, 118, 0.15)' : 'rgba(255, 61, 79, 0.15)',
                                color: isSuccess ? '#00FF88' : '#FF4D5E',
                              }}>
                                {resp.status}
                              </span>
                            </td>
                            <td style={{ fontFamily: 'var(--sa-font-mono)' }}>{resp.http_status || '--'}</td>
                            <td style={{ maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={resp.erp_message || resp.error_message}>
                              {resp.erp_message || resp.error_message || '--'}
                            </td>
                            <td style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)' }}>
                              {formatTime(resp.executed_at || resp.created_at)}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="inv-empty-state small">
                  <Lock size={16} />
                  <span>No ERP response actions executed for this incident case.</span>
                </div>
              )}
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
                {/* Emergency Acknowledge Button for both roles */}
                {incident.status === 'PENDING_ACKNOWLEDGEMENT' && (
                  <div style={{ marginBottom: 14, padding: '12px', background: 'rgba(255, 61, 79, 0.1)', border: '1px solid rgba(255, 61, 79, 0.3)', borderRadius: 6 }}>
                    <div style={{ fontSize: '0.82rem', fontWeight: 700, color: '#FF4D5E', marginBottom: 4 }}>
                      Awaiting Triage Acknowledgement
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)', marginBottom: 10 }}>
                      Acknowledging stops the 60-second automated Honeypot diversion countdown timer immediately.
                    </div>
                    <button
                      className="sa-btn"
                      style={{
                        width: '100%',
                        background: '#00FF88',
                        color: '#010804',
                        fontWeight: 700,
                        padding: '8px 14px',
                      }}
                      disabled={acknowledging}
                      onClick={handleAcknowledge}
                    >
                      <Check size={14} style={{ marginRight: 6 }} />
                      <span>{acknowledging ? 'Acknowledging...' : 'Acknowledge Incident Now'}</span>
                    </button>
                  </div>
                )}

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
                    {/* Honeypot Redirection / Release Action for Analyst */}
                    {incident.status !== 'DIVERTED_TO_HONEYPOT' ? (
                      <button
                        className="sa-btn"
                        style={{
                          width: '100%',
                          marginTop: 8,
                          background: 'rgba(255, 61, 79, 0.15)',
                          border: '1px solid rgba(255, 61, 79, 0.4)',
                          color: '#FF647C',
                          fontWeight: 700,
                        }}
                        onClick={() => {
                          setDivertReason(`Containment & deception for critical incident ${incident.incident_id}`);
                          setDivertModalError(null);
                          setShowDivertModal(true);
                        }}
                      >
                        <Crosshair size={14} style={{ marginRight: 6 }} />
                        <span>Redirect to Honeypot ({incident.external_user_id || incident.target_user})</span>
                      </button>
                    ) : (
                      <button
                        className="sa-btn"
                        style={{
                          width: '100%',
                          marginTop: 8,
                          background: 'rgba(0, 230, 118, 0.15)',
                          border: '1px solid rgba(0, 230, 118, 0.4)',
                          color: '#00E676',
                          fontWeight: 700,
                        }}
                        onClick={() => {
                          setReleaseReason(`Analyst verified resolution for incident ${incident.incident_id}`);
                          setReleaseModalError(null);
                          setShowReleaseModal(true);
                        }}
                      >
                        <UserCheck size={14} style={{ marginRight: 6 }} />
                        <span>Release from Honeypot ({incident.external_user_id || incident.target_user})</span>
                      </button>
                    )}
                    <div style={{
                      marginTop: 10,
                      padding: '8px 10px',
                      background: 'rgba(22, 184, 255, 0.08)',
                      borderRadius: 4,
                      border: '1px solid rgba(22, 184, 255, 0.2)',
                      fontSize: '0.75rem',
                      color: 'var(--sa-text-muted)',
                    }}>
                      <Info size={13} style={{ color: '#16B8FF', display: 'inline', marginRight: 4 }} />
                      ERP account blocking and unblocking actions require Client Admin role authorization.
                    </div>
                  </div>
                )}

                {isAdmin && (
                  <div>
                    <p className="inv-actions-desc">
                      As a Client Admin, authorize account-level containment, network restrictions, or case resolution.
                    </p>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {/* ERP Account Blocking */}
                      {(incident.external_user_id || incident.target_user) &&
                       incident.account_status !== 'BLOCKED' && (
                        <button
                          className="sa-btn sa-btn-danger"
                          style={{ width: '100%' }}
                          onClick={() => {
                            setAccountBlockReason(`Critical threat containment for ${incident.incident_id}`);
                            setBlockModalError(null);
                            setShowBlockAccountModal(true);
                          }}
                        >
                          <Lock size={14} />
                          <span>Block User Account in ERP ({incident.external_user_id || incident.target_user})</span>
                        </button>
                      )}

                      {/* Honeypot Redirection / Release Action for Admin */}
                      {incident.status !== 'DIVERTED_TO_HONEYPOT' ? (
                        <button
                          className="sa-btn"
                          style={{
                            width: '100%',
                            background: 'rgba(255, 61, 79, 0.15)',
                            border: '1px solid rgba(255, 61, 79, 0.4)',
                            color: '#FF647C',
                            fontWeight: 700,
                          }}
                          onClick={() => {
                            setDivertReason(`Containment & deception for critical incident ${incident.incident_id}`);
                            setDivertModalError(null);
                            setShowDivertModal(true);
                          }}
                        >
                          <Crosshair size={14} style={{ marginRight: 6 }} />
                          <span>Redirect to Honeypot ({incident.external_user_id || incident.target_user})</span>
                        </button>
                      ) : (
                        <button
                          className="sa-btn"
                          style={{
                            width: '100%',
                            background: 'rgba(0, 230, 118, 0.15)',
                            border: '1px solid rgba(0, 230, 118, 0.4)',
                            color: '#00E676',
                            fontWeight: 700,
                          }}
                          onClick={() => {
                            setReleaseReason(`Admin authorized release for incident ${incident.incident_id}`);
                            setReleaseModalError(null);
                            setShowReleaseModal(true);
                          }}
                        >
                          <UserCheck size={14} style={{ marginRight: 6 }} />
                          <span>Release from Honeypot ({incident.external_user_id || incident.target_user})</span>
                        </button>
                      )}

                      {/* ERP Account Unblocking */}
                      {(incident.external_user_id || incident.target_user) &&
                       incident.account_status === 'BLOCKED' && (
                        <button
                          className="sa-btn"
                          style={{
                            width: '100%',
                            background: 'rgba(0, 230, 118, 0.15)',
                            border: '1px solid rgba(0, 230, 118, 0.4)',
                            color: '#00FF88',
                          }}
                          onClick={() => {
                            setAccountUnblockReason(`Incident ${incident.incident_id} mitigated and investigated`);
                            setUnblockModalError(null);
                            setShowUnblockAccountModal(true);
                          }}
                        >
                          <ShieldOff size={14} />
                          <span>Unblock User Account in ERP ({incident.external_user_id || incident.target_user})</span>
                        </button>
                      )}

                      {/* IP-level blocking */}
                      {incident.source_ip && (
                        <button
                          className="sa-btn sa-btn-subtle"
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

      {/* Admin ERP Account Block Modal */}
      {showBlockAccountModal && (
        <div className="sec-modal-backdrop" onClick={() => !blockingAccount && setShowBlockAccountModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div className="sec-modal-title" style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#FF4D5E' }}>
                <Lock size={16} /> Authorize ERP Account Restriction
              </div>
              <button className="sec-modal-close" onClick={() => !blockingAccount && setShowBlockAccountModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              {blockModalError && (
                <div style={{
                  background: 'rgba(255, 61, 79, 0.15)',
                  border: '1px solid rgba(255, 61, 79, 0.5)',
                  borderRadius: 6,
                  padding: '10px 12px',
                  marginBottom: 14,
                  fontSize: '0.82rem',
                  color: '#FF6B7A',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8
                }}>
                  <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                  <span>{blockModalError}</span>
                </div>
              )}
              <div style={{ background: 'rgba(255, 61, 79, 0.1)', border: '1px solid rgba(255, 61, 79, 0.3)', borderRadius: 6, padding: '10px 12px', marginBottom: 14, fontSize: '0.8rem', color: '#FFD2D7' }}>
                This action will securely dispatch an authenticated HMAC-SHA256 signed block command to <strong>{incident.website_name || incident.website_id}</strong>.
              </div>
              <div className="sec-form-group">
                <label>Target External User ID</label>
                <input className="sec-modal-input" value={incident.external_user_id || incident.target_user || ''} readOnly />
              </div>
              <div className="sec-form-group">
                <label>Administrative Justification</label>
                <textarea
                  className="sec-modal-textarea"
                  value={accountBlockReason}
                  onChange={(e) => {
                    setAccountBlockReason(e.target.value);
                    if (blockModalError) setBlockModalError(null);
                  }}
                  placeholder="Provide forensic justification for account suspension..."
                  rows={3}
                  autoFocus
                />
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowBlockAccountModal(false)} disabled={blockingAccount}>
                Cancel
              </button>
              <button className="sa-btn sa-btn-danger" onClick={handleBlockAccountSubmit} disabled={blockingAccount || !accountBlockReason.trim()}>
                <Lock size={14} />
                <span>{blockingAccount ? 'Dispatching Block...' : 'Confirm ERP Block'}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Admin ERP Account Unblock Modal */}
      {showUnblockAccountModal && (
        <div className="sec-modal-backdrop" onClick={() => !unblockingAccount && setShowUnblockAccountModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div className="sec-modal-title" style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#00FF88' }}>
                <ShieldOff size={16} /> Authorize ERP Account Unblock
              </div>
              <button className="sec-modal-close" onClick={() => !unblockingAccount && setShowUnblockAccountModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              {unblockModalError && (
                <div style={{
                  background: 'rgba(255, 61, 79, 0.15)',
                  border: '1px solid rgba(255, 61, 79, 0.5)',
                  borderRadius: 6,
                  padding: '10px 12px',
                  marginBottom: 14,
                  fontSize: '0.82rem',
                  color: '#FF6B7A',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8
                }}>
                  <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                  <span>{unblockModalError}</span>
                </div>
              )}
              <div style={{ background: 'rgba(0, 230, 118, 0.1)', border: '1px solid rgba(0, 230, 118, 0.3)', borderRadius: 6, padding: '10px 12px', marginBottom: 14, fontSize: '0.8rem', color: '#B6FFD7' }}>
                This will securely dispatch an authenticated HMAC-SHA256 signed unblock command to restore user access in <strong>{incident.website_name || incident.website_id}</strong>.
              </div>
              <div className="sec-form-group">
                <label>Target External User ID</label>
                <input className="sec-modal-input" value={incident.external_user_id || incident.target_user || ''} readOnly />
              </div>
              <div className="sec-form-group">
                <label>Reinstatement Justification</label>
                <textarea
                  className="sec-modal-textarea"
                  value={accountUnblockReason}
                  onChange={(e) => {
                    setAccountUnblockReason(e.target.value);
                    if (unblockModalError) setUnblockModalError(null);
                  }}
                  placeholder="Reason for restoring user access..."
                  rows={3}
                  autoFocus
                />
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowUnblockAccountModal(false)} disabled={unblockingAccount}>
                Cancel
              </button>
              <button
                className="sa-btn"
                style={{ background: '#00FF88', color: '#010804', fontWeight: 700 }}
                onClick={handleUnblockAccountSubmit}
                disabled={unblockingAccount || !accountUnblockReason.trim()}
              >
                <ShieldOff size={14} />
                <span>{unblockingAccount ? 'Dispatching Unblock...' : 'Confirm ERP Unblock'}</span>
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

      {/* Honeypot Diversion Modal */}
      {showDivertModal && (
        <div className="sec-modal-backdrop" onClick={() => !diverting && setShowDivertModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div className="sec-modal-title" style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#FF4D5E' }}>
                <Crosshair size={18} />
                <span>Redirect Session to Honeypot Deception Portal</span>
              </div>
              <button className="sec-modal-close" onClick={() => !diverting && setShowDivertModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              <p style={{ fontSize: '0.82rem', color: 'var(--sa-text-muted)', marginBottom: 12 }}>
                Diverting will isolate the adversary session for <strong>{incident.external_user_id || incident.target_user}</strong> into the synthetic College ERP decoy environment, safely observing actions and preserving forensic evidence.
              </p>
              {divertModalError && (
                <div style={{ padding: '8px 12px', background: 'rgba(255, 61, 79, 0.15)', border: '1px solid #FF3D4F', borderRadius: 4, color: '#FF647C', fontSize: '0.78rem', marginBottom: 12 }}>
                  {divertModalError}
                </div>
              )}
              <div className="sec-form-group">
                <label>Diversion Justification / Security Reason</label>
                <textarea
                  className="sec-modal-textarea"
                  value={divertReason}
                  onChange={(e) => setDivertReason(e.target.value)}
                  placeholder="State the security reason for diverting this actor to the decoy Honeypot..."
                  rows={3}
                  autoFocus
                />
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowDivertModal(false)} disabled={diverting}>
                Cancel
              </button>
              <button
                className="sa-btn"
                style={{ background: '#FF3D4F', color: '#fff', fontWeight: 700 }}
                onClick={handleDivertToHoneypotSubmit}
                disabled={diverting || !divertReason.trim()}
              >
                <Crosshair size={14} style={{ marginRight: 6 }} />
                <span>{diverting ? 'Diverting Session...' : 'Confirm Honeypot Diversion'}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Honeypot Release Modal */}
      {showReleaseModal && (
        <div className="sec-modal-backdrop" onClick={() => !releasingHoneypot && setShowReleaseModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div className="sec-modal-title" style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#00E676' }}>
                <UserCheck size={18} />
                <span>Release Account / Session from Honeypot</span>
              </div>
              <button className="sec-modal-close" onClick={() => !releasingHoneypot && setShowReleaseModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              <p style={{ fontSize: '0.82rem', color: 'var(--sa-text-muted)', marginBottom: 12 }}>
                Releasing will restore normal ERP portal access for the user and terminate decoy routing. A signed release command will be dispatched to the ERP backend.
              </p>
              <div style={{ marginBottom: 12, fontSize: '0.82rem', padding: '10px 12px', background: 'rgba(255,255,255,0.04)', borderRadius: 6, border: '1px solid rgba(255,255,255,0.08)' }}>
                <div><strong>Incident:</strong> {incident?.incident_id}</div>
                <div><strong>Target User:</strong> {incident?.external_user_id || incident?.target_user || 'Unknown'}</div>
                <div><strong>Honeypot Session:</strong> {incident?.honeypot_session_id || 'Active'}</div>
              </div>
              {releaseModalError && (
                <div style={{ padding: '8px 12px', background: 'rgba(255, 61, 79, 0.15)', border: '1px solid #FF3D4F', borderRadius: 4, color: '#FF647C', fontSize: '0.78rem', marginBottom: 12 }}>
                  {releaseModalError}
                </div>
              )}
              <div className="sec-form-group">
                <label>Release Justification / Authorization Notes *</label>
                <textarea
                  className="sec-modal-textarea"
                  value={releaseReason}
                  onChange={(e) => setReleaseReason(e.target.value)}
                  placeholder="Explain why this account/session is being released from the honeypot deception environment..."
                  rows={3}
                  autoFocus
                />
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowReleaseModal(false)} disabled={releasingHoneypot}>
                Cancel
              </button>
              <button
                className="sa-btn"
                style={{ background: '#00E676', color: '#000', fontWeight: 700 }}
                onClick={handleReleaseHoneypotSubmit}
                disabled={releasingHoneypot || !releaseReason.trim()}
              >
                <UserCheck size={14} style={{ marginRight: 6 }} />
                <span>{releasingHoneypot ? 'Dispatching Release...' : 'Confirm Release from Honeypot'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </ClientLayout>
  );
}
