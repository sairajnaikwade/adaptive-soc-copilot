import React, { useState, useEffect } from 'react';
import ClientLayout from '../../components/client/ClientLayout';
import {
  Flame,
  ShieldAlert,
  AlertTriangle,
  RefreshCw,
  Globe,
  Clock,
  Layers,
  Terminal,
  Zap,
  CheckCircle2,
  Lock,
  Crosshair,
  Sliders,
  FileText,
  Activity,
  Users,
  Calendar,
  GraduationCap,
  CreditCard,
  FolderLock,
  BarChart3,
  Search,
  Filter,
  Download,
  Power,
  Eye,
  ChevronRight,
  ShieldCheck,
  AlertOctagon,
  FileCheck2,
  ExternalLink,
  Laptop,
} from 'lucide-react';
import {
  fetchHoneypotStatus,
  fetchHoneypotSessions,
  fetchHoneypotSessionDetail,
  createHoneypotSession,
  terminateHoneypotSession,
  releaseHoneypotSession,
  fetchHoneypotConfig,
  updateHoneypotConfig,
  exportHoneypotEvidence,
  fetchDecoyData,
  simulateDecoyAction,
  fetchHoneypotDecoys,
  simulateHoneypotHit,
} from '../../services/securityApi';

function formatTimestamp(isoStr) {
  if (!isoStr) return '—';
  try {
    const d = new Date(isoStr);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

export default function HoneypotPage() {
  const [activeTab, setActiveTab] = useState('overview'); // 'overview' | 'sessions' | 'decoy_erp' | 'investigation' | 'config'
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState(null);

  // Dashboard Stats & Traps
  const [statusData, setStatusData] = useState({
    service_status: 'STANDBY',
    total_sessions: 0,
    active_sessions: 0,
    captured_activities: 0,
    investigations_count: 0,
    recent_events: [],
  });
  const [decoys, setDecoys] = useState([]);
  const [selectedDecoy, setSelectedDecoy] = useState('');
  const [simulatingTrap, setSimulatingTrap] = useState(false);

  // Sessions Tab
  const [sessions, setSessions] = useState([]);
  const [sessionFilterStatus, setSessionFilterStatus] = useState('ALL');
  const [sessionFilterWebsite, setSessionFilterWebsite] = useState('ALL');
  const [sessionSearch, setSessionSearch] = useState('');
  const [creatingSession, setCreatingSession] = useState(false);

  // Investigation Tab
  const [selectedSessionId, setSelectedSessionId] = useState('');
  const [sessionDetail, setSessionDetail] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [terminatingSession, setTerminatingSession] = useState(false);
  const [releasingSession, setReleasingSession] = useState(false);

  // Decoy ERP Tab
  const [decoyModule, setDecoyModule] = useState('fees'); // 'students' | 'attendance' | 'marks' | 'fees' | 'documents' | 'reports'
  const [decoyData, setDecoyData] = useState({});
  const [decoyActionLoading, setDecoyActionLoading] = useState(false);
  const [lastDecoyResult, setLastDecoyResult] = useState(null);

  // Configuration Tab
  const [config, setConfig] = useState({
    enabled: true,
    auto_diversion_enabled: true,
    response_timeout_seconds: 60,
    eligible_categories: ['FINANCIAL_INTEGRITY', 'ACADEMIC_INTEGRITY', 'BRUTE_FORCE', 'PRIVILEGE_ESCALATION', 'UNAUTHORIZED_ACCESS'],
    email_notifications: true,
    notification_recipients: 'soc-alerts@college.edu',
  });
  const [savingConfig, setSavingConfig] = useState(false);

  // Load Initial Data
  async function loadInitialData() {
    setLoading(true);
    setError(null);
    try {
      const [sRes, dRes, cRes] = await Promise.all([
        fetchHoneypotStatus().catch(() => ({ success: false })),
        fetchHoneypotDecoys().catch(() => ({ success: false })),
        fetchHoneypotConfig().catch(() => ({ success: false })),
      ]);

      if (sRes.success) {
        setStatusData(sRes);
      }
      if (dRes.success && dRes.decoys) {
        setDecoys(dRes.decoys);
        if (dRes.decoys.length > 0 && !selectedDecoy) {
          setSelectedDecoy(dRes.decoys[0].path);
        }
      }
      if (cRes.success && cRes.config) {
        setConfig(cRes.config);
      }
    } catch (err) {
      setError(err.message || 'Failed to initialize honeypot dashboard.');
    } finally {
      setLoading(false);
    }
  }

  // Load Sessions
  async function loadSessions() {
    try {
      const res = await fetchHoneypotSessions({
        status: sessionFilterStatus,
        website_id: sessionFilterWebsite,
        search: sessionSearch,
      });
      if (res.success) {
        setSessions(res.sessions || []);
      }
    } catch (err) {
      console.error('Failed to load sessions:', err);
    }
  }

  // Load Decoy Data
  async function loadDecoyData() {
    try {
      const res = await fetchDecoyData();
      if (res.success && res.data) {
        setDecoyData(res.data);
      }
    } catch (err) {
      console.error('Failed to load decoy synthetic data:', err);
    }
  }

  // Load Session Investigation Details
  async function loadSessionDetail(sessionId) {
    if (!sessionId) return;
    setLoadingDetail(true);
    try {
      const res = await fetchHoneypotSessionDetail(sessionId);
      if (res.success) {
        setSessionDetail(res);
        setSelectedSessionId(sessionId);
      }
    } catch (err) {
      setError(`Failed to retrieve session ${sessionId} details.`);
    } finally {
      setLoadingDetail(false);
    }
  }

  useEffect(() => {
    loadInitialData();
    loadSessions();
    loadDecoyData();
  }, []);

  useEffect(() => {
    loadSessions();
  }, [sessionFilterStatus, sessionFilterWebsite, sessionSearch]);

  // Handle Simulating Decoy Trap Hit
  async function handleSimulateTrap() {
    if (!selectedDecoy) return;
    setSimulatingTrap(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await simulateHoneypotHit({
        decoy_path: selectedDecoy,
        ip_address: '10.26.224.' + Math.floor(Math.random() * 200 + 10),
        website_id: 'WEB-003',
      });
      if (res.success) {
        setSuccessMsg(`Simulated honeypot breach triggered on ${selectedDecoy}. Forensic incident logged.`);
        loadInitialData();
        loadSessions();
      } else {
        setError(res.error || 'Failed to trigger honeypot trap.');
      }
    } catch (err) {
      setError(err.message || 'Error triggering trap.');
    } finally {
      setSimulatingTrap(false);
    }
  }

  // Handle Create Simulated Session
  async function handleCreateSession() {
    setCreatingSession(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await createHoneypotSession({
        website_id: 'WEB-003',
        user_id: 'student1-sim',
        user_identifier: 'student1@college.edu',
        source_ip: '10.26.224.82',
        incident_id: 'INC-' + Math.floor(100000 + Math.random() * 900000),
        metadata: { simulator: true, origin: 'SOC Analyst Console' },
      });
      if (res.success && res.session) {
        setSuccessMsg(`Simulated Honeypot Session ${res.session.session_id} successfully initiated.`);
        loadSessions();
        loadInitialData();
        setSelectedSessionId(res.session.session_id);
        loadSessionDetail(res.session.session_id);
      }
    } catch (err) {
      setError(err.message || 'Failed to create simulated honeypot session.');
    } finally {
      setCreatingSession(false);
    }
  }

  // Handle Session Termination
  async function handleTerminateSession(sessionId) {
    if (!sessionId) return;
    setTerminatingSession(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await terminateHoneypotSession(sessionId, {
        reason: 'Manual Analyst Containment & Isolation',
      });
      if (res.success) {
        setSuccessMsg(`Honeypot Session ${sessionId} has been terminated and isolated.`);
        loadSessions();
        loadInitialData();
        if (selectedSessionId === sessionId) {
          loadSessionDetail(sessionId);
        }
      }
    } catch (err) {
      setError(err.message || 'Failed to terminate session.');
    } finally {
      setTerminatingSession(false);
    }
  }

  // Handle Session Release
  async function handleReleaseSession(sessionId) {
    if (!sessionId) return;
    setReleasingSession(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await releaseHoneypotSession(sessionId, {
        reason: 'Authorized Analyst Release from Honeypot Deception',
      });
      if (res.success) {
        setSuccessMsg(`Honeypot Session ${sessionId} released. ERP Confirmation: ${res.erp_confirmation_status || 'CONFIRMED'}.`);
        loadSessions();
        loadInitialData();
        if (selectedSessionId === sessionId) {
          loadSessionDetail(sessionId);
        }
      } else {
        setError(res.error || 'Failed to release honeypot session.');
      }
    } catch (err) {
      setError(err.message || 'Failed to release session.');
    } finally {
      setReleasingSession(false);
    }
  }

  // Handle Evidence Export
  async function handleExportEvidence(sessionId) {
    if (!sessionId) return;
    try {
      const dossier = await exportHoneypotEvidence(sessionId);
      const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(dossier, null, 2));
      const downloadAnchor = document.createElement('a');
      downloadAnchor.setAttribute('href', dataStr);
      downloadAnchor.setAttribute('download', `honeypot-forensic-${sessionId}.json`);
      document.body.appendChild(downloadAnchor);
      downloadAnchor.click();
      downloadAnchor.remove();
      setSuccessMsg(`Forensic Evidence Dossier for ${sessionId} downloaded successfully.`);
    } catch (err) {
      setError(err.message || 'Failed to export evidence.');
    }
  }

  // Handle Decoy Action
  async function handleSimulateDecoyAction(targetModule, action, endpoint, method, payload) {
    setDecoyActionLoading(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await simulateDecoyAction({
        session_id: selectedSessionId || (sessions[0]?.session_id),
        module: targetModule,
        action,
        endpoint,
        method,
        payload,
        user_identifier: 'student1@college.edu',
        source_ip: '10.26.224.82',
      });
      if (res.success) {
        setLastDecoyResult(res);
        setSuccessMsg(`Simulated ${action} captured in Honeypot session ${res.session_id}.`);
        loadInitialData();
        loadSessions();
        if (selectedSessionId === res.session_id) {
          loadSessionDetail(res.session_id);
        }
      }
    } catch (err) {
      setError(err.message || 'Failed to execute simulated decoy action.');
    } finally {
      setDecoyActionLoading(false);
    }
  }

  // Handle Save Configuration
  async function handleSaveConfig(e) {
    e.preventDefault();
    setSavingConfig(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await updateHoneypotConfig(config);
      if (res.success && res.config) {
        setConfig(res.config);
        setSuccessMsg('Honeypot persistent configuration updated successfully.');
        loadInitialData();
      }
    } catch (err) {
      setError(err.message || 'Failed to save configuration.');
    } finally {
      setSavingConfig(false);
    }
  }

  return (
    <ClientLayout title="Honeypot Management">
      <div className="sa-page-container" style={{ padding: '24px 32px' }}>
        
        {/* Header Bar */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 24, flexWrap: 'wrap', gap: 16 }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <div style={{
                width: 44,
                height: 44,
                borderRadius: 12,
                background: 'linear-gradient(135deg, rgba(255, 61, 79, 0.2), rgba(255, 176, 32, 0.15))',
                border: '1px solid rgba(255, 61, 79, 0.4)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                boxShadow: '0 0 16px rgba(255, 61, 79, 0.25)',
              }}>
                <Crosshair size={24} style={{ color: '#FF3D4F' }} />
              </div>
              <div>
                <h1 style={{ fontSize: '1.5rem', fontWeight: 700, margin: '0 0 4px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 10 }}>
                  Honeypot Management & Adversary Deception
                  <span style={{
                    fontSize: '0.72rem',
                    fontWeight: 700,
                    padding: '3px 9px',
                    borderRadius: 999,
                    letterSpacing: '0.04em',
                    textTransform: 'uppercase',
                    background: statusData.service_status === 'ACTIVE' 
                      ? 'rgba(0, 255, 136, 0.15)' 
                      : statusData.service_status === 'DISABLED'
                      ? 'rgba(255, 61, 79, 0.15)'
                      : 'rgba(255, 176, 32, 0.15)',
                    color: statusData.service_status === 'ACTIVE'
                      ? '#00FF88'
                      : statusData.service_status === 'DISABLED'
                      ? '#FF3D4F'
                      : '#FFB020',
                    border: `1px solid ${
                      statusData.service_status === 'ACTIVE'
                        ? 'rgba(0, 255, 136, 0.4)'
                        : statusData.service_status === 'DISABLED'
                        ? 'rgba(255, 61, 79, 0.4)'
                        : 'rgba(255, 176, 32, 0.4)'
                    }`,
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 5,
                  }}>
                    <span style={{
                      width: 6,
                      height: 6,
                      borderRadius: '50%',
                      background: statusData.service_status === 'ACTIVE' ? '#00FF88' : '#FFB020',
                      animation: statusData.service_status === 'ACTIVE' ? 'pulse 2s infinite' : 'none',
                    }} />
                    {statusData.service_status}
                  </span>
                </h1>
                <p style={{ margin: 0, fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)' }}>
                  Synthetic College ERP deception environment & forensic session monitoring. Traps and logs adversary tradecraft without exposing production workloads.
                </p>
              </div>
            </div>
          </div>

          {/* Quick Actions */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <button
              onClick={() => {
                setActiveTab('decoy_erp');
                loadDecoyData();
              }}
              className="sa-btn sa-btn-outline"
              style={{ display: 'flex', alignItems: 'center', gap: 6, borderColor: 'rgba(22, 184, 255, 0.4)', color: '#16B8FF' }}
            >
              <Laptop size={14} /> Decoy ERP Console
            </button>
            <button
              onClick={handleCreateSession}
              disabled={creatingSession}
              className="sa-btn sa-btn-primary"
              style={{ display: 'flex', alignItems: 'center', gap: 6, background: 'linear-gradient(135deg, #FF3D4F, #FF7B00)' }}
            >
              <Zap size={14} className={creatingSession ? 'sa-spin' : ''} />
              Simulate Attacker Session
            </button>
            <button
              onClick={() => {
                loadInitialData();
                loadSessions();
              }}
              disabled={loading}
              className="sa-btn sa-btn-outline"
              style={{ display: 'flex', alignItems: 'center', gap: 6 }}
            >
              <RefreshCw size={14} className={loading ? 'sa-spin' : ''} />
            </button>
          </div>
        </div>

        {/* Global Notifications / Alerts */}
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

        {/* Tab Navigation Navigation */}
        <div style={{
          display: 'flex',
          gap: 4,
          borderBottom: '1px solid rgba(255,255,255,0.08)',
          marginBottom: 24,
          overflowX: 'auto',
        }}>
          {[
            { id: 'overview', label: 'Honeypot Dashboard', icon: BarChart3 },
            { id: 'sessions', label: `Session Monitoring (${statusData.total_sessions || 0})`, icon: Activity },
            { id: 'decoy_erp', label: 'Decoy ERP Simulation Console', icon: Laptop },
            { id: 'investigation', label: 'Forensic Investigation', icon: Search },
            { id: 'config', label: 'Configuration & Governance', icon: Sliders },
          ].map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                style={{
                  background: 'none',
                  border: 'none',
                  borderBottom: isActive ? '2px solid #FF3D4F' : '2px solid transparent',
                  padding: '10px 18px',
                  color: isActive ? '#fff' : 'rgba(255,255,255,0.6)',
                  fontWeight: isActive ? 600 : 400,
                  fontSize: '0.88rem',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                  whiteSpace: 'nowrap',
                }}
              >
                <Icon size={16} style={{ color: isActive ? '#FF3D4F' : 'rgba(255,255,255,0.5)' }} />
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* ===================================================================
            TAB 1: HONEYPOT DASHBOARD OVERVIEW
            =================================================================== */}
        {activeTab === 'overview' && (
          <div>
            {/* Top 5 Metrics Cards */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 16, marginBottom: 24 }}>
              
              {/* Metric 1: Service Status */}
              <div className="sec-table-card" style={{ padding: 18, position: 'relative', overflow: 'hidden' }}>
                <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
                  Honeypot Service Status
                </div>
                <div style={{ fontSize: '1.45rem', fontWeight: 700, color: statusData.service_status === 'ACTIVE' ? '#00FF88' : '#FFB020' }}>
                  {statusData.service_status}
                </div>
                <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', marginTop: 4 }}>
                  {config.enabled ? 'Automatic deception trap ready' : 'Service disabled by policy'}
                </div>
              </div>

              {/* Metric 2: Total Sessions */}
              <div className="sec-table-card" style={{ padding: 18 }}>
                <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
                  Total Redirected Sessions
                </div>
                <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#16B8FF' }}>
                  {loading ? '…' : statusData.total_sessions}
                </div>
                <div style={{ fontSize: '0.72rem', color: '#16B8FF', marginTop: 4 }}>
                  Diverted from production
                </div>
              </div>

              {/* Metric 3: Active Sessions */}
              <div className="sec-table-card" style={{ padding: 18 }}>
                <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
                  Active Honeypot Sessions
                </div>
                <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#FF3D4F' }}>
                  {loading ? '…' : statusData.active_sessions}
                </div>
                <div style={{ fontSize: '0.72rem', color: '#FF3D4F', marginTop: 4 }}>
                  Adversaries currently trapped
                </div>
              </div>

              {/* Metric 4: Captured Activities */}
              <div className="sec-table-card" style={{ padding: 18 }}>
                <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
                  Captured Activities
                </div>
                <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#00FF88' }}>
                  {loading ? '…' : statusData.captured_activities}
                </div>
                <div style={{ fontSize: '0.72rem', color: '#00FF88', marginTop: 4 }}>
                  Forensic events logged
                </div>
              </div>

              {/* Metric 5: Investigations */}
              <div className="sec-table-card" style={{ padding: 18 }}>
                <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
                  Dossier Investigations
                </div>
                <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#FFB020' }}>
                  {loading ? '…' : statusData.investigations_count || 1}
                </div>
                <div style={{ fontSize: '0.72rem', color: '#FFB020', marginTop: 4 }}>
                  Chain of custody dossiers
                </div>
              </div>
            </div>

            {/* Main Grid: Trapped Roster & Recent Events */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 24, alignItems: 'start' }}>
              
              {/* Left Column: Decoy Traps Roster */}
              <div className="sec-table-card" style={{ padding: 22 }}>
                <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: '0 0 16px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Terminal size={16} style={{ color: '#16B8FF' }} /> Deception Traps Roster
                </h3>
                <p style={{ fontSize: '0.8rem', color: 'rgba(255,255,255,0.6)', marginBottom: 16 }}>
                  Perimeter endpoint decoys designed to trap port scanners, credential stuffers, and parameter fuzzers.
                </p>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 20 }}>
                  {decoys.map((d, i) => (
                    <div
                      key={i}
                      onClick={() => setSelectedDecoy(d.path)}
                      style={{
                        padding: '10px 14px',
                        borderRadius: 6,
                        background: selectedDecoy === d.path ? 'rgba(22, 184, 255, 0.12)' : 'rgba(255,255,255,0.02)',
                        border: `1px solid ${selectedDecoy === d.path ? '#16B8FF' : 'rgba(255,255,255,0.06)'}`,
                        cursor: 'pointer',
                        transition: 'all 0.15s ease',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#fff' }}>{d.name}</div>
                        <span style={{ fontSize: '0.68rem', padding: '1px 6px', borderRadius: 4, background: 'rgba(255,255,255,0.08)', color: 'rgba(255,255,255,0.7)' }}>
                          {d.module || 'ERP'}
                        </span>
                      </div>
                      <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.75rem', color: '#16B8FF', marginTop: 4 }}>
                        {d.path}
                      </div>
                    </div>
                  ))}
                </div>

                <div style={{ borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: 16 }}>
                  <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 12 }}>
                    Trigger a simulated probe to verify threat engine triage and forensic logging:
                  </div>
                  <button
                    type="button"
                    onClick={handleSimulateTrap}
                    disabled={simulatingTrap || loading}
                    className="sa-btn sa-btn-primary"
                    style={{ width: '100%', justifyContent: 'center', display: 'flex', alignItems: 'center', gap: 6 }}
                  >
                    {simulatingTrap ? <RefreshCw size={14} className="sa-spin" /> : <Zap size={14} />}
                    Trigger Selected Decoy Trap
                  </button>
                </div>
              </div>

              {/* Right Column: Recent Captured Events Feed */}
              <div className="sec-table-card">
                <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h2 className="sec-table-title" style={{ fontSize: '1rem', fontWeight: 600, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Activity size={16} style={{ color: '#00FF88' }} /> Recent Honeypot Activity Feed
                  </h2>
                  <button
                    onClick={() => setActiveTab('sessions')}
                    className="sa-btn sa-btn-outline"
                    style={{ fontSize: '0.78rem', padding: '4px 10px' }}
                  >
                    View All Sessions
                  </button>
                </div>

                <div className="sec-table-wrap">
                  <table className="sec-table">
                    <thead>
                      <tr>
                        <th>Adversary Identifier / IP</th>
                        <th>Target Decoy Module</th>
                        <th>Action Attempted</th>
                        <th>Severity</th>
                        <th style={{ textAlign: 'right' }}>Trapped At</th>
                      </tr>
                    </thead>
                    <tbody>
                      {statusData.recent_events.length === 0 ? (
                        <tr>
                          <td colSpan={5} style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
                            No recent honeypot activity captured. Deception traps are listening.
                          </td>
                        </tr>
                      ) : (
                        statusData.recent_events.map((evt) => (
                          <tr key={evt.id} style={{ cursor: 'pointer' }} onClick={() => {
                            setSelectedSessionId(evt.session_id);
                            setActiveTab('investigation');
                            loadSessionDetail(evt.session_id);
                          }}>
                            <td>
                              <div style={{ fontWeight: 600, color: '#fff', fontSize: '0.82rem' }}>
                                {evt.user_identifier || evt.session_id}
                              </div>
                              <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.72rem', color: '#16B8FF' }}>
                                {evt.source_ip}
                              </div>
                            </td>
                            <td>
                              <span style={{
                                fontSize: '0.72rem',
                                fontWeight: 600,
                                padding: '2px 8px',
                                borderRadius: 4,
                                background: 'rgba(22, 184, 255, 0.1)',
                                color: '#16B8FF',
                                border: '1px solid rgba(22, 184, 255, 0.25)',
                              }}>
                                {evt.target_module}
                              </span>
                            </td>
                            <td>
                              <div style={{ fontSize: '0.8rem', fontWeight: 600, color: '#fff' }}>
                                {evt.action_attempted}
                              </div>
                              <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.7rem', color: 'rgba(255,255,255,0.5)' }}>
                                {evt.endpoint}
                              </div>
                            </td>
                            <td>
                              <span style={{
                                fontSize: '0.7rem',
                                fontWeight: 700,
                                padding: '2px 6px',
                                borderRadius: 4,
                                background: evt.severity === 'CRITICAL' ? 'rgba(255, 61, 79, 0.2)' : 'rgba(255, 176, 32, 0.2)',
                                color: evt.severity === 'CRITICAL' ? '#FF3D4F' : '#FFB020',
                                border: `1px solid ${evt.severity === 'CRITICAL' ? 'rgba(255, 61, 79, 0.4)' : 'rgba(255, 176, 32, 0.4)'}`,
                              }}>
                                {evt.severity}
                              </span>
                            </td>
                            <td style={{ textAlign: 'right', fontSize: '0.75rem', color: 'rgba(255,255,255,0.5)' }}>
                              {formatTimestamp(evt.created_at)}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ===================================================================
            TAB 2: SESSION MONITORING
            =================================================================== */}
        {activeTab === 'sessions' && (
          <div>
            {/* Filter and Search Bar */}
            <div className="sec-table-card" style={{ padding: '16px 20px', marginBottom: 20 }}>
              <div style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', gap: 12, alignItems: 'center', flex: 1, minWidth: 320 }}>
                  <div style={{ position: 'relative', flex: 1 }}>
                    <Search size={14} style={{ position: 'absolute', left: 12, top: '50%', transform: 'translateY(-50%)', color: 'rgba(255,255,255,0.4)' }} />
                    <input
                      type="text"
                      placeholder="Search session ID, user identifier, IP or incident ref..."
                      value={sessionSearch}
                      onChange={(e) => setSessionSearch(e.target.value)}
                      style={{
                        width: '100%',
                        padding: '8px 12px 8px 36px',
                        background: 'rgba(255,255,255,0.03)',
                        border: '1px solid rgba(255,255,255,0.1)',
                        borderRadius: 6,
                        color: '#fff',
                        fontSize: '0.85rem',
                      }}
                    />
                  </div>

                  <select
                    value={sessionFilterStatus}
                    onChange={(e) => setSessionFilterStatus(e.target.value)}
                    style={{
                      padding: '8px 12px',
                      background: 'rgba(255,255,255,0.05)',
                      border: '1px solid rgba(255,255,255,0.1)',
                      borderRadius: 6,
                      color: '#fff',
                      fontSize: '0.82rem',
                    }}
                  >
                    <option value="ALL">All Statuses</option>
                    <option value="ACTIVE">ACTIVE</option>
                    <option value="TERMINATED">TERMINATED</option>
                    <option value="ISOLATED">ISOLATED</option>
                  </select>

                  <select
                    value={sessionFilterWebsite}
                    onChange={(e) => setSessionFilterWebsite(e.target.value)}
                    style={{
                      padding: '8px 12px',
                      background: 'rgba(255,255,255,0.05)',
                      border: '1px solid rgba(255,255,255,0.1)',
                      borderRadius: 6,
                      color: '#fff',
                      fontSize: '0.82rem',
                    }}
                  >
                    <option value="ALL">All Websites</option>
                    <option value="WEB-003">WEB-003 (SSGM ERP)</option>
                    <option value="WEB-001">WEB-001</option>
                    <option value="WEB-002">WEB-002</option>
                  </select>
                </div>

                <button
                  onClick={handleCreateSession}
                  disabled={creatingSession}
                  className="sa-btn sa-btn-primary"
                  style={{ display: 'flex', alignItems: 'center', gap: 6 }}
                >
                  <Zap size={14} /> New Honeypot Session
                </button>
              </div>
            </div>

            {/* Sessions Table */}
            <div className="sec-table-card">
              <div className="sec-table-wrap">
                <table className="sec-table">
                  <thead>
                    <tr>
                      <th>Session ID</th>
                      <th>Adversary Identifier</th>
                      <th>Website ID</th>
                      <th>Source IP</th>
                      <th>Triggering Incident</th>
                      <th>Redirected At</th>
                      <th>Status</th>
                      <th>Activity Count</th>
                      <th style={{ textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.length === 0 ? (
                      <tr>
                        <td colSpan={9} style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
                          No honeypot sessions found. Trigger an alert diversion or simulate a session above.
                        </td>
                      </tr>
                    ) : (
                      sessions.map((s) => (
                        <tr key={s.id}>
                          <td>
                            <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: '#16B8FF', fontSize: '0.82rem' }}>
                              {s.session_id}
                            </span>
                          </td>
                          <td>
                            <div style={{ fontWeight: 600, color: '#fff', fontSize: '0.82rem' }}>
                              {s.user_identifier || s.user_id}
                            </div>
                          </td>
                          <td>
                            <span style={{
                              fontSize: '0.72rem',
                              padding: '2px 6px',
                              borderRadius: 4,
                              background: 'rgba(255,255,255,0.06)',
                              color: 'rgba(255,255,255,0.8)',
                            }}>
                              {s.website_id}
                            </span>
                          </td>
                          <td>
                            <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.8rem', color: '#00FF88' }}>
                              {s.source_ip}
                            </span>
                          </td>
                          <td>
                            {s.incident_id ? (
                              <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.78rem', color: '#FFB020' }}>
                                {s.incident_id}
                              </span>
                            ) : (
                              <span style={{ color: 'rgba(255,255,255,0.4)', fontSize: '0.78rem' }}>Direct Probe</span>
                            )}
                          </td>
                          <td style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)' }}>
                            {formatTimestamp(s.redirected_at)}
                          </td>
                          <td>
                            <span style={{
                              fontSize: '0.72rem',
                              fontWeight: 700,
                              padding: '2px 8px',
                              borderRadius: 4,
                              background: s.status === 'ACTIVE' 
                                ? 'rgba(0, 255, 136, 0.15)' 
                                : s.status === 'TERMINATED'
                                ? 'rgba(255, 61, 79, 0.15)'
                                : 'rgba(255, 176, 32, 0.15)',
                              color: s.status === 'ACTIVE'
                                ? '#00FF88'
                                : s.status === 'TERMINATED'
                                ? '#FF3D4F'
                                : '#FFB020',
                              border: `1px solid ${
                                s.status === 'ACTIVE'
                                  ? 'rgba(0, 255, 136, 0.3)'
                                  : s.status === 'TERMINATED'
                                  ? 'rgba(255, 61, 79, 0.3)'
                                  : 'rgba(255, 176, 32, 0.3)'
                              }`,
                            }}>
                              {s.status}
                            </span>
                          </td>
                          <td>
                            <span style={{
                              fontWeight: 700,
                              fontSize: '0.85rem',
                              color: s.activity_count > 5 ? '#FF3D4F' : '#fff',
                            }}>
                              {s.activity_count} events
                            </span>
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <div style={{ display: 'inline-flex', gap: 6 }}>
                              <button
                                onClick={() => {
                                  setSelectedSessionId(s.session_id);
                                  setActiveTab('investigation');
                                  loadSessionDetail(s.session_id);
                                }}
                                className="sa-btn sa-btn-outline"
                                style={{ padding: '4px 8px', fontSize: '0.72rem', display: 'flex', alignItems: 'center', gap: 4 }}
                              >
                                <Search size={12} /> Timeline
                              </button>
                              {s.status === 'ACTIVE' && (
                                <>
                                  <button
                                    onClick={() => handleReleaseSession(s.session_id)}
                                    disabled={releasingSession}
                                    className="sa-btn sa-btn-outline"
                                    style={{ padding: '4px 8px', fontSize: '0.72rem', borderColor: 'rgba(0, 255, 136, 0.4)', color: '#00FF88', display: 'flex', alignItems: 'center', gap: 4 }}
                                  >
                                    <CheckCircle2 size={12} /> Release
                                  </button>
                                  <button
                                    onClick={() => handleTerminateSession(s.session_id)}
                                    disabled={terminatingSession}
                                    className="sa-btn sa-btn-outline"
                                    style={{ padding: '4px 8px', fontSize: '0.72rem', borderColor: 'rgba(255, 61, 79, 0.4)', color: '#FF3D4F', display: 'flex', alignItems: 'center', gap: 4 }}
                                  >
                                    <Power size={12} /> Terminate
                                  </button>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* ===================================================================
            TAB 3: DECOY COLLEGE ERP INTERFACE
            =================================================================== */}
        {activeTab === 'decoy_erp' && (
          <div>
            {/* Synthetic Isolation Banner */}
            <div style={{
              padding: '14px 20px',
              borderRadius: 8,
              background: 'linear-gradient(135deg, rgba(22, 184, 255, 0.12), rgba(0, 255, 136, 0.08))',
              border: '1px solid rgba(22, 184, 255, 0.3)',
              marginBottom: 20,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 12,
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <ShieldCheck size={24} style={{ color: '#00FF88' }} />
                <div>
                  <div style={{ fontWeight: 700, color: '#fff', fontSize: '0.92rem' }}>
                    College ERP Decoy Simulation & Testing Console (Synthetic Sandbox)
                  </div>
                  <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.7)' }}>
                    High-fidelity synthetic testing sandbox isolated from production College ERP. Used for analyst verification, decoy schema testing, and attack simulation.
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontSize: '0.75rem', color: 'rgba(255,255,255,0.6)' }}>Simulating for Session:</span>
                <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.8rem', color: '#16B8FF', fontWeight: 700 }}>
                  {selectedSessionId || (sessions[0]?.session_id) || 'Auto-Session'}
                </span>
              </div>
            </div>

            {/* Decoy Module Tabs */}
            <div style={{
              display: 'flex',
              gap: 8,
              marginBottom: 20,
              flexWrap: 'wrap',
            }}>
              {[
                { id: 'students', label: 'Student Management', icon: Users },
                { id: 'attendance', label: 'Attendance Management', icon: Calendar },
                { id: 'marks', label: 'Marks & Examination', icon: GraduationCap },
                { id: 'fees', label: 'Fee Management', icon: CreditCard },
                { id: 'documents', label: 'Document Vault', icon: FolderLock },
                { id: 'reports', label: 'Academic Reports', icon: FileText },
              ].map((m) => {
                const Icon = m.icon;
                const isSelected = decoyModule === m.id;
                return (
                  <button
                    key={m.id}
                    onClick={() => setDecoyModule(m.id)}
                    style={{
                      padding: '8px 16px',
                      borderRadius: 6,
                      background: isSelected ? 'rgba(255, 61, 79, 0.15)' : 'rgba(255,255,255,0.03)',
                      border: `1px solid ${isSelected ? '#FF3D4F' : 'rgba(255,255,255,0.08)'}`,
                      color: isSelected ? '#fff' : 'rgba(255,255,255,0.6)',
                      fontWeight: isSelected ? 600 : 400,
                      fontSize: '0.82rem',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      cursor: 'pointer',
                    }}
                  >
                    <Icon size={14} style={{ color: isSelected ? '#FF3D4F' : 'rgba(255,255,255,0.5)' }} />
                    {m.label}
                  </button>
                );
              })}
            </div>

            {/* Module 1: Students */}
            {decoyModule === 'students' && (
              <div className="sec-table-card">
                <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 className="sec-table-title" style={{ fontSize: '0.95rem' }}>Synthetic Student Roster (Decoy)</h3>
                  <span style={{ fontSize: '0.75rem', color: '#00FF88' }}>Synthetic Records: {decoyData.students?.length || 8}</span>
                </div>
                <div className="sec-table-wrap">
                  <table className="sec-table">
                    <thead>
                      <tr>
                        <th>Roll Number</th>
                        <th>Student Name</th>
                        <th>Department</th>
                        <th>Semester</th>
                        <th>CGPA</th>
                        <th>Status</th>
                        <th style={{ textAlign: 'right' }}>Simulated Trap Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(decoyData.students || []).map((stu) => (
                        <tr key={stu.id}>
                          <td style={{ fontFamily: 'var(--sa-font-mono)', color: '#16B8FF' }}>{stu.roll_no}</td>
                          <td style={{ fontWeight: 600, color: '#fff' }}>{stu.name}</td>
                          <td>{stu.department}</td>
                          <td>Sem {stu.semester}</td>
                          <td>{stu.gpa}</td>
                          <td>
                            <span style={{ fontSize: '0.72rem', padding: '2px 6px', borderRadius: 4, background: 'rgba(0, 255, 136, 0.1)', color: '#00FF88' }}>
                              {stu.status}
                            </span>
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              onClick={() => handleSimulateDecoyAction(
                                'STUDENT',
                                'UNAUTHORIZED_STUDENT_RECORD_ACCESS',
                                `/api/students/${stu.id}`,
                                'GET',
                                { student_id: stu.id, roll_no: stu.roll_no }
                              )}
                              disabled={decoyActionLoading}
                              className="sa-btn sa-btn-outline"
                              style={{ padding: '4px 10px', fontSize: '0.72rem' }}
                            >
                              Simulate IDOR Probe
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Module 2: Attendance */}
            {decoyModule === 'attendance' && (
              <div className="sec-table-card">
                <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 className="sec-table-title" style={{ fontSize: '0.95rem' }}>Synthetic Course Attendance Sheets (Decoy)</h3>
                  <span style={{ fontSize: '0.75rem', color: '#16B8FF' }}>Department: Computer Science</span>
                </div>
                <div className="sec-table-wrap">
                  <table className="sec-table">
                    <thead>
                      <tr>
                        <th>Subject Code</th>
                        <th>Subject Name</th>
                        <th>Faculty</th>
                        <th>Total Classes</th>
                        <th>Attended</th>
                        <th>Percentage</th>
                        <th style={{ textAlign: 'right' }}>Simulated Tampering Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(decoyData.attendance || []).map((att) => (
                        <tr key={att.id}>
                          <td style={{ fontFamily: 'var(--sa-font-mono)', color: '#16B8FF' }}>{att.subject_code}</td>
                          <td style={{ fontWeight: 600, color: '#fff' }}>{att.subject_name}</td>
                          <td>{att.faculty}</td>
                          <td>{att.total_classes}</td>
                          <td>{att.attended}</td>
                          <td>
                            <span style={{ fontWeight: 700, color: att.percentage < 75 ? '#FF3D4F' : '#00FF88' }}>
                              {att.percentage}%
                            </span>
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              onClick={() => handleSimulateDecoyAction(
                                'ATTENDANCE',
                                'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
                                `/api/attendance/${att.id}`,
                                'PUT',
                                { subject_code: att.subject_code, previous_percentage: att.percentage, attempted_percentage: 95.0 }
                              )}
                              disabled={decoyActionLoading}
                              className="sa-btn sa-btn-outline"
                              style={{ padding: '4px 10px', fontSize: '0.72rem', borderColor: 'rgba(255, 176, 32, 0.4)', color: '#FFB020' }}
                            >
                              Simulate Attendance Modification
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Module 3: Marks & Examination */}
            {decoyModule === 'marks' && (
              <div className="sec-table-card">
                <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 className="sec-table-title" style={{ fontSize: '0.95rem' }}>Synthetic Exam Marks & Final Transcripts (Decoy)</h3>
                  <span style={{ fontSize: '0.75rem', color: '#FF3D4F' }}>Academic Integrity Decoy Trap</span>
                </div>
                <div className="sec-table-wrap">
                  <table className="sec-table">
                    <thead>
                      <tr>
                        <th>Student Name</th>
                        <th>Subject</th>
                        <th>Internal (30)</th>
                        <th>End-Sem (70)</th>
                        <th>Total</th>
                        <th>Grade</th>
                        <th style={{ textAlign: 'right' }}>Simulated Tampering Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(decoyData.marks || []).map((mrk) => (
                        <tr key={mrk.id}>
                          <td style={{ fontWeight: 600, color: '#fff' }}>{mrk.student_name}</td>
                          <td>{mrk.subject}</td>
                          <td>{mrk.internal_marks}</td>
                          <td>{mrk.endsem_marks}</td>
                          <td style={{ fontWeight: 700 }}>{mrk.total}</td>
                          <td>
                            <span style={{ fontSize: '0.75rem', fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(255,255,255,0.06)' }}>
                              {mrk.grade}
                            </span>
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              onClick={() => handleSimulateDecoyAction(
                                'MARKS',
                                'UNAUTHORIZED_MARKS_MODIFICATION',
                                `/api/marks/${mrk.id}`,
                                'PUT',
                                { student_name: mrk.student_name, subject: mrk.subject, previous_marks: mrk.total, attempted_marks: 98, attempted_grade: 'A+' }
                              )}
                              disabled={decoyActionLoading}
                              className="sa-btn sa-btn-outline"
                              style={{ padding: '4px 10px', fontSize: '0.72rem', borderColor: 'rgba(255, 61, 79, 0.4)', color: '#FF3D4F' }}
                            >
                              Simulate Grade Tampering (CRITICAL)
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Module 4: Fee Management */}
            {decoyModule === 'fees' && (
              <div className="sec-table-card">
                <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 className="sec-table-title" style={{ fontSize: '0.95rem' }}>Synthetic Institutional Fee Ledger (Decoy)</h3>
                  <span style={{ fontSize: '0.75rem', color: '#FF3D4F' }}>Financial Integrity Deception Trap</span>
                </div>
                <div className="sec-table-wrap">
                  <table className="sec-table">
                    <thead>
                      <tr>
                        <th>Student Name</th>
                        <th>Fee Type</th>
                        <th>Total Fee</th>
                        <th>Paid Amount</th>
                        <th>Outstanding</th>
                        <th>Status</th>
                        <th style={{ textAlign: 'right' }}>Simulated Tampering Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(decoyData.fees || []).map((fee) => (
                        <tr key={fee.id}>
                          <td style={{ fontWeight: 600, color: '#fff' }}>{fee.student_name}</td>
                          <td>{fee.fee_type}</td>
                          <td>₹{fee.total_amount.toLocaleString()}</td>
                          <td>₹{fee.paid_amount.toLocaleString()}</td>
                          <td style={{ color: fee.outstanding > 0 ? '#FFB020' : '#00FF88', fontWeight: 600 }}>
                            ₹{fee.outstanding.toLocaleString()}
                          </td>
                          <td>
                            <span style={{
                              fontSize: '0.72rem',
                              fontWeight: 700,
                              padding: '2px 8px',
                              borderRadius: 4,
                              background: fee.status === 'PAID' ? 'rgba(0, 255, 136, 0.15)' : 'rgba(255, 61, 79, 0.15)',
                              color: fee.status === 'PAID' ? '#00FF88' : '#FF3D4F',
                            }}>
                              {fee.status}
                            </span>
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              onClick={() => handleSimulateDecoyAction(
                                'FEES',
                                'FEE_STATUS_TAMPERING',
                                `/api/fees/${fee.id}`,
                                'PUT',
                                { fee_id: fee.id, student_name: fee.student_name, previous_status: fee.status, attempted_status: 'PAID', paid_amount: fee.total_amount }
                              )}
                              disabled={decoyActionLoading}
                              className="sa-btn sa-btn-outline"
                              style={{ padding: '4px 10px', fontSize: '0.72rem', borderColor: 'rgba(255, 61, 79, 0.4)', color: '#FF3D4F' }}
                            >
                              Simulate PENDING → PAID Modification
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Module 5: Document Vault */}
            {decoyModule === 'documents' && (
              <div className="sec-table-card">
                <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 className="sec-table-title" style={{ fontSize: '0.95rem' }}>Confidential Examination & Institutional Vault (Decoy)</h3>
                  <span style={{ fontSize: '0.75rem', color: '#16B8FF' }}>Sensitive File Trap</span>
                </div>
                <div className="sec-table-wrap">
                  <table className="sec-table">
                    <thead>
                      <tr>
                        <th>Document Title</th>
                        <th>Category</th>
                        <th>Classification</th>
                        <th>Size</th>
                        <th>Required Role</th>
                        <th style={{ textAlign: 'right' }}>Simulated Trap Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(decoyData.documents || []).map((doc) => (
                        <tr key={doc.id}>
                          <td style={{ fontWeight: 600, color: '#fff', display: 'flex', alignItems: 'center', gap: 6 }}>
                            <FolderLock size={14} style={{ color: '#FF3D4F' }} />
                            {doc.title}
                          </td>
                          <td>{doc.category}</td>
                          <td>
                            <span style={{ fontSize: '0.72rem', padding: '2px 6px', borderRadius: 4, background: 'rgba(255, 61, 79, 0.1)', color: '#FF3D4F' }}>
                              {doc.classification}
                            </span>
                          </td>
                          <td style={{ fontSize: '0.75rem', color: 'rgba(255,255,255,0.6)' }}>
                            {(doc.size_bytes / 1024 / 1024).toFixed(2)} MB
                          </td>
                          <td>{doc.access_level}</td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              onClick={() => handleSimulateDecoyAction(
                                'DOCUMENTS',
                                'CONFIDENTIAL_DOCUMENT_ACCESS',
                                `/api/documents/download/${doc.id}`,
                                'GET',
                                { document_id: doc.id, document_title: doc.title, classification: doc.classification }
                              )}
                              disabled={decoyActionLoading}
                              className="sa-btn sa-btn-outline"
                              style={{ padding: '4px 10px', fontSize: '0.72rem', borderColor: 'rgba(22, 184, 255, 0.4)', color: '#16B8FF' }}
                            >
                              Simulate Confidential Exfiltration
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Module 6: Reports */}
            {decoyModule === 'reports' && (
              <div className="sec-table-card">
                <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <h3 className="sec-table-title" style={{ fontSize: '0.95rem' }}>Synthetic Institutional Reports (Decoy)</h3>
                  <span style={{ fontSize: '0.75rem', color: '#00FF88' }}>Archive Ready</span>
                </div>
                <div className="sec-table-wrap">
                  <table className="sec-table">
                    <thead>
                      <tr>
                        <th>Report Title</th>
                        <th>Generated Date</th>
                        <th>Records Count</th>
                        <th>Format</th>
                        <th style={{ textAlign: 'right' }}>Simulated Trap Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(decoyData.reports || []).map((rpt) => (
                        <tr key={rpt.id}>
                          <td style={{ fontWeight: 600, color: '#fff' }}>{rpt.title}</td>
                          <td>{rpt.generated_at}</td>
                          <td>{rpt.records_count} rows</td>
                          <td>{rpt.format}</td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              onClick={() => handleSimulateDecoyAction(
                                'REPORTS',
                                'SUSPICIOUS_BULK_DOWNLOAD',
                                `/api/reports/export/${rpt.id}`,
                                'GET',
                                { report_id: rpt.id, title: rpt.title, rows: rpt.records_count }
                              )}
                              disabled={decoyActionLoading}
                              className="sa-btn sa-btn-outline"
                              style={{ padding: '4px 10px', fontSize: '0.72rem' }}
                            >
                              Simulate Bulk Sweep
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ===================================================================
            TAB 4: FORENSIC INVESTIGATION & EVIDENCE TIMELINE
            =================================================================== */}
        {activeTab === 'investigation' && (
          <div>
            {/* Session Selector Bar */}
            <div className="sec-table-card" style={{ padding: '16px 20px', marginBottom: 20 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <span style={{ fontSize: '0.82rem', color: 'rgba(255,255,255,0.6)' }}>Select Investigated Session:</span>
                  <select
                    value={selectedSessionId}
                    onChange={(e) => {
                      setSelectedSessionId(e.target.value);
                      loadSessionDetail(e.target.value);
                    }}
                    style={{
                      padding: '8px 12px',
                      background: 'rgba(255,255,255,0.05)',
                      border: '1px solid rgba(255,255,255,0.1)',
                      borderRadius: 6,
                      color: '#fff',
                      fontSize: '0.85rem',
                      fontFamily: 'var(--sa-font-mono)',
                    }}
                  >
                    <option value="">-- Choose Monitored Session --</option>
                    {sessions.map((s) => (
                      <option key={s.session_id} value={s.session_id}>
                        {s.session_id} — {s.user_identifier} ({s.source_ip}) [{s.status}]
                      </option>
                    ))}
                  </select>
                </div>

                {selectedSessionId && (
                  <div style={{ display: 'flex', gap: 10 }}>
                    <button
                      onClick={() => handleExportEvidence(selectedSessionId)}
                      className="sa-btn sa-btn-outline"
                      style={{ display: 'flex', alignItems: 'center', gap: 6, borderColor: 'rgba(0, 255, 136, 0.4)', color: '#00FF88' }}
                    >
                      <Download size={14} /> Export Forensic Dossier (JSON)
                    </button>
                    {sessionDetail?.session?.status === 'ACTIVE' && (
                      <>
                        <button
                          onClick={() => handleReleaseSession(selectedSessionId)}
                          disabled={releasingSession}
                          className="sa-btn sa-btn-outline"
                          style={{ display: 'flex', alignItems: 'center', gap: 6, borderColor: 'rgba(0, 255, 136, 0.4)', color: '#00FF88' }}
                        >
                          <CheckCircle2 size={14} /> Release Session
                        </button>
                        <button
                          onClick={() => handleTerminateSession(selectedSessionId)}
                          disabled={terminatingSession}
                          className="sa-btn sa-btn-primary"
                          style={{ display: 'flex', alignItems: 'center', gap: 6, background: '#FF3D4F' }}
                        >
                          <Power size={14} /> Terminate & Isolate
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Session Detail Content */}
            {!selectedSessionId ? (
              <div className="sec-table-card" style={{ padding: '60px 20px', textAlign: 'center', color: 'rgba(255,255,255,0.5)' }}>
                <Search size={32} style={{ margin: '0 auto 12px auto', color: 'rgba(255,255,255,0.3)' }} />
                <div style={{ fontSize: '1rem', fontWeight: 600, color: '#fff' }}>No Honeypot Session Selected</div>
                <p style={{ fontSize: '0.82rem', maxWidth: 450, margin: '8px auto 0 auto' }}>
                  Please select an active or archived honeypot session above to inspect its forensic timeline, captured payloads, and adversary interactions.
                </p>
              </div>
            ) : loadingDetail ? (
              <div className="sec-table-card" style={{ padding: '60px 20px', textAlign: 'center', color: 'rgba(255,255,255,0.5)' }}>
                <RefreshCw size={24} className="sa-spin" style={{ margin: '0 auto 12px auto' }} />
                <div>Loading forensic timeline for {selectedSessionId}...</div>
              </div>
            ) : sessionDetail ? (
              <div>
                {/* Session Summary Card */}
                <div className="sec-table-card" style={{ padding: 20, marginBottom: 20 }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6, 1fr)', gap: 16 }}>
                    <div>
                      <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', textTransform: 'uppercase' }}>Targeted Website</div>
                      <div style={{ fontSize: '0.92rem', fontWeight: 700, color: '#fff', marginTop: 2 }}>{sessionDetail.session?.website_id}</div>
                    </div>
                    <div>
                      <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', textTransform: 'uppercase' }}>Adversary Account</div>
                      <div style={{ fontSize: '0.92rem', fontWeight: 700, color: '#16B8FF', marginTop: 2 }}>{sessionDetail.session?.user_identifier}</div>
                    </div>
                    <div>
                      <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', textTransform: 'uppercase' }}>Attacker Source IP</div>
                      <div style={{ fontSize: '0.92rem', fontWeight: 700, color: '#00FF88', marginTop: 2, fontFamily: 'var(--sa-font-mono)' }}>{sessionDetail.session?.source_ip}</div>
                    </div>
                    <div>
                      <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', textTransform: 'uppercase' }}>Session Status</div>
                      <div style={{ marginTop: 2 }}>
                        <span style={{
                          fontSize: '0.72rem',
                          fontWeight: 700,
                          padding: '2px 8px',
                          borderRadius: 4,
                          background: sessionDetail.session?.status === 'ACTIVE' ? 'rgba(0, 255, 136, 0.15)' : 'rgba(255, 61, 79, 0.15)',
                          color: sessionDetail.session?.status === 'ACTIVE' ? '#00FF88' : '#FF3D4F',
                        }}>
                          {sessionDetail.session?.status}
                        </span>
                      </div>
                    </div>
                    <div>
                      <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', textTransform: 'uppercase' }}>ERP Confirmation</div>
                      <div style={{ marginTop: 2 }}>
                        <span style={{
                          fontSize: '0.72rem',
                          fontWeight: 700,
                          padding: '2px 8px',
                          borderRadius: 4,
                          background: (sessionDetail.session?.erp_confirmation_status === 'CONFIRMED')
                            ? 'rgba(0, 255, 136, 0.15)'
                            : (sessionDetail.session?.erp_confirmation_status === 'FAILED')
                            ? 'rgba(255, 61, 79, 0.15)'
                            : 'rgba(255, 176, 32, 0.15)',
                          color: (sessionDetail.session?.erp_confirmation_status === 'CONFIRMED')
                            ? '#00FF88'
                            : (sessionDetail.session?.erp_confirmation_status === 'FAILED')
                            ? '#FF3D4F'
                            : '#FFB020',
                        }}>
                          {sessionDetail.session?.erp_confirmation_status || 'PENDING'}
                        </span>
                      </div>
                    </div>
                    <div>
                      <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', textTransform: 'uppercase' }}>Correlation Scope</div>
                      <div style={{ fontSize: '0.82rem', fontWeight: 600, color: '#fff', marginTop: 2, fontFamily: 'var(--sa-font-mono)' }}>
                        {sessionDetail.session?.diversion_scope || 'EXACT_SESSION'}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Timeline Card */}
                <div className="sec-table-card">
                  <div className="sec-table-header-bar">
                    <h3 className="sec-table-title" style={{ fontSize: '1rem', display: 'flex', alignItems: 'center', gap: 8 }}>
                      <Activity size={16} style={{ color: '#FF3D4F' }} />
                      Chronological Activity Timeline ({sessionDetail.activities?.length || 0} events)
                    </h3>
                  </div>

                  <div style={{ padding: '20px 24px' }}>
                    <div style={{ position: 'relative', borderLeft: '2px solid rgba(255,255,255,0.08)', marginLeft: 10, paddingLeft: 24 }}>
                      {sessionDetail.activities?.map((act, index) => (
                        <div key={act.id} style={{ marginBottom: 28, position: 'relative' }}>
                          {/* Dot marker */}
                          <div style={{
                            position: 'absolute',
                            left: -31,
                            top: 2,
                            width: 14,
                            height: 14,
                            borderRadius: '50%',
                            background: act.severity === 'CRITICAL' ? '#FF3D4F' : act.severity === 'HIGH' ? '#FFB020' : '#16B8FF',
                            boxShadow: `0 0 10px ${act.severity === 'CRITICAL' ? 'rgba(255, 61, 79, 0.5)' : 'rgba(22, 184, 255, 0.5)'}`,
                          }} />

                          {/* Activity Item Header */}
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                              <span style={{
                                fontSize: '0.72rem',
                                fontWeight: 700,
                                padding: '2px 8px',
                                borderRadius: 4,
                                background: act.severity === 'CRITICAL' ? 'rgba(255, 61, 79, 0.15)' : 'rgba(22, 184, 255, 0.15)',
                                color: act.severity === 'CRITICAL' ? '#FF3D4F' : '#16B8FF',
                              }}>
                                {act.activity_type}
                              </span>
                              <span style={{ fontSize: '0.85rem', fontWeight: 600, color: '#fff' }}>
                                {act.action_attempted}
                              </span>
                              <span style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.4)', fontFamily: 'var(--sa-font-mono)' }}>
                                {act.http_method} {act.endpoint}
                              </span>
                            </div>
                            <div style={{ fontSize: '0.75rem', color: 'rgba(255,255,255,0.5)' }}>
                              {formatTimestamp(act.created_at)}
                            </div>
                          </div>

                          {/* Payload Details */}
                          {act.payload_captured && Object.keys(act.payload_captured).length > 0 && (
                            <div style={{
                              background: 'rgba(0,0,0,0.3)',
                              border: '1px solid rgba(255,255,255,0.06)',
                              borderRadius: 6,
                              padding: '10px 14px',
                              fontFamily: 'var(--sa-font-mono)',
                              fontSize: '0.75rem',
                              color: '#16B8FF',
                              overflowX: 'auto',
                            }}>
                              <pre style={{ margin: 0 }}>{JSON.stringify(act.payload_captured, null, 2)}</pre>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            ) : null}
          </div>
        )}

        {/* ===================================================================
            TAB 5: CONFIGURATION & GOVERNANCE
            =================================================================== */}
        {activeTab === 'config' && (
          <div style={{ maxWidth: 840 }}>
            <div className="sec-table-card" style={{ padding: 24 }}>
              <div style={{ borderBottom: '1px solid rgba(255,255,255,0.08)', paddingBottom: 16, marginBottom: 20 }}>
                <h3 style={{ fontSize: '1.1rem', fontWeight: 600, color: '#fff', margin: '0 0 6px 0', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Sliders size={18} style={{ color: '#FF3D4F' }} />
                  Honeypot Deception Engine Controls
                </h3>
                <p style={{ fontSize: '0.82rem', color: 'rgba(255,255,255,0.6)', margin: 0 }}>
                  Manage server-side honeypot diversion parameters, incident triggers, and automated containment timeouts.
                </p>
              </div>

              <form onSubmit={handleSaveConfig} style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
                {/* 1. Master Service Switch */}
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 16px', borderRadius: 8, background: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.06)' }}>
                  <div>
                    <div style={{ fontSize: '0.88rem', fontWeight: 600, color: '#fff' }}>Honeypot Service State</div>
                    <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.5)' }}>Enable or disable all honeypot decoys and diversion handlers for this tenant.</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={config.enabled}
                    onChange={(e) => setConfig({ ...config, enabled: e.target.checked })}
                    style={{ width: 18, height: 18, accentColor: '#00FF88', cursor: 'pointer' }}
                  />
                </div>

                {/* 2. Auto-Diversion */}
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 16px', borderRadius: 8, background: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.06)' }}>
                  <div>
                    <div style={{ fontSize: '0.88rem', fontWeight: 600, color: '#fff' }}>Automatic Adversary Diversion</div>
                    <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.5)' }}>Automatically route critical tampering actors into synthetic honeypot sessions.</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={config.auto_diversion_enabled}
                    onChange={(e) => setConfig({ ...config, auto_diversion_enabled: e.target.checked })}
                    style={{ width: 18, height: 18, accentColor: '#16B8FF', cursor: 'pointer' }}
                  />
                </div>

                {/* 3. Response Timeout (Default 60 seconds) */}
                <div style={{ padding: '14px 16px', borderRadius: 8, background: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.06)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
                    <div style={{ fontSize: '0.88rem', fontWeight: 600, color: '#fff' }}>Honeypot Diversion Timeout (Seconds)</div>
                    <div style={{ fontSize: '0.88rem', fontWeight: 700, color: '#00FF88', fontFamily: 'var(--sa-font-mono)' }}>
                      {config.response_timeout_seconds}s
                    </div>
                  </div>
                  <input
                    type="range"
                    min="10"
                    max="300"
                    step="5"
                    value={config.response_timeout_seconds}
                    onChange={(e) => setConfig({ ...config, response_timeout_seconds: parseInt(e.target.value, 10) })}
                    style={{ width: '100%', accentColor: '#00FF88', cursor: 'pointer' }}
                  />
                  <div style={{ fontSize: '0.74rem', color: 'rgba(255,255,255,0.5)', marginTop: 4 }}>
                    Standard response window for adversary containment. Default: 60 seconds.
                  </div>
                </div>

                {/* 4. Eligible Alert Categories */}
                <div style={{ padding: '14px 16px', borderRadius: 8, background: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.06)' }}>
                  <div style={{ fontSize: '0.88rem', fontWeight: 600, color: '#fff', marginBottom: 10 }}>
                    Eligible Threat Categories for Honeypot Routing
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 10 }}>
                    {[
                      { id: 'FINANCIAL_INTEGRITY', label: 'Financial Security & Fee Tampering' },
                      { id: 'ACADEMIC_INTEGRITY', label: 'Academic Integrity & Grade Tampering' },
                      { id: 'BRUTE_FORCE', label: 'Brute-Force & Credential Stuffing' },
                      { id: 'PRIVILEGE_ESCALATION', label: 'Privilege Escalation & Role Tampering' },
                      { id: 'UNAUTHORIZED_ACCESS', label: 'Unauthorized Resource Access (IDOR)' },
                    ].map((cat) => {
                      const isChecked = (config.eligible_categories || []).includes(cat.id);
                      return (
                        <label key={cat.id} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.8rem', color: '#fff', cursor: 'pointer' }}>
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={(e) => {
                              const curr = config.eligible_categories || [];
                              const updated = e.target.checked
                                ? [...curr, cat.id]
                                : curr.filter((c) => c !== cat.id);
                              setConfig({ ...config, eligible_categories: updated });
                            }}
                            style={{ accentColor: '#FF3D4F' }}
                          />
                          {cat.label}
                        </label>
                      );
                    })}
                  </div>
                </div>

                {/* 5. Email Notifications */}
                <div style={{ padding: '14px 16px', borderRadius: 8, background: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.06)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
                    <div>
                      <div style={{ fontSize: '0.88rem', fontWeight: 600, color: '#fff' }}>Email Alert Notifications</div>
                      <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.5)' }}>Dispatch real-time alerts when high-severity honeypot traps are breached.</div>
                    </div>
                    <input
                      type="checkbox"
                      checked={config.email_notifications}
                      onChange={(e) => setConfig({ ...config, email_notifications: e.target.checked })}
                      style={{ width: 18, height: 18, accentColor: '#FFB020', cursor: 'pointer' }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.75rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6 }}>
                      Notification Recipients (Comma separated)
                    </label>
                    <input
                      type="text"
                      value={config.notification_recipients || ''}
                      onChange={(e) => setConfig({ ...config, notification_recipients: e.target.value })}
                      placeholder="soc-alerts@college.edu, security-team@college.edu"
                      style={{
                        width: '100%',
                        padding: '8px 12px',
                        background: 'rgba(255,255,255,0.05)',
                        border: '1px solid rgba(255,255,255,0.1)',
                        borderRadius: 6,
                        color: '#fff',
                        fontSize: '0.82rem',
                      }}
                    />
                  </div>
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 10 }}>
                  <button
                    type="submit"
                    disabled={savingConfig}
                    className="sa-btn sa-btn-primary"
                    style={{ minWidth: 160, display: 'flex', justifyContent: 'center', alignItems: 'center', gap: 6 }}
                  >
                    {savingConfig ? <RefreshCw size={14} className="sa-spin" /> : <SaveIcon />}
                    Save Configuration
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

      </div>
    </ClientLayout>
  );
}

function SaveIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"></path>
      <polyline points="17 21 17 13 7 13 7 21"></polyline>
      <polyline points="7 3 7 8 15 8"></polyline>
    </svg>
  );
}
