import React, { useState, useEffect } from 'react';
import ClientLayout from '../../components/client/ClientLayout';
import {
  MessageSquareCheck,
  CheckCircle2,
  XCircle,
  HelpCircle,
  RefreshCw,
  Send,
  Filter,
  ShieldAlert,
  User,
  Calendar,
  Layers,
  ChevronRight,
  AlertTriangle,
} from 'lucide-react';
import {
  fetchAnalystFeedback,
  submitAnalystFeedback,
  fetchSecurityEvents,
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

export default function FeedbackPage() {
  const currentUser = getSessionUser() || { role: 'ANALYST', name: 'Analyst' };
  const isAdmin = currentUser.role === 'ADMIN';

  const [feedbackList, setFeedbackList] = useState([]);
  const [recentEvents, setRecentEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState(null);
  const [verdictFilter, setVerdictFilter] = useState('ALL');

  // Form State
  const [selectedEventId, setSelectedEventId] = useState('');
  const [incidentId, setIncidentId] = useState('');
  const [targetEntity, setTargetEntity] = useState('');
  const [verdict, setVerdict] = useState('TRUE_POSITIVE');
  const [reason, setReason] = useState('');

  async function loadData() {
    setLoading(true);
    setError(null);
    try {
      const params = {};
      if (verdictFilter !== 'ALL') params.verdict = verdictFilter;

      const [fbRes, evRes] = await Promise.all([
        fetchAnalystFeedback(params),
        fetchSecurityEvents({ limit: 30, severity: 'HIGH' }),
      ]);

      if (fbRes.success) {
        setFeedbackList(fbRes.feedback || []);
      }
      if (evRes.success) {
        setRecentEvents(evRes.events || []);
      }
    } catch (err) {
      setError(err.message || 'Failed to load feedback records.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, [verdictFilter]);

  function handleSelectEvent(e) {
    const val = e.target.value;
    setSelectedEventId(val);
    const ev = recentEvents.find((x) => String(x.id) === String(val) || String(x.event_id) === String(val));
    if (ev) {
      setTargetEntity(ev.user_id || ev.ip_address || '');
      setIncidentId(ev.event_id || '');
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (!reason.trim()) {
      setError('Please provide a forensic justification for your calibration verdict.');
      return;
    }

    setSubmitting(true);
    setError(null);
    setSuccessMsg(null);

    try {
      const res = await submitAnalystFeedback({
        event_id: selectedEventId || null,
        incident_id: incidentId.trim() || null,
        target_entity: targetEntity.trim() || null,
        verdict,
        reason: reason.trim(),
      });

      if (res.success) {
        setSuccessMsg('Feedback submitted successfully. Telemetry factored into calibration weights.');
        setReason('');
        setSelectedEventId('');
        setIncidentId('');
        setTargetEntity('');
        loadData();
      } else {
        setError(res.error || 'Failed to submit feedback.');
      }
    } catch (err) {
      setError(err.message || 'Error communicating with feedback service.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <ClientLayout title="Analyst Feedback Loop">
      <div className="sa-page-container" style={{ padding: '24px 32px' }}>
        {/* Header Bar */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
          <div>
            <h1 style={{ fontSize: '1.45rem', fontWeight: 700, margin: '0 0 6px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 10 }}>
              <MessageSquareCheck size={26} style={{ color: '#16B8FF' }} />
              Model Feedback & Detection Calibration Loop
            </h1>
            <p style={{ margin: 0, fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)' }}>
              Empower SOC Analysts to tag telemetry verdicts (True Positive vs False Positive) to factor into future Trust Score penalties.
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

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.6fr', gap: 24, alignItems: 'start' }}>
          {/* Submission Card */}
          <div className="sec-table-card" style={{ padding: 22 }}>
            <h3 style={{ fontSize: '1.05rem', fontWeight: 600, margin: '0 0 16px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Send size={16} style={{ color: '#00FF88' }} /> Submit Model Evaluation Verdict
            </h3>

            <form onSubmit={handleSubmit}>
              <div style={{ marginBottom: 14 }}>
                <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                  Select Correlated Security Event (Optional)
                </label>
                <select
                  value={selectedEventId}
                  onChange={handleSelectEvent}
                  className="sa-input"
                  style={{ width: '100%', fontSize: '0.82rem' }}
                >
                  <option value="">-- Choose from recent high-severity events --</option>
                  {recentEvents.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      [{ev.severity}] {ev.event_type} — {ev.user_id || ev.ip_address || 'Unknown'} ({ev.event_id})
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 14 }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                    Incident / Event Ref
                  </label>
                  <input
                    type="text"
                    value={incidentId}
                    onChange={(e) => setIncidentId(e.target.value)}
                    placeholder="e.g. INC-4891 or EVT-819"
                    className="sa-input"
                    style={{ width: '100%', fontSize: '0.82rem' }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                    Target Entity (Account or IP)
                  </label>
                  <input
                    type="text"
                    value={targetEntity}
                    onChange={(e) => setTargetEntity(e.target.value)}
                    placeholder="e.g. admin@corp.io or 192.168.1.10"
                    className="sa-input"
                    style={{ width: '100%', fontSize: '0.82rem' }}
                  />
                </div>
              </div>

              <div style={{ marginBottom: 14 }}>
                <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                  Evaluation Verdict
                </label>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 8 }}>
                  <button
                    type="button"
                    onClick={() => setVerdict('TRUE_POSITIVE')}
                    className="sa-btn"
                    style={{
                      fontSize: '0.75rem',
                      fontWeight: 600,
                      background: verdict === 'TRUE_POSITIVE' ? 'rgba(255, 61, 79, 0.2)' : 'rgba(255,255,255,0.05)',
                      color: verdict === 'TRUE_POSITIVE' ? '#FF3D4F' : 'rgba(255,255,255,0.6)',
                      border: `1px solid ${verdict === 'TRUE_POSITIVE' ? '#FF3D4F' : 'rgba(255,255,255,0.1)'}`,
                    }}
                  >
                    <ShieldAlert size={13} style={{ marginRight: 4 }} /> True Positive
                  </button>
                  <button
                    type="button"
                    onClick={() => setVerdict('FALSE_POSITIVE')}
                    className="sa-btn"
                    style={{
                      fontSize: '0.75rem',
                      fontWeight: 600,
                      background: verdict === 'FALSE_POSITIVE' ? 'rgba(0, 255, 136, 0.2)' : 'rgba(255,255,255,0.05)',
                      color: verdict === 'FALSE_POSITIVE' ? '#00FF88' : 'rgba(255,255,255,0.6)',
                      border: `1px solid ${verdict === 'FALSE_POSITIVE' ? '#00FF88' : 'rgba(255,255,255,0.1)'}`,
                    }}
                  >
                    <CheckCircle2 size={13} style={{ marginRight: 4 }} /> False Positive
                  </button>
                  <button
                    type="button"
                    onClick={() => setVerdict('BENIGN_ANOMALY')}
                    className="sa-btn"
                    style={{
                      fontSize: '0.75rem',
                      fontWeight: 600,
                      background: verdict === 'BENIGN_ANOMALY' ? 'rgba(255, 176, 32, 0.2)' : 'rgba(255,255,255,0.05)',
                      color: verdict === 'BENIGN_ANOMALY' ? '#FFB020' : 'rgba(255,255,255,0.6)',
                      border: `1px solid ${verdict === 'BENIGN_ANOMALY' ? '#FFB020' : 'rgba(255,255,255,0.1)'}`,
                    }}
                  >
                    <HelpCircle size={13} style={{ marginRight: 4 }} /> Benign
                  </button>
                </div>
              </div>

              <div style={{ marginBottom: 18 }}>
                <label style={{ display: 'block', fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginBottom: 6 }}>
                  Investigation Justification & Reasoning *
                </label>
                <textarea
                  rows={4}
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Explain why this detection was accurate or inaccurate based on network context, authorized maintenance, or legitimate user action..."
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
                {submitting ? <RefreshCw size={14} className="sa-spin" /> : <Send size={14} />}
                Record Verdict to Calibration Engine
              </button>
            </form>
          </div>

          {/* Feedback History Table */}
          <div className="sec-table-card">
            <div className="sec-table-header-bar" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div className="sec-table-title-wrap">
                <h2 className="sec-table-title" style={{ fontSize: '1rem', fontWeight: 600 }}>
                  Calibration Records & Review History
                </h2>
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                {['ALL', 'TRUE_POSITIVE', 'FALSE_POSITIVE'].map((f) => (
                  <button
                    key={f}
                    onClick={() => setVerdictFilter(f)}
                    style={{
                      background: verdictFilter === f ? 'rgba(22, 184, 255, 0.2)' : 'transparent',
                      color: verdictFilter === f ? '#16B8FF' : 'rgba(255,255,255,0.6)',
                      border: `1px solid ${verdictFilter === f ? '#16B8FF' : 'rgba(255,255,255,0.1)'}`,
                      borderRadius: 4,
                      padding: '3px 8px',
                      fontSize: '0.72rem',
                      cursor: 'pointer',
                    }}
                  >
                    {f}
                  </button>
                ))}
              </div>
            </div>

            <div className="sec-table-wrap">
              <table className="sec-table">
                <thead>
                  <tr>
                    <th>Verdict</th>
                    <th>Target / Reference</th>
                    <th>Analyst Attribution</th>
                    <th>Forensic Reasoning</th>
                    <th style={{ textAlign: 'right' }}>Submitted</th>
                  </tr>
                </thead>
                <tbody>
                  {loading ? (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', padding: '36px 0', color: 'rgba(255,255,255,0.5)' }}>
                        <RefreshCw size={20} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                        <div>Loading feedback records…</div>
                      </td>
                    </tr>
                  ) : feedbackList.length === 0 ? (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
                        No calibration feedback records found. Submit your first evaluation to calibrate detection weights.
                      </td>
                    </tr>
                  ) : (
                    feedbackList.map((fb) => (
                      <tr key={fb.id}>
                        <td>
                          <span
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 4,
                              padding: '2px 8px',
                              borderRadius: 4,
                              fontSize: '0.72rem',
                              fontWeight: 700,
                              background:
                                fb.verdict === 'TRUE_POSITIVE'
                                  ? 'rgba(255, 61, 79, 0.15)'
                                  : fb.verdict === 'FALSE_POSITIVE'
                                  ? 'rgba(0, 255, 136, 0.15)'
                                  : 'rgba(255, 176, 32, 0.15)',
                              color:
                                fb.verdict === 'TRUE_POSITIVE'
                                  ? '#FF3D4F'
                                  : fb.verdict === 'FALSE_POSITIVE'
                                  ? '#00FF88'
                                  : '#FFB020',
                            }}
                          >
                            {fb.verdict}
                          </span>
                        </td>
                        <td>
                          <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.8rem', fontWeight: 600, color: '#fff' }}>
                            {fb.target_entity || fb.incident_id || 'System Entity'}
                          </div>
                          {fb.incident_id && (
                            <div style={{ fontSize: '0.7rem', color: 'rgba(255,255,255,0.5)' }}>
                              Ref: {fb.incident_id}
                            </div>
                          )}
                        </td>
                        <td>
                          <div style={{ fontSize: '0.8rem', color: '#fff' }}>{fb.analyst_name}</div>
                          <div style={{ fontSize: '0.7rem', color: 'rgba(255,255,255,0.5)' }}>{fb.analyst_role}</div>
                        </td>
                        <td style={{ maxWidth: 220 }}>
                          <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.85)', lineHeight: 1.3 }}>
                            {fb.reason}
                          </div>
                        </td>
                        <td style={{ textAlign: 'right', fontSize: '0.75rem', color: 'rgba(255,255,255,0.5)' }}>
                          {formatTimestamp(fb.created_at)}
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
    </ClientLayout>
  );
}
