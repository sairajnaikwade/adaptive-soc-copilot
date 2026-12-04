import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Layers,
  User,
  Globe,
  Search,
  Filter,
  Eye,
  RefreshCw,
  ChevronRight,
  Shield,
  Activity,
  Flag,
  ArrowRight,
  Check,
} from 'lucide-react';
import { useNavigate, Link } from 'react-router-dom';
import ClientLayout from '../../components/client/ClientLayout';
import CriticalCountdownTimer from '../../components/client/CriticalCountdownTimer';
import { fetchIncidents, acknowledgeIncident } from '../../services/securityApi';
import { subscribeToRealtimeEvent } from '../../services/realtimeClient';

function formatTime(t) {
  if (!t) return '--';
  const d = new Date(t);
  return isNaN(d.getTime()) ? String(t) : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
}

const STATUS_BADGES = {
  PENDING_ACKNOWLEDGEMENT: { bg: 'rgba(255, 61, 79, 0.25)', border: 'rgba(255, 61, 79, 0.6)', color: '#FF3D4F', label: 'PENDING ACK' },
  ACKNOWLEDGED: { bg: 'rgba(22, 184, 255, 0.2)', border: 'rgba(22, 184, 255, 0.5)', color: '#16B8FF', label: 'ACKNOWLEDGED' },
  DIVERTED_TO_HONEYPOT: { bg: 'rgba(255, 61, 79, 0.25)', border: 'rgba(255, 61, 79, 0.6)', color: '#FF647C', label: 'HONEYPOT DIVERTED' },
  DIVERSION_FAILED: { bg: 'rgba(255, 176, 32, 0.25)', border: 'rgba(255, 176, 32, 0.6)', color: '#FFB020', label: 'DIVERSION FAILED' },
  AUTO_BLOCKED: { bg: 'rgba(255, 61, 79, 0.3)', border: 'rgba(255, 61, 79, 0.8)', color: '#FF3D4F', label: 'LEGACY BLOCKED' },
  MANUALLY_BLOCKED: { bg: 'rgba(255, 176, 32, 0.25)', border: 'rgba(255, 176, 32, 0.6)', color: '#FFB020', label: 'MANUALLY BLOCKED' },
  BLOCK_FAILED: { bg: 'rgba(255, 61, 79, 0.4)', border: 'rgba(255, 61, 79, 0.9)', color: '#FF3D4F', label: 'BLOCK FAILED' },
  BLOCKED: { bg: 'rgba(255, 61, 79, 0.3)', border: 'rgba(255, 61, 79, 0.8)', color: '#FF3D4F', label: 'BLOCKED' },
  OPEN: { bg: 'rgba(255, 61, 79, 0.15)', border: 'rgba(255, 61, 79, 0.35)', color: '#FF3D4F', label: 'OPEN' },
  INVESTIGATING: { bg: 'rgba(22, 184, 255, 0.15)', border: 'rgba(22, 184, 255, 0.35)', color: '#16B8FF', label: 'INVESTIGATING' },
  CONTAINED: { bg: 'rgba(255, 176, 32, 0.15)', border: 'rgba(255, 176, 32, 0.35)', color: '#FFB020', label: 'CONTAINED' },
  RESOLVED: { bg: 'rgba(0, 230, 118, 0.15)', border: 'rgba(0, 230, 118, 0.35)', color: '#00FF88', label: 'RESOLVED' },
  FALSE_POSITIVE: { bg: 'rgba(160, 181, 170, 0.15)', border: 'rgba(160, 181, 170, 0.35)', color: '#A0B5AA', label: 'FALSE POSITIVE' },
};

export default function IncidentsListPage() {
  const navigate = useNavigate();
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [acknowledgingId, setAcknowledgingId] = useState(null);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { ok, data } = await fetchIncidents({
        status: statusFilter !== 'ALL' ? statusFilter : undefined,
        severity: severityFilter !== 'ALL' ? severityFilter : undefined,
        search: searchTerm.trim() || undefined,
      });
      if (ok && data.success) {
        setIncidents(data.incidents || []);
      } else {
        setError(data?.error || 'Failed to load incident investigation cases.');
      }
    } catch {
      setError('Network error while loading incidents.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, severityFilter, searchTerm]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  // Real-time updates
  useEffect(() => {
    const unsubSec = subscribeToRealtimeEvent('SECURITY_EVENT', () => loadIncidents());
    const unsubCrit = subscribeToRealtimeEvent('CRITICAL_INCIDENT_CREATED', () => loadIncidents());
    const unsubAck = subscribeToRealtimeEvent('CRITICAL_INCIDENT_ACKNOWLEDGED', () => loadIncidents());
    const unsubBlk = subscribeToRealtimeEvent('CRITICAL_INCIDENT_BLOCKED', () => loadIncidents());
    return () => {
      unsubSec();
      unsubCrit();
      unsubAck();
      unsubBlk();
    };
  }, [loadIncidents]);

  const handleQuickAcknowledge = async (e, inc) => {
    e.stopPropagation();
    const id = inc.id || inc.incident_id;
    if (!id) return;
    setAcknowledgingId(id);
    try {
      const { ok, data } = await acknowledgeIncident(id, 'Incident acknowledged via incidents list view');
      if (ok && data?.success) {
        loadIncidents();
      } else {
        alert(data?.error || 'Failed to acknowledge incident.');
      }
    } catch {
      alert('Network error while acknowledging incident.');
    } finally {
      setAcknowledgingId(null);
    }
  };

  return (
    <ClientLayout pageTitle="Incident Management & Investigation" onRefresh={loadIncidents} loading={loading}>
      <div className="client-page">
        {/* Top Info Banner */}
        <div style={{
          background: 'rgba(2, 8, 7, 0.95)',
          border: '1px solid rgba(0, 230, 118, 0.2)',
          borderRadius: 8,
          padding: '16px 20px',
          marginBottom: 20,
        }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
              <div style={{
                width: 40,
                height: 40,
                borderRadius: 8,
                background: 'rgba(255, 61, 79, 0.15)',
                border: '1px solid rgba(255, 61, 79, 0.3)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#FF3D4F',
                flexShrink: 0,
              }}>
                <ShieldAlert size={22} />
              </div>
              <div>
                <h2 style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--sa-text)', margin: 0 }}>
                  Security Incident Cases & Forensic Workbench
                </h2>
                <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 3 }}>
                  Formal investigation records correlating multi-event bursts, detection rules, SHAP evidence, analyst triage notes, and Admin mitigation decisions.
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', gap: 10 }}>
              <Link to="/security/analyst-flags" className="sa-btn sa-btn-subtle" style={{ fontSize: '0.8rem', padding: '6px 14px' }}>
                <Flag size={14} style={{ marginRight: 6 }} />
                <span>Analyst Flags Queue</span>
              </Link>
            </div>
          </div>

          {/* Quick Summary Grid */}
          <div style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
            gap: 12,
            marginTop: 14,
            paddingTop: 14,
            borderTop: '1px solid rgba(255, 255, 255, 0.06)',
          }}>
            {incidents.filter(i => i.status === 'PENDING_ACKNOWLEDGEMENT').length > 0 && (
              <div style={{ background: 'rgba(255, 61, 79, 0.12)', border: '1px solid rgba(255, 61, 79, 0.35)', padding: '10px 14px', borderRadius: 6 }}>
                <div style={{ fontSize: '0.72rem', color: '#FF3D4F', fontWeight: 600, textTransform: 'uppercase' }}>Pending 60s Acknowledgement</div>
                <div style={{ fontSize: '1.25rem', fontWeight: 700, color: '#FF3D4F', marginTop: 2 }}>
                  {incidents.filter(i => i.status === 'PENDING_ACKNOWLEDGEMENT').length}
                </div>
              </div>
            )}
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6 }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Active Incidents</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: '#FF3D4F', marginTop: 2 }}>
                {incidents.filter(i => i.status === 'OPEN' || i.status === 'INVESTIGATING' || i.status === 'PENDING_ACKNOWLEDGEMENT').length}
              </div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6 }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Under Investigation</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: '#16B8FF', marginTop: 2 }}>
                {incidents.filter(i => i.status === 'INVESTIGATING' || i.status === 'ACKNOWLEDGED').length}
              </div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6 }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Contained & Mitigated</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: '#FFB020', marginTop: 2 }}>
                {incidents.filter(i => i.status === 'CONTAINED' || i.status === 'DIVERTED_TO_HONEYPOT' || i.status === 'AUTO_BLOCKED' || i.status === 'MANUALLY_BLOCKED').length}
              </div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6 }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Resolved Cases</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: '#00FF88', marginTop: 2 }}>
                {incidents.filter(i => i.status === 'RESOLVED').length}
              </div>
            </div>
          </div>
        </div>

        {/* Filter and Search Bar */}
        <div style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 16,
          flexWrap: 'wrap',
          gap: 12,
        }}>
          <div style={{ display: 'flex', gap: 10, flex: '1 1 320px', maxWidth: 600 }}>
            <div style={{ position: 'relative', flex: 1 }}>
              <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--sa-text-muted)' }} />
              <input
                type="text"
                placeholder="Search incident ID, title, user, IP..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                style={{
                  width: '100%',
                  padding: '7px 10px 7px 32px',
                  background: 'rgba(4, 15, 9, 0.9)',
                  border: '1px solid rgba(0, 230, 118, 0.25)',
                  borderRadius: 6,
                  color: 'var(--sa-text)',
                  fontSize: '0.82rem',
                }}
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              style={{
                padding: '7px 12px',
                background: 'rgba(4, 15, 9, 0.9)',
                border: '1px solid rgba(0, 230, 118, 0.25)',
                borderRadius: 6,
                color: 'var(--sa-text)',
                fontSize: '0.82rem',
              }}
            >
              <option value="ALL">All Statuses</option>
              <option value="PENDING_ACKNOWLEDGEMENT">Pending Acknowledgement</option>
              <option value="ACKNOWLEDGED">Acknowledged</option>
              <option value="DIVERTED_TO_HONEYPOT">Honeypot Diverted</option>
              <option value="DIVERSION_FAILED">Diversion Failed</option>
              <option value="MANUALLY_BLOCKED">Manually Blocked</option>
              <option value="OPEN">Open</option>
              <option value="INVESTIGATING">Investigating</option>
              <option value="CONTAINED">Contained</option>
              <option value="RESOLVED">Resolved</option>
              <option value="FALSE_POSITIVE">False Positive</option>
            </select>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              style={{
                padding: '7px 12px',
                background: 'rgba(4, 15, 9, 0.9)',
                border: '1px solid rgba(0, 230, 118, 0.25)',
                borderRadius: 6,
                color: 'var(--sa-text)',
                fontSize: '0.82rem',
              }}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>

          <span style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)' }}>
            Showing {incidents.length} incident cases
          </span>
        </div>

        {/* Error message */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 16 }}>
            <AlertTriangle size={15} />
            <span>{error}</span>
          </div>
        )}

        {/* Incidents Table Card */}
        <div className="sec-table-card">
          <div className="sec-table-header-bar">
            <div className="sec-table-title-wrap">
              <h2 className="sec-table-title">Active Security Incidents</h2>
              <span className="sec-badge-count" style={{ background: 'rgba(255, 61, 79, 0.15)', color: '#FF3D4F' }}>
                {incidents.length} recorded
              </span>
            </div>
          </div>

          <div className="sec-table-wrap">
            <table className="sec-table">
              <thead>
                <tr>
                  <th>Incident Ref</th>
                  <th>Case Title</th>
                  <th>Application</th>
                  <th>Target & Origin</th>
                  <th>Telemetry & Flags</th>
                  <th>Risk Score</th>
                  <th>Confidence</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={10} style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
                      <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                      <div>Loading incident investigation records…</div>
                    </td>
                  </tr>
                ) : incidents.length === 0 ? (
                  <tr>
                    <td colSpan={10} style={{ textAlign: 'center', padding: '48px 20px', color: 'var(--sa-text-sub)' }}>
                      <CheckCircle2 size={32} style={{ color: 'var(--sa-green-bright)', marginBottom: 8 }} />
                      <div style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--sa-text)' }}>
                        No Security Incidents
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 4 }}>
                        No incident cases matched your current filter criteria.
                      </div>
                    </td>
                  </tr>
                ) : (
                  incidents.map((inc) => {
                    const statusBadge = STATUS_BADGES[inc.status] || STATUS_BADGES.OPEN;

                    return (
                      <tr
                        key={inc.id || inc.incident_id}
                        onClick={() => navigate(`/security/incidents/${encodeURIComponent(inc.id || inc.incident_id)}`)}
                        style={{ cursor: 'pointer' }}
                        className={inc.severity === 'CRITICAL' || inc.severity === 'HIGH' ? 'highlight-failure' : ''}
                      >
                        <td>
                          <div style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: 'var(--sa-green-bright)' }}>
                            {inc.incident_id}
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'var(--sa-text-muted)' }}>
                            {formatTime(inc.created_at)}
                          </div>
                        </td>
                        <td>
                          <div style={{ fontWeight: 600, color: 'var(--sa-text)', maxWidth: 280 }}>
                            {inc.incident_id === 'INC-AUDIT-001'
                              ? '[Historical Audit Case] Legacy Deadline Verification Case'
                              : inc.title}
                          </div>
                          <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)', marginTop: 2, maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {inc.description}
                          </div>
                        </td>
                        <td>
                          <div className="sec-app-pill">
                            <span className="sec-app-name">{inc.website_name || 'Protected App'}</span>
                            <span className="sec-app-id">{inc.website_id}</span>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                            {inc.target_user && (
                              <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.8rem', fontWeight: 600, color: 'var(--sa-text)' }}>
                                User: {inc.target_user}
                              </div>
                            )}
                            {inc.source_ip && (
                              <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.72rem', color: 'var(--sa-text-muted)' }}>
                                IP: {inc.source_ip}
                              </div>
                            )}
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                            <span style={{
                              fontSize: '0.74rem',
                              padding: '2px 6px',
                              borderRadius: 4,
                              background: 'rgba(255, 61, 79, 0.1)',
                              color: '#FF4D5E',
                              border: '1px solid rgba(255, 61, 79, 0.25)',
                              fontWeight: 600,
                            }}>
                              {inc.event_count || (inc.event_ids?.length || 1)} events
                            </span>
                            {inc.flag_count > 0 && (
                              <span style={{
                                fontSize: '0.74rem',
                                padding: '2px 6px',
                                borderRadius: 4,
                                background: 'rgba(255, 176, 32, 0.1)',
                                color: '#FFB020',
                                border: '1px solid rgba(255, 176, 32, 0.25)',
                                fontWeight: 600,
                              }}>
                                ⚑ {inc.flag_count} flagged
                              </span>
                            )}
                          </div>
                        </td>
                        <td>
                          <span style={{
                            fontSize: '0.85rem',
                            fontWeight: 700,
                            color: (inc.risk_score || 75) >= 70 ? '#FF3D4F' : '#FFB020',
                          }}>
                            {inc.risk_score || 75}/100
                          </span>
                        </td>
                        <td>
                          <span style={{
                            fontSize: '0.82rem',
                            fontWeight: 600,
                            color: (inc.threat_confidence || 80) >= 80 ? '#00FF88' : '#16B8FF',
                          }}>
                            {inc.threat_confidence || 80}%
                          </span>
                        </td>
                        <td>
                          <span className={`sec-severity-badge sev-${(inc.severity || 'high').toLowerCase()}`}>
                            {inc.severity || 'HIGH'}
                          </span>
                        </td>
                        <td>
                          <span style={{
                            display: 'inline-block',
                            padding: '3px 8px',
                            borderRadius: 4,
                            fontSize: '0.72rem',
                            fontWeight: 700,
                            background: statusBadge.bg,
                            border: `1px solid ${statusBadge.border}`,
                            color: statusBadge.color,
                          }}>
                            {statusBadge.label}
                          </span>
                          {inc.status === 'PENDING_ACKNOWLEDGEMENT' && (
                            <div style={{ marginTop: 4 }}>
                              <CriticalCountdownTimer deadline={inc.acknowledgement_deadline} onExpire={loadIncidents} compact />
                            </div>
                          )}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            {inc.status === 'PENDING_ACKNOWLEDGEMENT' && (
                              <button
                                className="sa-btn"
                                style={{
                                  padding: '5px 10px',
                                  fontSize: '0.75rem',
                                  background: 'rgba(0, 230, 118, 0.2)',
                                  border: '1px solid rgba(0, 230, 118, 0.4)',
                                  color: '#00FF88',
                                }}
                                disabled={acknowledgingId === (inc.id || inc.incident_id)}
                                onClick={(e) => handleQuickAcknowledge(e, inc)}
                                title="Acknowledge critical incident to stop auto-block"
                              >
                                <Check size={12} style={{ marginRight: 4 }} />
                                <span>{acknowledgingId === (inc.id || inc.incident_id) ? 'Acking...' : 'Acknowledge'}</span>
                              </button>
                            )}
                            <button
                              className="sa-btn sa-btn-subtle"
                              style={{ padding: '5px 12px', fontSize: '0.75rem' }}
                              onClick={(e) => {
                                e.stopPropagation();
                                navigate(`/security/incidents/${encodeURIComponent(inc.id || inc.incident_id)}`);
                              }}
                            >
                              <Eye size={13} />
                              <span>Investigate</span>
                            </button>
                          </div>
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
    </ClientLayout>
  );
}
