import React, { useState, useEffect, useCallback } from 'react';
import {
  AlertTriangle,
  ShieldAlert,
  Flag,
  CheckCircle2,
  Activity,
  Eye,
  RefreshCw,
  Layers,
  Clock,
  Target,
  Zap,
  Info,
  ChevronRight,
  Shield,
  Search,
  Filter,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import ClientLayout from '../../components/client/ClientLayout';
import EventDetailsDrawer from '../../components/client/EventDetailsDrawer';
import { fetchThreatAlerts } from '../../services/securityApi';
import { subscribeToRealtimeEvent } from '../../services/realtimeClient';

function formatExactTime(dateStr) {
  if (!dateStr) return '--';
  const d = new Date(dateStr);
  return isNaN(d.getTime()) ? dateStr : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
}

export default function ThreatAlertsPage() {
  const navigate = useNavigate();
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [error, setError] = useState(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { ok, data } = await fetchThreatAlerts();
      if (ok && data.success) {
        setAlerts(data.alerts || []);
      } else {
        setError(data?.error || 'Failed to load threat detection alerts.');
      }
    } catch {
      setError('Network error while loading threat detection alerts.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  // Real-time 24/7 Threat Alert Streaming
  useEffect(() => {
    const unsubAlert = subscribeToRealtimeEvent('THREAT_ALERT', (data) => {
      const alert = data.alert || data;
      if (!alert) return;

      const newAlertItem = {
        id: alert.id || `alt_${Date.now()}`,
        rule_id: alert.rule_id || 'RULE_DETECTION_BURST',
        rule_name: alert.rule_name || alert.reason || 'Threat Detection Burst',
        website_id: alert.website_id,
        website_name: alert.website_name || 'Protected App',
        target_account: alert.target_account || alert.user_id,
        source_ip: alert.source_ip || alert.ip_address,
        severity: alert.severity || 'HIGH',
        status: alert.status || 'NEW',
        risk_score: alert.risk_score !== undefined ? alert.risk_score : 75,
        threat_confidence: alert.threat_confidence !== undefined ? alert.threat_confidence : 80,
        event_count: alert.event_count || 1,
        first_seen: alert.first_seen || new Date().toISOString(),
        last_seen: alert.last_seen || alert.timestamp || new Date().toISOString(),
        reason: alert.reason || 'Automated rule correlation burst',
        evidence: alert.evidence || {},
        recommended_action: alert.recommended_action || 'INVESTIGATE',
      };

      setAlerts((prev) => {
        const existingIdx = prev.findIndex((a) => a.id === newAlertItem.id);
        if (existingIdx >= 0) {
          const updated = [...prev];
          updated[existingIdx] = { ...updated[existingIdx], ...newAlertItem };
          return updated;
        }
        return [newAlertItem, ...prev];
      });
    });

    return () => {
      unsubAlert();
    };
  }, []);

  const filteredAlerts = alerts.filter((alt) => {
    if (severityFilter !== 'ALL' && alt.severity !== severityFilter) return false;
    if (searchTerm) {
      const q = searchTerm.toLowerCase();
      const matchName = alt.rule_name?.toLowerCase().includes(q);
      const matchTarget = alt.target_account?.toLowerCase().includes(q);
      const matchIp = alt.source_ip?.toLowerCase().includes(q);
      const matchApp = alt.website_name?.toLowerCase().includes(q) || alt.website_id?.toLowerCase().includes(q);
      if (!matchName && !matchTarget && !matchIp && !matchApp) return false;
    }
    return true;
  });

  return (
    <ClientLayout pageTitle="Threat Alerts Queue" onRefresh={loadAlerts} loading={loading}>
      <div className="client-page">
        {/* Top Info Banner explaining Alert grouping */}
        <div style={{
          background: 'rgba(2, 8, 7, 0.95)',
          border: '1px solid rgba(0, 230, 118, 0.2)',
          borderRadius: 8,
          padding: '12px 18px',
          marginBottom: 20,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 16,
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={{
              width: 36,
              height: 36,
              borderRadius: 6,
              background: 'rgba(255, 61, 79, 0.15)',
              border: '1px solid rgba(255, 61, 79, 0.3)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#FF3D4F',
              flexShrink: 0,
            }}>
              <ShieldAlert size={20} />
            </div>
            <div>
              <div style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--sa-text)' }}>
                Actionable Rule & ML Detection Bursts
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--sa-text-muted)', marginTop: 2 }}>
                Individual telemetry events are aggregated into correlated bursts. Risk Score (impact 0–100) and Threat Confidence (certainty 0–100%) reflect the combined signal.
              </div>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 10 }}>
            <button
              className="sa-btn sa-btn-subtle"
              style={{ fontSize: '0.78rem', padding: '6px 12px' }}
              onClick={() => navigate('/security/incidents')}
            >
              <Flag size={13} style={{ marginRight: 6 }} />
              <span>View Incidents</span>
            </button>
          </div>
        </div>

        {/* Filter / Search Bar */}
        <div style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: 12,
          marginBottom: 16,
          alignItems: 'center',
          justifyContent: 'space-between',
        }}>
          <div style={{ display: 'flex', gap: 10, flex: '1 1 300px' }}>
            <div style={{ position: 'relative', flex: 1, maxWidth: 360 }}>
              <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--sa-text-muted)' }} />
              <input
                type="text"
                placeholder="Search rule, target account, IP, website…"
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
              <option value="INFO">Info</option>
            </select>
          </div>
          <span style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)' }}>
            Showing {filteredAlerts.length} of {alerts.length} detection bursts
          </span>
        </div>

        {/* Table Card */}
        <div className="sec-table-card">
          <div className="sec-table-header-bar">
            <div className="sec-table-title-wrap">
              <h2 className="sec-table-title">Threat Detection Bursts</h2>
              <span className="sec-badge-count" style={{ background: 'rgba(255, 61, 79, 0.15)', color: '#FF3D4F' }}>
                {filteredAlerts.length} active
              </span>
            </div>
          </div>

          {error && (
            <div className="sa-alert sa-alert-error" style={{ margin: 16 }}>
              <AlertTriangle size={15} />
              <span>{error}</span>
            </div>
          )}

          <div className="sec-table-wrap">
            <table className="sec-table">
              <thead>
                <tr>
                  <th>Last Activity</th>
                  <th>Detection Rule / Burst</th>
                  <th>Target & Source</th>
                  <th>Application</th>
                  <th>Correlated Events</th>
                  <th>Risk Score</th>
                  <th>Confidence</th>
                  <th>Severity</th>
                  <th>Recommendation</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={10} style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
                      <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                      <div>Loading detection alerts…</div>
                    </td>
                  </tr>
                ) : filteredAlerts.length === 0 ? (
                  <tr>
                    <td colSpan={10} style={{ textAlign: 'center', padding: '48px 20px', color: 'var(--sa-text-sub)' }}>
                      <CheckCircle2 size={32} style={{ color: 'var(--sa-green-bright)', marginBottom: 8 }} />
                      <div style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--sa-text)' }}>
                        No Active Threat Alerts
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 4 }}>
                        All incoming telemetry is operating within verified normal baseline thresholds.
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredAlerts.map((alt) => {
                    const sampleEvent = alt.events && alt.events.length > 0 ? alt.events[0] : {
                      id: alt.id,
                      website_id: alt.website_id,
                      website_name: alt.website_name,
                      event_type: alt.rule_name,
                      user_id: alt.target_account,
                      ip_address: alt.source_ip,
                      severity: alt.severity,
                      status: alt.status,
                      risk_score: alt.risk_score,
                      threat_confidence: alt.threat_confidence,
                      timestamp: alt.last_seen,
                      endpoint: '/api/auth/login',
                      result: 'FAILURE',
                      metadata: {
                        reason: alt.reason,
                        evidence: alt.evidence,
                        event_count: alt.event_count,
                        recommended_action: alt.recommended_action,
                      },
                    };

                    return (
                      <tr
                        key={alt.id}
                        className="highlight-failure"
                        onClick={() => setSelectedEvent(sampleEvent)}
                        style={{ cursor: 'pointer' }}
                      >
                        <td>
                          <div style={{ fontWeight: 600, color: 'var(--sa-text)' }}>
                            {formatExactTime(alt.last_seen)}
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'var(--sa-text-muted)' }}>
                            First: {formatExactTime(alt.first_seen)}
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                            <span className="sec-event-badge type-login-failure" style={{ width: 'fit-content' }}>
                              {alt.rule_name}
                            </span>
                            <span style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)' }}>
                              {alt.reason}
                            </span>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                            <div style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 600, color: 'var(--sa-text)', fontSize: '0.82rem' }}>
                              User: {alt.target_account || '--'}
                            </div>
                            <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.72rem', color: 'var(--sa-text-muted)' }}>
                              IP: {alt.source_ip || '--'}
                            </div>
                          </div>
                        </td>
                        <td>
                          <div className="sec-app-pill">
                            <span className="sec-app-name">{alt.website_name || 'Protected App'}</span>
                            <span className="sec-app-id">{alt.website_id}</span>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span style={{
                              display: 'inline-block',
                              padding: '2px 8px',
                              borderRadius: 12,
                              fontSize: '0.78rem',
                              fontWeight: 700,
                              background: 'rgba(255, 61, 79, 0.15)',
                              color: '#FF3D4F',
                              border: '1px solid rgba(255, 61, 79, 0.3)',
                            }}>
                              {alt.event_count} events
                            </span>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                            <span style={{
                              fontSize: '0.85rem',
                              fontWeight: 700,
                              color: alt.risk_score >= 70 ? '#FF3D4F' : '#FFB020',
                            }}>
                              {alt.risk_score}/100
                            </span>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                            <span style={{
                              fontSize: '0.82rem',
                              fontWeight: 600,
                              color: alt.threat_confidence >= 80 ? '#00FF88' : '#16B8FF',
                            }}>
                              {alt.threat_confidence}%
                            </span>
                          </div>
                        </td>
                        <td>
                          <span className={`sec-severity-badge sev-${(alt.severity || 'medium').toLowerCase()}`}>
                            {alt.severity || 'HIGH'}
                          </span>
                        </td>
                        <td>
                          <span style={{
                            fontSize: '0.75rem',
                            fontWeight: 600,
                            color: '#16B8FF',
                            background: 'rgba(22, 184, 255, 0.1)',
                            border: '1px solid rgba(22, 184, 255, 0.25)',
                            padding: '2px 6px',
                            borderRadius: 4,
                          }}>
                            {alt.recommended_action || 'INVESTIGATE'}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <button
                            className="sa-btn sa-btn-subtle"
                            style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedEvent(sampleEvent);
                            }}
                          >
                            <Eye size={13} />
                            <span>Triage</span>
                          </button>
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

      <EventDetailsDrawer
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onStatusUpdated={() => loadAlerts()}
      />
    </ClientLayout>
  );
}
