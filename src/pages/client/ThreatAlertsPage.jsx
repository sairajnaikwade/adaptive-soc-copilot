import React, { useState, useEffect, useCallback } from 'react';
import {
  AlertTriangle,
  ShieldAlert,
  Flag,
  CheckCircle2,
  Activity,
  Eye,
  RefreshCw,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import EventDetailsDrawer from '../../components/client/EventDetailsDrawer';
import { fetchSecurityEvents, fetchSecurityStats } from '../../services/securityApi';

function formatExactTime(dateStr) {
  if (!dateStr) return '--';
  const d = new Date(dateStr);
  return isNaN(d.getTime()) ? dateStr : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
}

export default function ThreatAlertsPage() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [error, setError] = useState(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      // Query events with MEDIUM, HIGH, CRITICAL severity or FLAGGED status
      const { ok, data } = await fetchSecurityEvents({
        limit: 50,
        sort_by: 'timestamp',
        order: 'DESC',
      });
      if (ok && data.success) {
        const filtered = (data.events || []).filter(
          (e) => e.severity === 'HIGH' || e.severity === 'CRITICAL' || e.severity === 'MEDIUM' || e.status === 'FLAGGED'
        );
        setAlerts(filtered);
      } else {
        setError(data?.error || 'Failed to load threat alerts.');
      }
    } catch {
      setError('Network error while loading threat alerts.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  function handleStatusUpdated(updatedEvent) {
    setAlerts((prev) =>
      prev.map((e) => (e.id === updatedEvent.id ? { ...e, ...updatedEvent } : e))
    );
    setSelectedEvent((prev) => (prev && prev.id === updatedEvent.id ? { ...prev, ...updatedEvent } : prev));
  }

  return (
    <ClientLayout pageTitle="Threat Alerts & Incidents" onRefresh={loadAlerts} loading={loading}>
      <div className="sec-table-card">
        <div className="sec-table-header-bar">
          <div className="sec-table-title-wrap">
            <h2 className="sec-table-title">Threat & Authentication Anomalies Queue</h2>
            <span className="sec-badge-count" style={{ background: 'rgba(255, 61, 79, 0.15)', color: '#FF3D4F' }}>
              {alerts.length} active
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
                <th>Timestamp</th>
                <th>Alert Event</th>
                <th>Application</th>
                <th>User / IP</th>
                <th>Endpoint</th>
                <th>Result</th>
                <th>Severity</th>
                <th>Status</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
                    <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                    <div>Loading threat alerts…</div>
                  </td>
                </tr>
              ) : alerts.length === 0 ? (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', padding: '48px 20px', color: 'var(--sa-text-sub)' }}>
                    <CheckCircle2 size={32} style={{ color: 'var(--sa-green-bright)', marginBottom: 8 }} />
                    <div style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--sa-text)' }}>
                      No Active Threat Alerts
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 4 }}>
                      All ingested events are currently within normal baseline thresholds.
                    </div>
                  </td>
                </tr>
              ) : (
                alerts.map((evt) => (
                  <tr
                    key={evt.id}
                    className="highlight-failure"
                    onClick={() => setSelectedEvent(evt)}
                    style={{ cursor: 'pointer' }}
                  >
                    <td>
                      <div style={{ fontWeight: 600, color: 'var(--sa-text)' }}>
                        {formatExactTime(evt.timestamp)}
                      </div>
                    </td>
                    <td>
                      <span className="sec-event-badge type-login-failure">
                        {evt.event_type}
                      </span>
                    </td>
                    <td>
                      <div className="sec-app-pill">
                        <span className="sec-app-name">{evt.website_name || 'Protected App'}</span>
                        <span className="sec-app-id">{evt.website_id}</span>
                      </div>
                    </td>
                    <td>
                      <div style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 600, color: 'var(--sa-text)' }}>
                        {evt.user_id || evt.ip_address || '--'}
                      </div>
                    </td>
                    <td>
                      <div className="sec-endpoint-tag">
                        <span className="sec-method-badge">{evt.method || 'POST'}</span>
                        <span>{evt.endpoint || '/api/auth/login'}</span>
                      </div>
                    </td>
                    <td>
                      <span className="sec-result-badge res-failure">{evt.result}</span>
                    </td>
                    <td>
                      <span className={`sec-severity-badge sev-${(evt.severity || 'medium').toLowerCase()}`}>
                        {evt.severity || 'MEDIUM'}
                      </span>
                    </td>
                    <td>
                      <span className={`sec-status-badge st-${(evt.status || 'new').toLowerCase()}`}>
                        {evt.status || 'NEW'}
                      </span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        className="sa-btn sa-btn-subtle"
                        style={{ padding: '4px 10px', fontSize: '0.75rem' }}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedEvent(evt);
                        }}
                      >
                        <Eye size={13} />
                        <span>Triage</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <EventDetailsDrawer
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onStatusUpdated={handleStatusUpdated}
      />
    </ClientLayout>
  );
}
