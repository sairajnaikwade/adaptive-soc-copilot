import React, { useState, useEffect } from 'react';
import ClientLayout from '../../components/client/ClientLayout';
import {
  FileText,
  Download,
  RefreshCw,
  Calendar,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  TrendingUp,
  Activity,
  Layers,
  Ban,
  Clock,
} from 'lucide-react';
import { fetchReportSummary } from '../../services/securityApi';

export default function SecurityReportsPage() {
  const [reportData, setReportData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [timeWindow, setTimeWindow] = useState('30d');

  async function loadReport() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchReportSummary({ time_window: timeWindow });
      if (res.success) {
        setReportData(res.report);
      } else {
        setError(res.error || 'Failed to generate security report.');
      }
    } catch (err) {
      setError(err.message || 'Error communicating with reports engine.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadReport();
  }, [timeWindow]);

  function exportCSV() {
    if (!reportData || !reportData.incidents || reportData.incidents.length === 0) {
      alert('No incident data available to export.');
      return;
    }

    const headers = ['Incident ID', 'Title', 'Severity', 'Status', 'Risk Score', 'Target User', 'Source IP', 'Created At'];
    const rows = reportData.incidents.map((i) => [
      i.incident_id,
      `"${(i.title || '').replace(/"/g, '""')}"`,
      i.severity,
      i.status,
      i.risk_score || 0,
      `"${i.target_user || ''}"`,
      `"${i.source_ip || ''}"`,
      i.created_at,
    ]);

    const csvContent = 'data:text/csv;charset=utf-8,' + [headers.join(','), ...rows.map((e) => e.join(','))].join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `SOC_CoPilot_Incident_Report_${timeWindow}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  }

  const summary = reportData?.summary || {};

  return (
    <ClientLayout title="Security Reports">
      <div className="sa-page-container" style={{ padding: '24px 32px' }}>
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
          <div>
            <h1 style={{ fontSize: '1.45rem', fontWeight: 700, margin: '0 0 6px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 10 }}>
              <FileText size={26} style={{ color: '#00FF88' }} />
              Executive Security & Compliance Reports
            </h1>
            <p style={{ margin: 0, fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)' }}>
              Comprehensive operational summary compiled directly from tenant event telemetry, incidents, and containment audits.
            </p>
          </div>
          <div style={{ display: 'flex', gap: 12 }}>
            <div style={{ display: 'flex', background: 'rgba(255,255,255,0.05)', borderRadius: 6, padding: 3 }}>
              {['24h', '7d', '30d', '90d'].map((w) => (
                <button
                  key={w}
                  onClick={() => setTimeWindow(w)}
                  style={{
                    border: 'none',
                    background: timeWindow === w ? '#16B8FF' : 'transparent',
                    color: timeWindow === w ? '#000' : 'rgba(255,255,255,0.7)',
                    fontWeight: 600,
                    fontSize: '0.75rem',
                    padding: '4px 10px',
                    borderRadius: 4,
                    cursor: 'pointer',
                  }}
                >
                  {w.toUpperCase()}
                </button>
              ))}
            </div>
            <button
              onClick={exportCSV}
              disabled={loading || !reportData}
              className="sa-btn sa-btn-outline"
              style={{ display: 'flex', alignItems: 'center', gap: 6 }}
            >
              <Download size={14} /> Export CSV
            </button>
            <button
              onClick={loadReport}
              disabled={loading}
              className="sa-btn sa-btn-outline"
              style={{ display: 'flex', alignItems: 'center', gap: 6 }}
            >
              <RefreshCw size={14} className={loading ? 'sa-spin' : ''} />
            </button>
          </div>
        </div>

        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 20 }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}

        {/* Executive Metric Cards */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16, marginBottom: 24 }}>
          <div className="sec-table-card" style={{ padding: 18 }}>
            <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6, display: 'flex', alignItems: 'center', gap: 6 }}>
              <Activity size={14} style={{ color: '#16B8FF' }} /> Ingested Telemetry
            </div>
            <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#fff' }}>
              {loading ? '…' : Number(summary.total_events || 0).toLocaleString()}
            </div>
            <div style={{ fontSize: '0.72rem', color: '#16B8FF', marginTop: 4 }}>
              Across protected web apps
            </div>
          </div>

          <div className="sec-table-card" style={{ padding: 18 }}>
            <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6, display: 'flex', alignItems: 'center', gap: 6 }}>
              <ShieldAlert size={14} style={{ color: '#FF3D4F' }} /> Critical Detections
            </div>
            <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#FF3D4F' }}>
              {loading ? '…' : Number(summary.critical_events || 0).toLocaleString()}
            </div>
            <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', marginTop: 4 }}>
              High-priority attack bursts
            </div>
          </div>

          <div className="sec-table-card" style={{ padding: 18 }}>
            <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6, display: 'flex', alignItems: 'center', gap: 6 }}>
              <CheckCircle2 size={14} style={{ color: '#00FF88' }} /> Total Incidents
            </div>
            <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#fff' }}>
              {loading ? '…' : summary.total_incidents || 0}
            </div>
            <div style={{ fontSize: '0.72rem', color: '#00FF88', marginTop: 4 }}>
              {summary.resolved_incidents || 0} resolved · {summary.active_incidents || 0} active
            </div>
          </div>

          <div className="sec-table-card" style={{ padding: 18 }}>
            <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.6)', marginBottom: 6, display: 'flex', alignItems: 'center', gap: 6 }}>
              <TrendingUp size={14} style={{ color: '#FFB020' }} /> Mean Risk Index
            </div>
            <div style={{ fontSize: '1.6rem', fontWeight: 700, color: '#FFB020' }}>
              {loading ? '…' : `${summary.avg_risk_score || 0} / 100`}
            </div>
            <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', marginTop: 4 }}>
              Isolation Forest + Rule blend
            </div>
          </div>
        </div>

        {/* Detailed Breakdown */}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 24 }}>
          {/* Top Vectors */}
          <div className="sec-table-card" style={{ padding: 20 }}>
            <h3 style={{ fontSize: '1rem', fontWeight: 600, color: '#fff', margin: '0 0 16px 0' }}>
              Observed Threat Vectors
            </h3>
            {loading ? (
              <div style={{ textAlign: 'center', padding: '30px 0', color: 'rgba(255,255,255,0.5)' }}>Loading vectors…</div>
            ) : !reportData?.attack_vectors || reportData.attack_vectors.length === 0 ? (
              <div style={{ color: 'rgba(255,255,255,0.5)', fontSize: '0.82rem' }}>No telemetry observed in this window.</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {reportData.attack_vectors.map((vec, i) => (
                  <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', background: 'rgba(255,255,255,0.02)', borderRadius: 6 }}>
                    <span style={{ fontSize: '0.82rem', fontWeight: 600, color: 'rgba(255,255,255,0.85)' }}>
                      {vec.event_type}
                    </span>
                    <span style={{ fontSize: '0.82rem', fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: '#16B8FF' }}>
                      {Number(vec.count).toLocaleString()} events
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Incident Log */}
          <div className="sec-table-card">
            <div className="sec-table-header-bar">
              <h3 className="sec-table-title" style={{ fontSize: '1rem', fontWeight: 600 }}>
                Incident Investigation Cases Log ({timeWindow})
              </h3>
            </div>
            <div className="sec-table-wrap">
              <table className="sec-table">
                <thead>
                  <tr>
                    <th>Incident</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Risk Score</th>
                    <th>Target Entity</th>
                  </tr>
                </thead>
                <tbody>
                  {loading ? (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', padding: '30px 0', color: 'rgba(255,255,255,0.5)' }}>
                        Compiling cases…
                      </td>
                    </tr>
                  ) : !reportData?.incidents || reportData.incidents.length === 0 ? (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', padding: '30px 0', color: 'rgba(255,255,255,0.5)' }}>
                        No formal incidents logged during this reporting period.
                      </td>
                    </tr>
                  ) : (
                    reportData.incidents.slice(0, 15).map((inc, i) => (
                      <tr key={i}>
                        <td>
                          <div style={{ fontWeight: 600, color: '#fff', fontSize: '0.82rem' }}>
                            {inc.title}
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'rgba(255,255,255,0.5)', fontFamily: 'var(--sa-font-mono)' }}>
                            {inc.incident_id}
                          </div>
                        </td>
                        <td>
                          <span style={{
                            fontSize: '0.72rem',
                            fontWeight: 700,
                            padding: '2px 6px',
                            borderRadius: 4,
                            background: inc.severity === 'CRITICAL' ? 'rgba(255,61,79,0.2)' : 'rgba(255,176,32,0.2)',
                            color: inc.severity === 'CRITICAL' ? '#FF3D4F' : '#FFB020',
                          }}>
                            {inc.severity}
                          </span>
                        </td>
                        <td>
                          <span style={{ fontSize: '0.75rem', color: 'rgba(255,255,255,0.7)' }}>
                            {inc.status}
                          </span>
                        </td>
                        <td>
                          <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: (inc.risk_score || 0) > 70 ? '#FF3D4F' : '#00FF88' }}>
                            {inc.risk_score || 0}
                          </span>
                        </td>
                        <td>
                          <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.85)', fontFamily: 'var(--sa-font-mono)' }}>
                            {inc.target_user || inc.source_ip || 'System'}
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
      </div>
    </ClientLayout>
  );
}
