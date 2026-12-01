import React, { useState, useEffect } from 'react';
import ClientLayout from '../../components/client/ClientLayout';
import {
  GitCommit,
  RefreshCw,
  Filter,
  ShieldAlert,
  AlertTriangle,
  Info,
  Clock,
  Layers,
  User,
  Globe,
  Ban,
  Radio,
  Calendar,
} from 'lucide-react';
import { fetchGlobalTimeline, fetchProtectedWebsites } from '../../services/securityApi';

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

export default function AttackTimelinePage() {
  const [timeline, setTimeline] = useState([]);
  const [websites, setWebsites] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filters
  const [websiteFilter, setWebsiteFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [eventTypeFilter, setEventTypeFilter] = useState('ALL');

  async function loadData() {
    setLoading(true);
    setError(null);
    try {
      const [tlRes, wsRes] = await Promise.all([
        fetchGlobalTimeline({
          website_id: websiteFilter,
          severity: severityFilter,
          event_type: eventTypeFilter,
          limit: 80,
        }),
        fetchProtectedWebsites(),
      ]);

      if (tlRes.success) {
        setTimeline(tlRes.timeline || []);
      }
      if (wsRes.success) {
        setWebsites(wsRes.websites || []);
      }
    } catch (err) {
      setError(err.message || 'Failed to load attack timeline.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, [websiteFilter, severityFilter, eventTypeFilter]);

  return (
    <ClientLayout title="Global Attack Timeline">
      <div className="sa-page-container" style={{ padding: '24px 32px' }}>
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
          <div>
            <h1 style={{ fontSize: '1.45rem', fontWeight: 700, margin: '0 0 6px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 10 }}>
              <GitCommit size={26} style={{ color: '#FF3D4F' }} />
              Global Attack & Response Timeline
            </h1>
            <p style={{ margin: 0, fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)' }}>
              Chronological forensic timeline correlating ingested security attacks, automated bursts, and containment actions.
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

        {/* Filter Bar */}
        <div className="sec-table-card" style={{ padding: '14px 20px', marginBottom: 24, display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Filter size={15} style={{ color: 'rgba(255,255,255,0.5)' }} />
            <span style={{ fontSize: '0.82rem', fontWeight: 600, color: '#fff' }}>Filters:</span>
          </div>

          <div>
            <select
              value={websiteFilter}
              onChange={(e) => setWebsiteFilter(e.target.value)}
              className="sa-input"
              style={{ fontSize: '0.8rem', padding: '4px 10px' }}
            >
              <option value="ALL">All Protected Websites</option>
              {websites.map((w) => (
                <option key={w.website_id} value={w.website_id}>
                  {w.name} ({w.website_id})
                </option>
              ))}
            </select>
          </div>

          <div>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="sa-input"
              style={{ fontSize: '0.8rem', padding: '4px 10px' }}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical Only</option>
              <option value="HIGH">High Only</option>
              <option value="MEDIUM">Medium Only</option>
              <option value="LOW">Low Only</option>
              <option value="INFO">Info Only</option>
            </select>
          </div>

          <div>
            <select
              value={eventTypeFilter}
              onChange={(e) => setEventTypeFilter(e.target.value)}
              className="sa-input"
              style={{ fontSize: '0.8rem', padding: '4px 10px' }}
            >
              <option value="ALL">All Attack Types</option>
              <option value="LOGIN_FAILURE">Login Failures</option>
              <option value="CREDENTIAL_STUFFING">Credential Stuffing</option>
              <option value="SQLI_ATTEMPT">SQL Injection</option>
              <option value="BRUTE_FORCE">Brute Force</option>
              <option value="SUSPICIOUS_API_BURST">Suspicious API Burst</option>
              <option value="CONTAINMENT_ENFORCED">Containment Blocks</option>
            </select>
          </div>
        </div>

        {/* Error */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 20 }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}

        {/* Timeline View */}
        <div className="sec-table-card" style={{ padding: '24px 28px' }}>
          {loading ? (
            <div style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
              <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
              <div>Correlating forensic timeline events…</div>
            </div>
          ) : timeline.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '48px 0', color: 'rgba(255,255,255,0.5)' }}>
              <Clock size={32} style={{ marginBottom: 8, color: '#16B8FF' }} />
              <div style={{ fontWeight: 600, color: '#fff' }}>No Timeline Events Found</div>
              <div style={{ fontSize: '0.8rem', marginTop: 4 }}>
                No events matched the selected filters.
              </div>
            </div>
          ) : (
            <div style={{ position: 'relative', marginLeft: 16, borderLeft: '2px solid rgba(255,255,255,0.1)', paddingLeft: 24 }}>
              {timeline.map((item, idx) => {
                const isBlock = item.item_type === 'BLOCK';
                const isCrit = item.severity === 'CRITICAL';
                const isHigh = item.severity === 'HIGH';

                const dotColor = isBlock
                  ? '#FF0055'
                  : isCrit
                  ? '#FF3D4F'
                  : isHigh
                  ? '#FFB020'
                  : '#16B8FF';

                return (
                  <div key={idx} style={{ position: 'relative', marginBottom: 28 }}>
                    {/* Circle on the line */}
                    <div
                      style={{
                        position: 'absolute',
                        left: -33,
                        top: 2,
                        width: 16,
                        height: 16,
                        borderRadius: '50%',
                        background: dotColor,
                        border: '3px solid #0f172a',
                        boxShadow: `0 0 10px ${dotColor}`,
                      }}
                    />

                    <div
                      style={{
                        background: 'rgba(255,255,255,0.02)',
                        border: '1px solid rgba(255,255,255,0.06)',
                        borderRadius: 8,
                        padding: '12px 16px',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          <span
                            style={{
                              fontSize: '0.72rem',
                              fontWeight: 700,
                              padding: '2px 8px',
                              borderRadius: 4,
                              background: `${dotColor}25`,
                              color: dotColor,
                              border: `1px solid ${dotColor}40`,
                            }}
                          >
                            {item.severity}
                          </span>
                          <span style={{ fontSize: '0.88rem', fontWeight: 600, color: '#fff' }}>
                            {isBlock ? 'AUTOMATED MITIGATION BLOCK' : item.event_type}
                          </span>
                          {item.reference_id && (
                            <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.75rem', color: 'rgba(255,255,255,0.5)' }}>
                              [{item.reference_id}]
                            </span>
                          )}
                        </div>
                        <div style={{ fontSize: '0.75rem', color: 'rgba(255,255,255,0.5)', display: 'flex', alignItems: 'center', gap: 4 }}>
                          <Clock size={12} /> {formatTimestamp(item.occurred_at)}
                        </div>
                      </div>

                      <div style={{ display: 'flex', gap: 18, fontSize: '0.78rem', color: 'rgba(255,255,255,0.7)', flexWrap: 'wrap', marginTop: 4 }}>
                        {item.website_name && (
                          <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                            <Layers size={13} style={{ color: '#16B8FF' }} />
                            <span>{item.website_name}</span>
                          </div>
                        )}
                        {item.user_id && (
                          <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                            <User size={13} style={{ color: '#FFB020' }} />
                            <span style={{ fontFamily: 'var(--sa-font-mono)' }}>{item.user_id}</span>
                          </div>
                        )}
                        {item.ip_address && (
                          <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                            <Globe size={13} style={{ color: '#00FF88' }} />
                            <span style={{ fontFamily: 'var(--sa-font-mono)' }}>{item.ip_address}</span>
                          </div>
                        )}
                        {item.endpoint && (
                          <div style={{ color: 'rgba(255,255,255,0.5)' }}>
                            Target: <span style={{ fontFamily: 'var(--sa-font-mono)' }}>{item.endpoint}</span>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </ClientLayout>
  );
}
