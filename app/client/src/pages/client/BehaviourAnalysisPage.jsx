import React, { useState, useEffect, useCallback } from 'react';
import {
  Brain,
  Activity,
  AlertTriangle,
  RefreshCw,
  Clock,
  User,
  Globe,
  TrendingUp,
  ShieldCheck,
  ShieldAlert,
  Search,
  Filter,
  Layers,
  ChevronRight,
  Sparkles,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import { fetchBehaviourAnalysis } from '../../services/securityApi';

function formatTimeAgo(dateStr) {
  if (!dateStr) return '--';
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return '--';
  const sec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return d.toLocaleDateString();
}

export default function BehaviourAnalysisPage() {
  const [data, setData] = useState({ accounts: [], ips: [], summary: {} });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [windowFilter, setWindowFilter] = useState('24h');
  const [activeTab, setActiveTab] = useState('ACCOUNTS'); // 'ACCOUNTS' | 'IPS'
  const [searchTerm, setSearchTerm] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { ok, data: resData } = await fetchBehaviourAnalysis({ window: windowFilter });
      if (ok && resData.success) {
        setData(resData);
      } else {
        setError(resData?.error || 'Failed to load behaviour analysis data.');
      }
    } catch {
      setError('Network error while loading entity behaviour analysis.');
    } finally {
      setLoading(false);
    }
  }, [windowFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const accounts = data.accounts || data.profiles?.filter(p => p.entity_type === 'ACCOUNT') || [];
  const ips = data.ips || data.profiles?.filter(p => p.entity_type === 'IP') || [];
  const entities = activeTab === 'ACCOUNTS' ? accounts : ips;
  const filteredEntities = (entities || []).filter((item) => {
    if (!searchTerm) return true;
    const q = searchTerm.toLowerCase();
    const key = (item.user_id || item.ip_address || item.entity_id || '').toLowerCase();
    return key.includes(q);
  });

  return (
    <ClientLayout pageTitle="AI & Entity Behaviour Analysis" onRefresh={loadData} loading={loading}>
      <div className="client-page">
        {/* Module Header & ML Architecture Note */}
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
                background: 'rgba(22, 184, 255, 0.15)',
                border: '1px solid rgba(22, 184, 255, 0.3)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#16B8FF',
                flexShrink: 0,
              }}>
                <Brain size={22} />
              </div>
              <div>
                <h2 style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--sa-text)', margin: 0 }}>
                  Entity Behavioural Profiling & Anomaly Engine
                </h2>
                <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 3 }}>
                  Aggregates real time-windowed activity for accounts and source IPs. ML Anomaly Scores originate from Isolation Forest feature vectors, separated from individual event risk scores.
                </div>
              </div>
            </div>

            {/* Time Window Switcher */}
            <div style={{ display: 'flex', background: 'rgba(4, 15, 9, 0.9)', padding: 3, borderRadius: 6, border: '1px solid rgba(0, 230, 118, 0.2)' }}>
              {['15m', '1h', '24h', '7d'].map((w) => (
                <button
                  key={w}
                  onClick={() => setWindowFilter(w)}
                  style={{
                    background: windowFilter === w ? 'rgba(0, 230, 118, 0.2)' : 'transparent',
                    color: windowFilter === w ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)',
                    border: 'none',
                    padding: '5px 12px',
                    borderRadius: 4,
                    fontSize: '0.75rem',
                    fontWeight: 600,
                    cursor: 'pointer',
                    transition: 'all 0.15s ease',
                  }}
                >
                  {w}
                </button>
              ))}
            </div>
          </div>

          {/* Quick Metrics Bar */}
          <div style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
            gap: 12,
            marginTop: 16,
            paddingTop: 16,
            borderTop: '1px solid rgba(255, 255, 255, 0.06)',
          }}>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6, border: '1px solid rgba(255, 255, 255, 0.05)' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Observed Accounts</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--sa-text)', marginTop: 2 }}>{data.summary?.total_accounts || 0}</div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6, border: '1px solid rgba(255, 255, 255, 0.05)' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Observed Source IPs</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--sa-text)', marginTop: 2 }}>{data.summary?.total_ips || 0}</div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6, border: '1px solid rgba(255, 255, 255, 0.05)' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Anomalous Entities Flagged</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: (data.summary?.anomalous_entities || 0) > 0 ? '#FF3D4F' : '#00FF88', marginTop: 2 }}>
                {data.summary?.anomalous_entities || 0}
              </div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6, border: '1px solid rgba(255, 255, 255, 0.05)' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Active Window</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: '#16B8FF', marginTop: 2 }}>Last {windowFilter}</div>
            </div>
          </div>
        </div>

        {/* Tab Selection & Search */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16, flexWrap: 'wrap', gap: 12 }}>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              onClick={() => setActiveTab('ACCOUNTS')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                padding: '8px 16px',
                borderRadius: 6,
                background: activeTab === 'ACCOUNTS' ? 'rgba(0, 230, 118, 0.15)' : 'rgba(4, 15, 9, 0.8)',
                color: activeTab === 'ACCOUNTS' ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)',
                border: activeTab === 'ACCOUNTS' ? '1px solid rgba(0, 230, 118, 0.4)' : '1px solid rgba(255, 255, 255, 0.08)',
                fontWeight: 600,
                fontSize: '0.85rem',
                cursor: 'pointer',
              }}
            >
              <User size={15} />
              <span>User Accounts ({data.accounts?.length || 0})</span>
            </button>
            <button
              onClick={() => setActiveTab('IPS')}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                padding: '8px 16px',
                borderRadius: 6,
                background: activeTab === 'IPS' ? 'rgba(0, 230, 118, 0.15)' : 'rgba(4, 15, 9, 0.8)',
                color: activeTab === 'IPS' ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)',
                border: activeTab === 'IPS' ? '1px solid rgba(0, 230, 118, 0.4)' : '1px solid rgba(255, 255, 255, 0.08)',
                fontWeight: 600,
                fontSize: '0.85rem',
                cursor: 'pointer',
              }}
            >
              <Globe size={15} />
              <span>Source IPs ({data.ips?.length || 0})</span>
            </button>
          </div>

          <div style={{ position: 'relative', width: 280 }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--sa-text-muted)' }} />
            <input
              type="text"
              placeholder={`Search ${activeTab === 'ACCOUNTS' ? 'account identifier…' : 'IP address…'}`}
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
        </div>

        {/* Error banner if any */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 16 }}>
            <AlertTriangle size={15} />
            <span>{error}</span>
          </div>
        )}

        {/* Entity Table */}
        <div className="sec-table-card">
          <div className="sec-table-header-bar">
            <div className="sec-table-title-wrap">
              <h2 className="sec-table-title">
                {activeTab === 'ACCOUNTS' ? 'Account Behavioural Profiles' : 'Source IP Behavioural Profiles'}
              </h2>
            </div>
          </div>

          <div className="sec-table-wrap">
            <table className="sec-table">
              <thead>
                <tr>
                  <th>Entity Identifier</th>
                  <th>Total Activity</th>
                  <th>Failure Ratio</th>
                  <th>Failed Velocity</th>
                  {activeTab === 'IPS' ? <th>Distinct Accounts</th> : <th>Distinct IPs</th>}
                  <th>Isolation Forest Anomaly</th>
                  <th>Decision Score ($s$)</th>
                  <th>Verdict</th>
                  <th style={{ textAlign: 'right' }}>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={9} style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
                      <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                      <div>Analyzing behavioural telemetry vectors…</div>
                    </td>
                  </tr>
                ) : filteredEntities.length === 0 ? (
                  <tr>
                    <td colSpan={9} style={{ textAlign: 'center', padding: '48px 20px', color: 'var(--sa-text-sub)' }}>
                      <ShieldCheck size={32} style={{ color: 'var(--sa-green-bright)', marginBottom: 8 }} />
                      <div style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--sa-text)' }}>
                        No Entities Observed in Window
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 4 }}>
                        No telemetry matching the selected time window ({windowFilter}).
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredEntities.map((ent, idx) => {
                    const identifier = ent.user_id || ent.ip_address || 'Unknown';
                    const failPct = Math.round(ent.failure_ratio * 100);
                    const isAnomalous = ent.is_anomaly;

                    return (
                      <tr key={idx} className={isAnomalous ? 'highlight-failure' : ''}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            {activeTab === 'ACCOUNTS' ? (
                              <User size={15} style={{ color: '#16B8FF' }} />
                            ) : (
                              <Globe size={15} style={{ color: '#16B8FF' }} />
                            )}
                            <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 600, color: 'var(--sa-text)' }}>
                              {identifier}
                            </span>
                          </div>
                        </td>
                        <td>
                          <div style={{ fontWeight: 600, color: 'var(--sa-text)' }}>
                            {ent.total_events} events
                          </div>
                          <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)' }}>
                            {ent.success_count} ok · {ent.failure_count} fail
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <div style={{
                              width: 60,
                              height: 6,
                              background: 'rgba(255, 255, 255, 0.1)',
                              borderRadius: 3,
                              overflow: 'hidden',
                            }}>
                              <div style={{
                                width: `${failPct}%`,
                                height: '100%',
                                background: failPct > 50 ? '#FF3D4F' : failPct > 20 ? '#FFB020' : '#00FF88',
                              }} />
                            </div>
                            <span style={{
                              fontSize: '0.78rem',
                              fontWeight: 700,
                              color: failPct > 50 ? '#FF3D4F' : failPct > 20 ? '#FFB020' : 'var(--sa-text-muted)',
                            }}>
                              {failPct}%
                            </span>
                          </div>
                        </td>
                        <td>
                          <span style={{
                            fontSize: '0.8rem',
                            fontWeight: 600,
                            color: ent.failure_count >= 5 ? '#FF3D4F' : 'var(--sa-text)',
                          }}>
                            {ent.failure_count} in {windowFilter}
                          </span>
                        </td>
                        <td>
                          <span style={{
                            fontSize: '0.8rem',
                            fontWeight: 600,
                            color: (ent.distinct_accounts || ent.distinct_ips || 0) > 2 ? '#FF3D4F' : 'var(--sa-text)',
                          }}>
                            {ent.distinct_accounts !== undefined ? ent.distinct_accounts : ent.distinct_ips || 1}
                          </span>
                        </td>
                        <td>
                          {isAnomalous ? (
                            <span style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 4,
                              background: 'rgba(255, 61, 79, 0.15)',
                              color: '#FF3D4F',
                              border: '1px solid rgba(255, 61, 79, 0.3)',
                              padding: '2px 8px',
                              borderRadius: 4,
                              fontSize: '0.75rem',
                              fontWeight: 700,
                            }}>
                              <AlertTriangle size={12} /> ANOMALY DETECTED
                            </span>
                          ) : (
                            <span style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 4,
                              background: 'rgba(0, 230, 118, 0.1)',
                              color: '#00FF88',
                              border: '1px solid rgba(0, 230, 118, 0.25)',
                              padding: '2px 8px',
                              borderRadius: 4,
                              fontSize: '0.75rem',
                              fontWeight: 600,
                            }}>
                              <ShieldCheck size={12} /> NOMINAL
                            </span>
                          )}
                        </td>
                        <td>
                          <span style={{
                            fontFamily: 'var(--sa-font-mono)',
                            fontSize: '0.82rem',
                            fontWeight: 600,
                            color: ent.anomaly_score < 0 ? '#FF3D4F' : 'var(--sa-text-muted)',
                          }}>
                            {ent.anomaly_score !== null && ent.anomaly_score !== undefined
                              ? Number(ent.anomaly_score).toFixed(4)
                              : '--'}
                          </span>
                        </td>
                        <td>
                          <span style={{
                            fontSize: '0.75rem',
                            fontWeight: 600,
                            color: isAnomalous ? '#FF3D4F' : 'var(--sa-text-muted)',
                          }}>
                            {ent.verdict || (isAnomalous ? 'OUTLIER' : 'INLIER')}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right', color: 'var(--sa-text-muted)', fontSize: '0.78rem' }}>
                          {formatTimeAgo(ent.last_seen)}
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
