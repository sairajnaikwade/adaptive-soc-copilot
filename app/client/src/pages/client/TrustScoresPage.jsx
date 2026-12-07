import React, { useState, useEffect, useCallback } from 'react';
import {
  Gauge,
  Activity,
  AlertTriangle,
  RefreshCw,
  Clock,
  User,
  Globe,
  CheckCircle2,
  ShieldAlert,
  ShieldCheck,
  Search,
  Filter,
  Layers,
  HelpCircle,
  PlusCircle,
  MinusCircle,
  Info,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import { fetchTrustScores } from '../../services/securityApi';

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

export default function TrustScoresPage() {
  const [data, setData] = useState({ accounts: [], ips: [], summary: {}, scoringPolicy: {} });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [activeTab, setActiveTab] = useState('ACCOUNTS'); // 'ACCOUNTS' | 'IPS'
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { ok, data: resData } = await fetchTrustScores();
      if (ok && resData.success) {
        setData(resData);
      } else {
        setError(resData?.error || 'Failed to load entity trust scores.');
      }
    } catch {
      setError('Network error while loading trust scores.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const accounts = data.accounts || data.profiles?.filter(p => p.entity_type === 'ACCOUNT') || [];
  const ips = data.ips || data.profiles?.filter(p => p.entity_type === 'IP') || [];
  const entities = activeTab === 'ACCOUNTS' ? accounts : ips;
  const filteredEntities = (entities || []).filter((item) => {
    const itemStatus = item.trust_status || item.status || 'INSUFFICIENT_DATA';
    if (statusFilter !== 'ALL' && itemStatus !== statusFilter) return false;
    if (!searchTerm) return true;
    const q = searchTerm.toLowerCase();
    const key = (item.user_id || item.ip_address || item.entity_id || '').toLowerCase();
    return key.includes(q);
  });

  function getStatusColor(status) {
    switch (status) {
      case 'HEALTHY':
        return '#00FF88';
      case 'DEGRADED':
        return '#FFB020';
      case 'UNTRUSTED':
        return '#FF3D4F';
      case 'INSUFFICIENT_DATA':
      default:
        return '#A0B5AA';
    }
  }

  function getStatusBadge(status) {
    switch (status) {
      case 'HEALTHY':
        return { bg: 'rgba(0, 230, 118, 0.12)', border: 'rgba(0, 230, 118, 0.3)', color: '#00FF88', label: 'HEALTHY' };
      case 'DEGRADED':
        return { bg: 'rgba(255, 176, 32, 0.12)', border: 'rgba(255, 176, 32, 0.3)', color: '#FFB020', label: 'DEGRADED' };
      case 'UNTRUSTED':
        return { bg: 'rgba(255, 61, 79, 0.12)', border: 'rgba(255, 61, 79, 0.3)', color: '#FF3D4F', label: 'UNTRUSTED' };
      case 'INSUFFICIENT_DATA':
      default:
        return { bg: 'rgba(160, 181, 170, 0.12)', border: 'rgba(160, 181, 170, 0.3)', color: '#A0B5AA', label: 'INSUFFICIENT DATA' };
    }
  }

  return (
    <ClientLayout pageTitle="Dynamic Trust Scores" onRefresh={loadData} loading={loading}>
      <div className="client-page">
        {/* Scoring Policy Architecture Card */}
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
                background: 'rgba(0, 230, 118, 0.15)',
                border: '1px solid rgba(0, 230, 118, 0.3)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--sa-green-bright)',
                flexShrink: 0,
              }}>
                <Gauge size={22} />
              </div>
              <div>
                <h2 style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--sa-text)', margin: 0 }}>
                  Entity-Level Trust Scoring Policy
                </h2>
                <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 3 }}>
                  Trust Scores model cumulative historical reliability for Accounts & Source IPs over a 7-day observation window. Decoupled from transient event risk scores.
                </div>
              </div>
            </div>
          </div>

          {/* Documented Scoring Policy Breakdown */}
          <div style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
            gap: 10,
            marginTop: 14,
            paddingTop: 14,
            borderTop: '1px solid rgba(255, 255, 255, 0.06)',
            fontSize: '0.78rem',
          }}>
            <div style={{ color: 'var(--sa-text-muted)' }}>
              <strong style={{ color: 'var(--sa-text)' }}>Base Baseline:</strong> 85 pts (Clean entity start)
            </div>
            <div style={{ color: '#00FF88' }}>
              <strong>Verified Success:</strong> +3 pts each (max +15)
            </div>
            <div style={{ color: '#FFB020' }}>
              <strong>Auth Failure:</strong> -12 pts each
            </div>
            <div style={{ color: '#FF3D4F' }}>
              <strong>Brute Force / Burst:</strong> -25 pts
            </div>
            <div style={{ color: '#FF3D4F' }}>
              <strong>Account Spraying:</strong> -30 pts
            </div>
            <div style={{ color: 'var(--sa-text-muted)' }}>
              <strong>Min Observation Threshold:</strong> $\ge 2$ events
            </div>
          </div>
        </div>

        {/* Summary KPIs */}
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
          gap: 12,
          marginBottom: 16,
        }}>
          <div style={{ background: 'rgba(4, 15, 9, 0.8)', padding: '12px 16px', borderRadius: 8, border: '1px solid rgba(0, 230, 118, 0.2)' }}>
            <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Healthy Entities (≥75)</div>
            <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#00FF88', marginTop: 2 }}>{data.summary?.healthy || 0}</div>
          </div>
          <div style={{ background: 'rgba(4, 15, 9, 0.8)', padding: '12px 16px', borderRadius: 8, border: '1px solid rgba(255, 176, 32, 0.2)' }}>
            <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Degraded (50–74)</div>
            <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#FFB020', marginTop: 2 }}>{data.summary?.degraded || 0}</div>
          </div>
          <div style={{ background: 'rgba(4, 15, 9, 0.8)', padding: '12px 16px', borderRadius: 8, border: '1px solid rgba(255, 61, 79, 0.2)' }}>
            <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Untrusted (&lt;50)</div>
            <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#FF3D4F', marginTop: 2 }}>{data.summary?.untrusted || 0}</div>
          </div>
          <div style={{ background: 'rgba(4, 15, 9, 0.8)', padding: '12px 16px', borderRadius: 8, border: '1px solid rgba(160, 181, 170, 0.2)' }}>
            <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Insufficient Data (&lt;2 Evts)</div>
            <div style={{ fontSize: '1.35rem', fontWeight: 700, color: '#A0B5AA', marginTop: 2 }}>{data.summary?.insufficient_data || 0}</div>
          </div>
        </div>

        {/* Filters & Tab Selectors */}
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
              <span>Accounts ({data.accounts?.length || 0})</span>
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

          <div style={{ display: 'flex', gap: 10, flex: '1 1 300px', maxWidth: 450 }}>
            <div style={{ position: 'relative', flex: 1 }}>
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
              <option value="HEALTHY">Healthy</option>
              <option value="DEGRADED">Degraded</option>
              <option value="UNTRUSTED">Untrusted</option>
              <option value="INSUFFICIENT_DATA">Insufficient Data</option>
            </select>
          </div>
        </div>

        {/* Error banner if any */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 16 }}>
            <AlertTriangle size={15} />
            <span>{error}</span>
          </div>
        )}

        {/* Trust Table */}
        <div className="sec-table-card">
          <div className="sec-table-header-bar">
            <div className="sec-table-title-wrap">
              <h2 className="sec-table-title">
                {activeTab === 'ACCOUNTS' ? 'Account Trust Profiles' : 'Source IP Trust Profiles'}
              </h2>
            </div>
          </div>

          <div className="sec-table-wrap">
            <table className="sec-table">
              <thead>
                <tr>
                  <th>Entity Identifier</th>
                  <th>Trust Score</th>
                  <th>Trust Status</th>
                  <th>Evidence Count</th>
                  <th>Successes / Failures</th>
                  <th>Contributing Factors</th>
                  <th>Recommended Policy</th>
                  <th style={{ textAlign: 'right' }}>Last Assessed</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
                      <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                      <div>Computing entity trust profiles…</div>
                    </td>
                  </tr>
                ) : filteredEntities.length === 0 ? (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', padding: '48px 20px', color: 'var(--sa-text-sub)' }}>
                      <CheckCircle2 size={32} style={{ color: 'var(--sa-green-bright)', marginBottom: 8 }} />
                      <div style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--sa-text)' }}>
                        No Trust Profiles Found
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 4 }}>
                        No entities matched the current search and filter criteria.
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredEntities.map((ent, idx) => {
                    const identifier = ent.user_id || ent.ip_address || 'Unknown';
                    const badge = getStatusBadge(ent.trust_status);

                    return (
                      <tr key={idx} className={ent.trust_status === 'UNTRUSTED' ? 'highlight-failure' : ''}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            {activeTab === 'ACCOUNTS' ? (
                              <User size={15} style={{ color: '#00FF88' }} />
                            ) : (
                              <Globe size={15} style={{ color: '#00FF88' }} />
                            )}
                            <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 600, color: 'var(--sa-text)' }}>
                              {identifier}
                            </span>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <div style={{
                              width: 36,
                              height: 36,
                              borderRadius: '50%',
                              border: `2px solid ${getStatusColor(ent.trust_status)}`,
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              fontSize: '0.85rem',
                              fontWeight: 800,
                              color: getStatusColor(ent.trust_status),
                              background: 'rgba(0, 0, 0, 0.4)',
                            }}>
                              {ent.trust_score}
                            </div>
                            <span style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)' }}>/ 100</span>
                          </div>
                        </td>
                        <td>
                          <span style={{
                            display: 'inline-block',
                            padding: '3px 8px',
                            borderRadius: 4,
                            fontSize: '0.72rem',
                            fontWeight: 700,
                            background: badge.bg,
                            border: `1px solid ${badge.border}`,
                            color: badge.color,
                          }}>
                            {badge.label}
                          </span>
                        </td>
                        <td>
                          <span style={{ fontSize: '0.8rem', fontWeight: 600, color: 'var(--sa-text)' }}>
                            {ent.total_events} events
                          </span>
                        </td>
                        <td>
                          <div style={{ fontSize: '0.78rem' }}>
                            <span style={{ color: '#00FF88', fontWeight: 600 }}>+{ent.success_count} ok</span>
                            <span style={{ color: 'var(--sa-text-muted)', margin: '0 4px' }}>·</span>
                            <span style={{ color: ent.failure_count > 0 ? '#FF3D4F' : 'var(--sa-text-muted)', fontWeight: 600 }}>
                              -{ent.failure_count} fail
                            </span>
                          </div>
                        </td>
                        <td>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, maxWidth: 280 }}>
                            {(ent.positive_factors || []).map((pf, pIdx) => (
                              <span key={`p_${pIdx}`} style={{
                                fontSize: '0.68rem',
                                color: '#00FF88',
                                background: 'rgba(0, 230, 118, 0.08)',
                                border: '1px solid rgba(0, 230, 118, 0.2)',
                                padding: '1px 5px',
                                borderRadius: 3,
                              }}>
                                + {pf}
                              </span>
                            ))}
                            {(ent.negative_factors || []).map((nf, nIdx) => (
                              <span key={`n_${nIdx}`} style={{
                                fontSize: '0.68rem',
                                color: '#FF3D4F',
                                background: 'rgba(255, 61, 79, 0.08)',
                                border: '1px solid rgba(255, 61, 79, 0.2)',
                                padding: '1px 5px',
                                borderRadius: 3,
                              }}>
                                - {nf}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td>
                          <span style={{
                            fontSize: '0.75rem',
                            fontWeight: 600,
                            color: ent.trust_status === 'UNTRUSTED' ? '#FF3D4F' : '#16B8FF',
                          }}>
                            {ent.recommended_action || 'ALLOW_WITH_MONITORING'}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right', color: 'var(--sa-text-muted)', fontSize: '0.78rem' }}>
                          {formatTimeAgo(ent.last_updated)}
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
