import React, { useState, useEffect } from 'react';
import ClientLayout from '../../components/client/ClientLayout';
import {
  Users,
  Search,
  Filter,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  User,
  Globe,
  Ban,
  Clock,
  ChevronRight,
  X,
  Gauge,
  Activity,
  Layers,
} from 'lucide-react';
import {
  fetchEntityRiskProfiles,
  fetchEntityHistory,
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
    });
  } catch {
    return isoStr;
  }
}

export default function EntityProfilesPage() {
  const [entities, setEntities] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filters
  const [entityType, setEntityType] = useState('ALL');
  const [riskLevel, setRiskLevel] = useState('ALL');
  const [search, setSearch] = useState('');

  // Drawer
  const [selectedEntity, setSelectedEntity] = useState(null);
  const [drawerHistory, setDrawerHistory] = useState({ events: [], incidents: [] });
  const [loadingHistory, setLoadingHistory] = useState(false);

  async function loadData() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchEntityRiskProfiles({
        entity_type: entityType,
        risk_level: riskLevel,
        search: search.trim(),
        limit: 80,
      });

      if (res.success) {
        setEntities(res.entities || []);
      } else {
        setError(res.error || 'Failed to load entity risk profiles.');
      }
    } catch (err) {
      setError(err.message || 'Error communicating with entity profiling service.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, [entityType, riskLevel]);

  async function openDrawer(entity) {
    setSelectedEntity(entity);
    setLoadingHistory(true);
    try {
      const res = await fetchEntityHistory(entity.entity_identifier);
      if (res.success) {
        setDrawerHistory({
          events: res.events || [],
          incidents: res.incidents || [],
        });
      }
    } catch (err) {
      console.error('Failed to fetch entity history:', err);
    } finally {
      setLoadingHistory(false);
    }
  }

  function closeDrawer() {
    setSelectedEntity(null);
    setDrawerHistory({ events: [], incidents: [] });
  }

  return (
    <ClientLayout title="Entity Risk Profiles">
      <div className="sa-page-container" style={{ padding: '24px 32px' }}>
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
          <div>
            <h1 style={{ fontSize: '1.45rem', fontWeight: 700, margin: '0 0 6px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 10 }}>
              <Users size={26} style={{ color: '#16B8FF' }} />
              Entity Risk & Behavioral Profiling
            </h1>
            <p style={{ margin: 0, fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)' }}>
              Comprehensive risk profiling for user accounts and IP addresses, combining authentication ratios, threat confidence, and containment status.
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

        {/* Filter & Search Bar */}
        <div className="sec-table-card" style={{ padding: '14px 20px', marginBottom: 24, display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              loadData();
            }}
            style={{ display: 'flex', alignItems: 'center', gap: 8, flex: 1, minWidth: 260 }}
          >
            <Search size={15} style={{ color: 'rgba(255,255,255,0.4)' }} />
            <input
              type="text"
              placeholder="Search by account email, username, or IP address..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="sa-input"
              style={{ width: '100%', fontSize: '0.82rem' }}
            />
          </form>

          <div style={{ display: 'flex', gap: 10 }}>
            <select
              value={entityType}
              onChange={(e) => setEntityType(e.target.value)}
              className="sa-input"
              style={{ fontSize: '0.8rem', padding: '5px 12px' }}
            >
              <option value="ALL">All Entity Types</option>
              <option value="ACCOUNT">Accounts Only</option>
              <option value="IP">IP Addresses Only</option>
            </select>

            <select
              value={riskLevel}
              onChange={(e) => setRiskLevel(e.target.value)}
              className="sa-input"
              style={{ fontSize: '0.8rem', padding: '5px 12px' }}
            >
              <option value="ALL">All Risk Tiers</option>
              <option value="CRITICAL">Critical Risk</option>
              <option value="HIGH">High Risk</option>
              <option value="MEDIUM">Medium Risk</option>
              <option value="LOW">Low Risk</option>
            </select>
          </div>
        </div>

        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 20 }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}

        {/* Entities Table */}
        <div className="sec-table-card">
          <div className="sec-table-header-bar">
            <h2 className="sec-table-title" style={{ fontSize: '1rem', fontWeight: 600 }}>
              Profiled Entities ({entities.length})
            </h2>
          </div>
          <div className="sec-table-wrap">
            <table className="sec-table">
              <thead>
                <tr>
                  <th>Entity Identifier</th>
                  <th>Risk Tier</th>
                  <th>Risk Score</th>
                  <th>Trust Score</th>
                  <th>Threat Confidence</th>
                  <th>Authentication Telemetry</th>
                  <th>Containment</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
                      <RefreshCw size={20} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                      <div>Computing dynamic risk profiles…</div>
                    </td>
                  </tr>
                ) : entities.length === 0 ? (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
                      No profiled entities match the selected filters.
                    </td>
                  </tr>
                ) : (
                  entities.map((e, idx) => {
                    const isAcc = e.entity_type === 'ACCOUNT';
                    const isCrit = e.risk_tier === 'CRITICAL';
                    const isHigh = e.risk_tier === 'HIGH';
                    const tierColor = isCrit ? '#FF3D4F' : isHigh ? '#FFB020' : '#00FF88';

                    return (
                      <tr key={idx} onClick={() => openDrawer(e)} style={{ cursor: 'pointer' }}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            {isAcc ? <User size={15} style={{ color: '#16B8FF' }} /> : <Globe size={15} style={{ color: '#00FF88' }} />}
                            <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 600, color: '#fff', fontSize: '0.85rem' }}>
                              {e.entity_identifier}
                            </span>
                          </div>
                        </td>
                        <td>
                          <span
                            style={{
                              fontSize: '0.72rem',
                              fontWeight: 700,
                              padding: '2px 8px',
                              borderRadius: 4,
                              background: `${tierColor}20`,
                              color: tierColor,
                              border: `1px solid ${tierColor}40`,
                            }}
                          >
                            {e.risk_tier}
                          </span>
                        </td>
                        <td>
                          <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: e.risk_score > 60 ? '#FF3D4F' : '#fff' }}>
                            {e.risk_score} / 100
                          </span>
                        </td>
                        <td>
                          <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: e.trust_score < 40 ? '#FF3D4F' : '#00FF88' }}>
                            {e.trust_score} / 100
                          </span>
                        </td>
                        <td>
                          <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.78rem', color: 'rgba(255,255,255,0.7)' }}>
                            {e.threat_confidence}%
                          </span>
                        </td>
                        <td>
                          <div style={{ fontSize: '0.8rem', color: '#fff' }}>
                            {e.total_events} events
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'rgba(255,255,255,0.5)' }}>
                            {e.success_count} ok · {e.fail_count} fail
                          </div>
                        </td>
                        <td>
                          {e.is_blocked ? (
                            <span style={{ fontSize: '0.72rem', fontWeight: 700, color: '#FF3D4F', display: 'flex', alignItems: 'center', gap: 4 }}>
                              <Ban size={12} /> BLOCKED
                            </span>
                          ) : (
                            <span style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.4)' }}>Nominal</span>
                          )}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <button className="sa-btn sa-btn-outline" style={{ fontSize: '0.72rem', padding: '3px 8px' }}>
                            Investigate <ChevronRight size={12} />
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

        {/* Entity Detail Drawer */}
        {selectedEntity && (
          <div
            style={{
              position: 'fixed',
              top: 0,
              right: 0,
              width: 520,
              height: '100vh',
              background: '#0d1322',
              borderLeft: '1px solid rgba(255,255,255,0.1)',
              boxShadow: '-10px 0 30px rgba(0,0,0,0.5)',
              zIndex: 1000,
              display: 'flex',
              flexDirection: 'column',
              padding: 24,
              overflowY: 'auto',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                {selectedEntity.entity_type === 'ACCOUNT' ? (
                  <User size={20} style={{ color: '#16B8FF' }} />
                ) : (
                  <Globe size={20} style={{ color: '#00FF88' }} />
                )}
                <div>
                  <h3 style={{ margin: 0, fontSize: '1.1rem', fontWeight: 700, color: '#fff' }}>
                    {selectedEntity.entity_identifier}
                  </h3>
                  <span style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)' }}>
                    {selectedEntity.entity_type} Entity Dossier
                  </span>
                </div>
              </div>
              <button onClick={closeDrawer} style={{ background: 'transparent', border: 'none', color: '#fff', cursor: 'pointer' }}>
                <X size={20} />
              </button>
            </div>

            {/* Score Grid */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10, marginBottom: 20 }}>
              <div style={{ background: 'rgba(255,255,255,0.03)', padding: 12, borderRadius: 6 }}>
                <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)' }}>Risk Score</div>
                <div style={{ fontSize: '1.3rem', fontWeight: 700, color: '#FF3D4F', marginTop: 2 }}>
                  {selectedEntity.risk_score}
                </div>
              </div>
              <div style={{ background: 'rgba(255,255,255,0.03)', padding: 12, borderRadius: 6 }}>
                <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)' }}>Trust Score</div>
                <div style={{ fontSize: '1.3rem', fontWeight: 700, color: '#00FF88', marginTop: 2 }}>
                  {selectedEntity.trust_score}
                </div>
              </div>
              <div style={{ background: 'rgba(255,255,255,0.03)', padding: 12, borderRadius: 6 }}>
                <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)' }}>Confidence</div>
                <div style={{ fontSize: '1.3rem', fontWeight: 700, color: '#16B8FF', marginTop: 2 }}>
                  {selectedEntity.threat_confidence}%
                </div>
              </div>
            </div>

            {/* Explanations */}
            <div style={{ marginBottom: 20 }}>
              <h4 style={{ fontSize: '0.85rem', color: '#fff', margin: '0 0 8px 0' }}>Risk Factor Attributions</h4>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {selectedEntity.risk_factors.map((f, i) => (
                  <div key={i} style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.8)', display: 'flex', gap: 8, alignItems: 'center' }}>
                    <span style={{ width: 6, height: 6, borderRadius: '50%', background: '#FF3D4F' }} />
                    {f}
                  </div>
                ))}
              </div>
            </div>

            {/* Audit Timeline */}
            <div>
              <h4 style={{ fontSize: '0.85rem', color: '#fff', margin: '0 0 10px 0' }}>Recent Telemetry History</h4>
              {loadingHistory ? (
                <div style={{ textAlign: 'center', padding: '20px 0', color: 'rgba(255,255,255,0.5)' }}>
                  <RefreshCw size={16} className="sa-spin" />
                </div>
              ) : drawerHistory.events.length === 0 ? (
                <div style={{ fontSize: '0.78rem', color: 'rgba(255,255,255,0.5)' }}>No historical events recorded.</div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {drawerHistory.events.map((ev, i) => (
                    <div key={i} style={{ background: 'rgba(255,255,255,0.02)', padding: '8px 12px', borderRadius: 6 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: '0.8rem', fontWeight: 600, color: '#fff' }}>{ev.event_type}</span>
                        <span style={{ fontSize: '0.7rem', color: 'rgba(255,255,255,0.4)' }}>{formatTimestamp(ev.timestamp)}</span>
                      </div>
                      <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.5)', marginTop: 2 }}>
                        Result: {ev.result} · Severity: {ev.severity}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </ClientLayout>
  );
}
