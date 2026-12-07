import React, { useState, useEffect, useCallback } from 'react';
import {
  Sparkles,
  Brain,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  Search,
  Filter,
  Eye,
  Sliders,
  Layers,
  ArrowRight,
  Info,
  Clock,
  User,
  Globe,
  TrendingUp,
  Shield,
  HelpCircle,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import EventDetailsDrawer from '../../components/client/EventDetailsDrawer';
import { fetchExplainabilityData, fetchProtectedWebsites } from '../../services/securityApi';
import { subscribeToRealtimeEvent } from '../../services/realtimeClient';

function formatTime(t) {
  if (!t) return '--';
  const d = new Date(t);
  return isNaN(d.getTime()) ? String(t) : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
}

export default function ExplainabilityPage() {
  const [data, setData] = useState({ records: [], summary: {} });
  const [websites, setWebsites] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedEvent, setSelectedEvent] = useState(null);

  // Filters
  const [websiteFilter, setWebsiteFilter] = useState('ALL');
  const [decisionFilter, setDecisionFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');

  // Load protected websites
  useEffect(() => {
    async function loadWebsites() {
      try {
        const { ok, data: resData } = await fetchProtectedWebsites();
        if (ok && resData.success) {
          setWebsites(resData.websites || []);
        }
      } catch {
        // silent
      }
    }
    loadWebsites();
  }, []);

  // Fetch explainability telemetry
  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { ok, data: resData } = await fetchExplainabilityData({
        website_id: websiteFilter !== 'ALL' ? websiteFilter : undefined,
        decision: decisionFilter !== 'ALL' ? decisionFilter : undefined,
        severity: severityFilter !== 'ALL' ? severityFilter : undefined,
        search: searchTerm.trim() || undefined,
      });

      if (ok && resData.success) {
        setData(resData);
      } else {
        setError(resData?.error || 'Failed to load AI explainability telemetry.');
      }
    } catch {
      setError('Network error while loading explainability telemetry.');
    } finally {
      setLoading(false);
    }
  }, [websiteFilter, decisionFilter, severityFilter, searchTerm]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Real-time update on new security events
  useEffect(() => {
    const unsub = subscribeToRealtimeEvent('SECURITY_EVENT', () => {
      loadData();
    });
    return unsub;
  }, [loadData]);

  const records = data.records || [];
  const summary = data.summary || {};
  const isGenuineShap = summary.genuine_shap_count > 0;

  return (
    <ClientLayout pageTitle="Explainable AI & Feature Attribution" onRefresh={loadData} loading={loading}>
      <div className="client-page">
        {/* Top Info Banner explaining Explainable AI & Transparency */}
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
                <Sparkles size={22} />
              </div>
              <div>
                <h2 style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--sa-text)', margin: 0 }}>
                  Explainable AI & Detection Feature Attribution
                </h2>
                <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 3 }}>
                  Transparent breakdown of model anomaly predictions, contributing features, risk exposure weights, and deterministic rule drivers.
                </div>
              </div>
            </div>

            {/* Model Architecture Badge */}
            <div style={{
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              padding: '6px 12px',
              borderRadius: 20,
              background: isGenuineShap ? 'rgba(0, 230, 118, 0.1)' : 'rgba(22, 184, 255, 0.1)',
              border: isGenuineShap ? '1px solid rgba(0, 230, 118, 0.3)' : '1px solid rgba(22, 184, 255, 0.3)',
              fontSize: '0.75rem',
              fontWeight: 600,
              color: isGenuineShap ? '#00FF88' : '#16B8FF',
            }}>
              <Brain size={14} />
              <span>{isGenuineShap ? 'TreeExplainer SHAP Active' : 'Calibrated Feature Attribution'}</span>
            </div>
          </div>

          {/* Quick Metrics Bar */}
          <div style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
            gap: 12,
            marginTop: 16,
            paddingTop: 16,
            borderTop: '1px solid rgba(255, 255, 255, 0.06)',
          }}>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6, border: '1px solid rgba(255, 255, 255, 0.05)' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Analyzed Telemetry</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--sa-text)', marginTop: 2 }}>{summary.total_evaluations || 0}</div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6, border: '1px solid rgba(255, 255, 255, 0.05)' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Anomalous Predictions</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: (summary.anomalies_detected || 0) > 0 ? '#FF3D4F' : '#00FF88', marginTop: 2 }}>
                {summary.anomalies_detected || 0}
              </div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6, border: '1px solid rgba(255, 255, 255, 0.05)' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Anomaly Ratio</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, color: '#16B8FF', marginTop: 2 }}>{summary.anomaly_rate_percent || 0}%</div>
            </div>
            <div style={{ background: 'rgba(4, 15, 9, 0.6)', padding: '10px 14px', borderRadius: 6, border: '1px solid rgba(255, 255, 255, 0.05)' }}>
              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>ML Model Engine</div>
              <div style={{ fontSize: '1.05rem', fontWeight: 700, color: '#00FF88', marginTop: 4 }}>IsolationForest-v1.0</div>
            </div>
          </div>
        </div>

        {/* Filters Bar */}
        <div style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 12,
          marginBottom: 16,
        }}>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
            {/* Website Filter */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ fontSize: '0.78rem', color: 'var(--sa-text-muted)' }}>App:</span>
              <select
                value={websiteFilter}
                onChange={(e) => setWebsiteFilter(e.target.value)}
                style={{
                  background: 'rgba(4, 15, 9, 0.9)',
                  color: 'var(--sa-text)',
                  border: '1px solid rgba(255, 255, 255, 0.1)',
                  borderRadius: 6,
                  padding: '6px 10px',
                  fontSize: '0.8rem',
                }}
              >
                <option value="ALL">All Applications</option>
                {websites.map((w) => (
                  <option key={w.website_id} value={w.website_id}>
                    {w.name || w.website_name} ({w.website_id})
                  </option>
                ))}
              </select>
            </div>

            {/* Decision Filter */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ fontSize: '0.78rem', color: 'var(--sa-text-muted)' }}>Verdict:</span>
              <select
                value={decisionFilter}
                onChange={(e) => setDecisionFilter(e.target.value)}
                style={{
                  background: 'rgba(4, 15, 9, 0.9)',
                  color: 'var(--sa-text)',
                  border: '1px solid rgba(255, 255, 255, 0.1)',
                  borderRadius: 6,
                  padding: '6px 10px',
                  fontSize: '0.8rem',
                }}
              >
                <option value="ALL">All Decisions</option>
                <option value="ANOMALOUS">Anomalous Only</option>
                <option value="NORMAL">Normal Baseline</option>
              </select>
            </div>

            {/* Severity Filter */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span style={{ fontSize: '0.78rem', color: 'var(--sa-text-muted)' }}>Severity:</span>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                style={{
                  background: 'rgba(4, 15, 9, 0.9)',
                  color: 'var(--sa-text)',
                  border: '1px solid rgba(255, 255, 255, 0.1)',
                  borderRadius: 6,
                  padding: '6px 10px',
                  fontSize: '0.8rem',
                }}
              >
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>
          </div>

          {/* Search Box */}
          <div style={{ position: 'relative', minWidth: 240 }}>
            <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--sa-text-muted)' }} />
            <input
              type="text"
              placeholder="Search user, IP, or event ID..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              style={{
                width: '100%',
                padding: '6px 12px 6px 32px',
                background: 'rgba(4, 15, 9, 0.9)',
                border: '1px solid rgba(255, 255, 255, 0.1)',
                borderRadius: 6,
                color: 'var(--sa-text)',
                fontSize: '0.8rem',
              }}
            />
          </div>
        </div>

        {/* Explainability Records Grid */}
        {records.length === 0 ? (
          <div style={{
            background: 'rgba(2, 8, 7, 0.8)',
            border: '1px solid rgba(255, 255, 255, 0.08)',
            borderRadius: 8,
            padding: '48px 20px',
            textAlign: 'center',
            color: 'var(--sa-text-muted)',
          }}>
            <Sparkles size={36} style={{ margin: '0 auto 12px', opacity: 0.4 }} />
            <div style={{ fontSize: '1rem', fontWeight: 600, color: 'var(--sa-text)' }}>No telemetry records match your filters</div>
            <div style={{ fontSize: '0.85rem', marginTop: 4 }}>
              As security events and authentication attempts arrive, their Isolation Forest feature weights and attribution factors will render here.
            </div>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {records.map((rec) => {
              const isAnomaly = rec.decision === 'ANOMALOUS';
              const anomalyPercent = Math.round((rec.anomaly_score || 0) * 100);

              return (
                <div
                  key={rec.id || rec.event_id}
                  style={{
                    background: 'rgba(2, 8, 7, 0.9)',
                    border: isAnomaly ? '1px solid rgba(255, 61, 79, 0.35)' : '1px solid rgba(255, 255, 255, 0.08)',
                    borderRadius: 8,
                    padding: '16px 20px',
                    transition: 'all 0.15s ease',
                  }}
                >
                  {/* Card Header */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                        <span style={{
                          padding: '3px 8px',
                          borderRadius: 4,
                          fontSize: '0.72rem',
                          fontWeight: 700,
                          background: isAnomaly ? 'rgba(255, 61, 79, 0.15)' : 'rgba(0, 230, 118, 0.15)',
                          color: isAnomaly ? '#FF3D4F' : '#00FF88',
                          border: isAnomaly ? '1px solid rgba(255, 61, 79, 0.35)' : '1px solid rgba(0, 230, 118, 0.35)',
                        }}>
                          {rec.decision}
                        </span>

                        <span style={{
                          padding: '3px 8px',
                          borderRadius: 4,
                          fontSize: '0.72rem',
                          fontWeight: 700,
                          background: rec.severity === 'CRITICAL' ? 'rgba(255, 61, 79, 0.2)' : rec.severity === 'HIGH' ? 'rgba(255, 176, 32, 0.2)' : 'rgba(22, 184, 255, 0.15)',
                          color: rec.severity === 'CRITICAL' ? '#FF3D4F' : rec.severity === 'HIGH' ? '#FFB020' : '#16B8FF',
                        }}>
                          {rec.severity}
                        </span>

                        <span style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--sa-text)' }}>
                          {rec.user_id || rec.ip_address || 'Unidentified Entity'}
                        </span>

                        <span style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)' }}>
                          on <strong style={{ color: 'var(--sa-text)' }}>{rec.website_name}</strong>
                        </span>
                      </div>

                      <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', marginTop: 4 }}>
                        Event ID: <code style={{ color: '#00FF88' }}>{rec.event_id}</code> &bull; Endpoint: {rec.endpoint || '/api/auth/login'} &bull; {formatTime(rec.timestamp)}
                      </div>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                      <div style={{ textAlign: 'right' }}>
                        <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Anomaly Score</div>
                        <div style={{ fontSize: '1.15rem', fontWeight: 800, color: isAnomaly ? '#FF3D4F' : '#00FF88' }}>
                          {anomalyPercent}%
                        </div>
                      </div>

                      <button
                        onClick={() => setSelectedEvent(rec)}
                        className="sa-btn sa-btn-subtle"
                        style={{ fontSize: '0.78rem', padding: '6px 12px' }}
                      >
                        <Eye size={13} style={{ marginRight: 6 }} />
                        <span>Inspect Telemetry</span>
                      </button>
                    </div>
                  </div>

                  {/* Anomaly Score Progress Meter */}
                  <div style={{ width: '100%', height: 6, background: 'rgba(255, 255, 255, 0.08)', borderRadius: 3, overflow: 'hidden', marginBottom: 14 }}>
                    <div style={{
                      width: `${anomalyPercent}%`,
                      height: '100%',
                      background: isAnomaly
                        ? 'linear-gradient(90deg, #FFB020 0%, #FF3D4F 100%)'
                        : 'linear-gradient(90deg, #00CC66 0%, #00FF88 100%)',
                      transition: 'width 0.3s ease',
                    }} />
                  </div>

                  {/* Contributing Features / Explainability Breakdown */}
                  <div style={{
                    background: 'rgba(4, 15, 9, 0.7)',
                    border: '1px solid rgba(255, 255, 255, 0.05)',
                    borderRadius: 6,
                    padding: '12px 14px',
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                      <div style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--sa-text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                        Contributing Behavioral Features & Attribution
                      </div>
                      <div style={{ fontSize: '0.7rem', color: rec.is_genuine_shap ? '#00FF88' : '#16B8FF' }}>
                        {rec.is_genuine_shap ? 'Genuine TreeExplainer SHAP' : 'Calibrated Deviation Attribution'}
                      </div>
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                      {(rec.contributing_features || []).map((feat, fIdx) => (
                        <div
                          key={fIdx}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            padding: '6px 10px',
                            background: 'rgba(2, 8, 7, 0.6)',
                            borderRadius: 4,
                            fontSize: '0.78rem',
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                            <span style={{
                              padding: '2px 6px',
                              borderRadius: 3,
                              fontSize: '0.68rem',
                              fontWeight: 700,
                              background: feat.impact === 'CRITICAL' ? 'rgba(255, 61, 79, 0.2)' : feat.impact === 'HIGH' ? 'rgba(255, 176, 32, 0.2)' : 'rgba(22, 184, 255, 0.15)',
                              color: feat.impact === 'CRITICAL' ? '#FF3D4F' : feat.impact === 'HIGH' ? '#FFB020' : '#16B8FF',
                            }}>
                              {feat.impact || 'FACTOR'}
                            </span>
                            <span style={{ fontWeight: 600, color: 'var(--sa-text)' }}>{feat.factor}</span>
                            <span style={{ color: 'var(--sa-text-muted)' }}>&bull; {feat.description}</span>
                          </div>

                          <div style={{ fontWeight: 700, color: '#e8f8f0', flexShrink: 0, marginLeft: 12 }}>
                            {feat.value || (feat.shap_value !== undefined ? `SHAP: ${feat.shap_value > 0 ? '+' : ''}${feat.shap_value}` : 'Active')}
                          </div>
                        </div>
                      ))}
                    </div>

                    {/* Triggered Rules & Recommended Action footer */}
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 10, paddingTop: 10, borderTop: '1px solid rgba(255, 255, 255, 0.05)', fontSize: '0.75rem', flexWrap: 'wrap', gap: 8 }}>
                      <div style={{ color: 'var(--sa-text-muted)' }}>
                        Triggered Rules: <strong style={{ color: 'var(--sa-text)' }}>{(rec.triggered_rules || []).map(r => r.ruleName || r.ruleId).join(', ') || 'None (pure anomaly)'}</strong>
                      </div>
                      <div style={{ color: '#16B8FF' }}>
                        Recommended Next Action: <strong style={{ color: '#ffffff' }}>{rec.recommended_action_text || rec.recommended_response}</strong>
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Telemetry Inspection Drawer */}
        {selectedEvent && (
          <EventDetailsDrawer
            event={selectedEvent}
            onClose={() => setSelectedEvent(null)}
          />
        )}
      </div>
    </ClientLayout>
  );
}
