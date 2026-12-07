/**
 * PlatformHealthPage.jsx
 * Route: /super-admin/platform-health
 *
 * Monitor SOC CoPilot platform service health.
 * Infrastructure/platform health — NOT threat monitoring.
 */
import React, { useState, useEffect } from 'react';
import {
  Server, Database, Lock, Mail, Activity, Brain, Network,
  CheckCircle, AlertTriangle, XCircle, RefreshCw, Cpu, Clock,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';
import { fetchPlatformHealth } from '../../services/superAdminApi';

const TABLE_SORT_ACCESSORS = {};

const SERVICES_INITIAL = [
  { id: 'api',   name: 'API Server',           icon: Server,   status: 'Operational', responseMs: 12,  version: '1.4.2', lastChecked: new Date() },
  { id: 'db',    name: 'Database',             icon: Database, status: 'Operational', responseMs: 4,   version: 'PostgreSQL 15', lastChecked: new Date() },
  { id: 'auth',  name: 'Authentication',       icon: Lock,     status: 'Operational', responseMs: 8,   version: '—', lastChecked: new Date() },
  { id: 'mail',  name: 'Email Service',        icon: Mail,     status: 'Operational', responseMs: 145, version: 'Brevo', lastChecked: new Date() },
  { id: 'logs',  name: 'Log Ingestion',        icon: Activity, status: 'Operational', responseMs: 20,  version: '—', lastChecked: new Date() },
  { id: 'ai',    name: 'AI Engine',            icon: Brain,    status: 'Operational', responseMs: 35,  version: '2.1.0', lastChecked: new Date() },
  { id: 'notif', name: 'Notification Service', icon: Network,  status: 'Operational', responseMs: 18,  version: '—', lastChecked: new Date() },
];

const STATUS_META = {
  Operational: { color: '#00E676', badge: 'green',  icon: CheckCircle,    dot: true  },
  Degraded:    { color: '#FFB020', badge: 'amber',  icon: AlertTriangle,  dot: false },
  Unavailable: { color: '#FF3D4F', badge: 'red',    icon: XCircle,        dot: false },
};

function fmt(d) { try { return new Date(d).toLocaleString(); } catch { return '--'; } }

function StatusDot({ status }) {
  const { color, dot } = STATUS_META[status] || STATUS_META.Operational;
  return (
    <span className="sa-health-dot" style={{
      background: color,
      boxShadow: `0 0 7px ${color}99`,
      animation: dot ? 'pulseDot 3s ease-in-out infinite' : 'none',
    }} />
  );
}

function ResponseBar({ ms }) {
  const max = 300;
  const pct = Math.min((ms / max) * 100, 100);
  const color = ms < 50 ? '#00E676' : ms < 150 ? '#FFB020' : '#FF3D4F';
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <div style={{ width: 80, height: 4, background: 'rgba(255,255,255,0.08)', borderRadius: 2, overflow: 'hidden' }}>
        <div style={{ width: `${pct}%`, height: '100%', background: color, borderRadius: 2 }} />
      </div>
      <span className="sa-mono" style={{ fontSize: 11, color }}>{ms}ms</span>
    </div>
  );
}

export default function PlatformHealthPage() {
  const [services,   setServices]   = useState(SERVICES_INITIAL);
  const [refreshing, setRefreshing] = useState(false);
  const [lastRefresh, setLastRefresh] = useState(new Date());

  async function refresh() {
    setRefreshing(true);
    try {
      const res = await fetchPlatformHealth();
      if (res.success && res.services) {
        setServices(res.services.map(s => {
          const matched = SERVICES_INITIAL.find(x => x.id === s.id);
          return {
            ...s,
            name: matched?.name || s.name,
            icon: matched?.icon || Server,
            lastChecked: s.lastChecked || new Date(),
          };
        }));
      }
    } catch (err) {
      console.error('Failed to fetch platform health:', err);
    } finally {
      setLastRefresh(new Date());
      setRefreshing(false);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  useEffect(() => {
    let timer = null;

    const startTimer = () => {
      if (timer) clearInterval(timer);
      timer = setInterval(() => {
        if (document.visibilityState === 'visible') {
          refresh();
        }
      }, 60000);
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        refresh();
        startTimer();
      } else if (timer) {
        clearInterval(timer);
        timer = null;
      }
    };

    startTimer();
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      if (timer) clearInterval(timer);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, []);

  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(services, TABLE_SORT_ACCESSORS);
  const operational  = services.filter(s => s.status === 'Operational').length;
  const degraded     = services.filter(s => s.status === 'Degraded').length;
  const unavailable  = services.filter(s => s.status === 'Unavailable').length;

  const overallStatus = unavailable > 0 ? 'Degraded' : degraded > 0 ? 'Degraded' : 'All Systems Operational';
  const overallColor  = unavailable > 0 ? '#FF3D4F' : degraded > 0 ? '#FFB020' : '#00E676';

  return (
    <SuperAdminLayout pageTitle="Platform Health">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Platform Health</h1>
            <p className="sa-page-sub">Monitor the health and status of SOC CoPilot platform services.</p>
          </div>
          <div className="sa-page-heading-actions">
            <span style={{ fontSize: 11, color: 'var(--sa-text-muted)' }}>Last refresh: {fmt(lastRefresh)}</span>
            <button className="sa-btn sa-btn-outline sa-btn-sm" onClick={refresh} disabled={refreshing} type="button">
              <RefreshCw size={13} className={refreshing ? 'sa-spin' : ''} />
              {refreshing ? 'Refreshing…' : 'Refresh'}
            </button>
          </div>
        </div>

        {/* Overall status banner */}
        <div className="sa-card" style={{ borderColor: `${overallColor}30` }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div style={{
              width: 48, height: 48, borderRadius: 12, flexShrink: 0,
              background: `${overallColor}18`, border: `1px solid ${overallColor}30`,
              display: 'flex', alignItems: 'center', justifyContent: 'center',
            }}>
              {unavailable > 0 || degraded > 0
                ? <AlertTriangle size={24} style={{ color: overallColor }} />
                : <CheckCircle  size={24} style={{ color: overallColor }} />
              }
            </div>
            <div>
              <div style={{ fontFamily: 'var(--sa-font-head)', fontSize: 18, fontWeight: 800, color: overallColor }}>{overallStatus}</div>
              <div style={{ fontSize: 12, color: 'var(--sa-text-muted)', marginTop: 2 }}>
                {operational}/{services.length} services operational
                {degraded    > 0 && ` · ${degraded} degraded`}
                {unavailable > 0 && ` · ${unavailable} unavailable`}
              </div>
            </div>
          </div>
        </div>

        {/* Service summary cards */}
        <div className="sa-three-col-grid">
          <div className="sa-metric-card" style={{ '--card-accent': '#00E676' }}>
            <div className="sa-metric-icon" style={{ background: '#00E67618', border: '1px solid #00E67630' }}><CheckCircle size={20} strokeWidth={1.6} style={{ color: '#00E676' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Operational</div><div className="sa-metric-value" style={{ color: '#00E676' }}>{operational}</div></div>
          </div>
          <div className="sa-metric-card" style={{ '--card-accent': '#FFB020' }}>
            <div className="sa-metric-icon" style={{ background: '#FFB02018', border: '1px solid #FFB02030' }}><AlertTriangle size={20} strokeWidth={1.6} style={{ color: '#FFB020' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Degraded</div><div className="sa-metric-value" style={{ color: '#FFB020' }}>{degraded}</div></div>
          </div>
          <div className="sa-metric-card" style={{ '--card-accent': '#FF3D4F' }}>
            <div className="sa-metric-icon" style={{ background: '#FF3D4F18', border: '1px solid #FF3D4F30' }}><XCircle size={20} strokeWidth={1.6} style={{ color: '#FF3D4F' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Unavailable</div><div className="sa-metric-value" style={{ color: '#FF3D4F' }}>{unavailable}</div></div>
          </div>
        </div>

        {/* Services table */}
        <div className="sa-card" style={{ padding: 0 }}>
          <div style={{ padding: '16px 20px 12px', borderBottom: '1px solid var(--sa-border-sub)' }}>
            <h2 className="sa-section-title">Service Status</h2>
            <p className="sa-section-sub">Real-time health of individual platform services.</p>
          </div>
          <div className="sa-table-wrap" style={{ borderRadius: '0 0 var(--sa-r-card) var(--sa-r-card)' }}>
            <table className="sa-table">
              <thead><tr>
                <SortableTh label="Service" sortKey="name" sort={tableSort} onSort={toggleTableSort} />
                <SortableTh label="Status" sortKey="status" sort={tableSort} onSort={toggleTableSort} />
                <SortableTh label="Response Time" sortKey="responseMs" sort={tableSort} onSort={toggleTableSort} />
                <SortableTh label="Version" sortKey="version" sort={tableSort} onSort={toggleTableSort} />
                <SortableTh label="Last Checked" sortKey="lastChecked" sort={tableSort} onSort={toggleTableSort} />
              </tr></thead>
              <tbody>
                {sortedRows.map((s) => {
                  const Icon = s.icon;
                  const meta = STATUS_META[s.status] || STATUS_META.Operational;
                  return (
                    <tr key={s.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          <div className="sa-health-icon"><Icon size={15} strokeWidth={1.8} /></div>
                          <span className="sa-table-primary">{s.name}</span>
                        </div>
                      </td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                          <StatusDot status={s.status} />
                          <span className={`sa-badge ${meta.badge}`}>{s.status}</span>
                        </div>
                      </td>
                      <td><ResponseBar ms={s.responseMs} /></td>
                      <td><span className="sa-mono" style={{ fontSize: 11 }}>{s.version}</span></td>
                      <td style={{ fontSize: 11, color: 'var(--sa-text-muted)' }}>{fmt(s.lastChecked)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Note */}
        <div className="sa-info-banner">
          <Cpu size={14} style={{ color: 'var(--sa-green)', flexShrink: 0 }} />
          <span>This page shows platform infrastructure health — not threat or security incident data. For security incidents, refer to client Security Operations dashboards.</span>
        </div>
      </div>
    </SuperAdminLayout>
  );
}
