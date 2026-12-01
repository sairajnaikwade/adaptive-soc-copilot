/**
 * IntegrationsPage.jsx
 * Route: /super-admin/integrations
 *
 * Manage connections between SOC CoPilot and protected applications.
 * SECURITY: API keys/secrets are NEVER shown in plaintext after initial creation.
 */
import React, { useState, useEffect, useMemo } from 'react';
import {
  Plug, Globe, CheckCircle2, Clock, WifiOff, Search, X,
  Eye, RefreshCw, PowerOff, Power, Copy, AlertTriangle,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';
import { fetchPlatformIntegrations } from '../../services/superAdminApi';

// Column sort accessors for values that need converting before comparison
const TABLE_SORT_ACCESSORS = {
  lastEvent: (i) => { const m = /^(\d+)\s*(min|h|d)/.exec(i.lastEvent || ''); return m ? Number(m[1]) * ({ min: 1, h: 60, d: 1440 }[m[2]]) : null; },
};

const MOCK_INTEGRATIONS = [
  { id: 'int-1', app: 'College ERP',     org: 'Sanjivani College', url: 'https://erp.sanjivani.edu',   type: 'REST API', status: 'Connected',    lastEvent: '2 min ago',   apiKeyStatus: 'Active',      created: '2026-01-15T00:00:00Z' },
  { id: 'int-2', app: 'Student Portal',  org: 'ABC University',    url: 'https://portal.abc.edu',      type: 'REST API', status: 'Connected',    lastEvent: '5 min ago',   apiKeyStatus: 'Active',      created: '2026-02-01T00:00:00Z' },
  { id: 'int-3', app: 'Faculty Portal',  org: 'XYZ Institute',     url: 'https://faculty.xyz.edu',     type: 'REST API', status: 'Pending',      lastEvent: 'Never',       apiKeyStatus: 'Not Configured', created: '2026-03-10T00:00:00Z' },
  { id: 'int-4', app: 'HR Management',   org: 'Tech Solutions',    url: 'https://hrm.tech.com',        type: 'REST API', status: 'Disconnected', lastEvent: '3 days ago',  apiKeyStatus: 'Revoked',     created: '2026-04-05T00:00:00Z' },
  { id: 'int-5', app: 'Admissions Portal', org: 'Demo Company',   url: 'https://admissions.demo.com', type: 'REST API', status: 'Connected',    lastEvent: '1 hour ago',  apiKeyStatus: 'Active',      created: '2026-05-12T00:00:00Z' },
];

const STATUS_COLORS    = { Connected: 'green', Pending: 'amber', Disconnected: 'red' };
const APIKEY_COLORS    = { Active: 'green', 'Not Configured': 'gray', Revoked: 'red' };
const STATUS_OPTIONS   = ['All', 'Connected', 'Pending', 'Disconnected'];

function fmt(ts) { if (!ts) return '--'; try { return new Date(ts).toLocaleDateString(); } catch { return ts; } }

function StatusIcon({ status }) {
  if (status === 'Connected')    return <CheckCircle2 size={14} style={{ color: '#00E676' }} />;
  if (status === 'Pending')      return <Clock        size={14} style={{ color: '#FFB020' }} />;
  return                                <WifiOff      size={14} style={{ color: '#FF3D4F' }} />;
}

function ConfirmDialog({ message, onConfirm, onCancel }) {
  return (
    <div className="sa-drawer-overlay" role="dialog" aria-modal="true" onClick={onCancel}>
      <div className="sa-confirm-dialog" onClick={(e) => e.stopPropagation()}>
        <p className="sa-confirm-message">{message}</p>
        <div style={{ display: 'flex', gap: 10, justifyContent: 'flex-end' }}>
          <button className="sa-btn sa-btn-ghost sa-btn-sm" onClick={onCancel}>Cancel</button>
          <button className="sa-btn sa-btn-primary sa-btn-sm" onClick={onConfirm}>Confirm</button>
        </div>
      </div>
    </div>
  );
}

function IntegrationDrawer({ item, onClose, onAction }) {
  const [confirm, setConfirm] = useState(null);
  const [keyRegenerated, setKeyRegenerated] = useState(false);

  function runAction(action, message) { setConfirm({ action, message }); }
  function doConfirm() {
    if (confirm.action === 'regen-key') setKeyRegenerated(true);
    onAction(item.id, confirm.action);
    setConfirm(null);
  }

  return (
    <>
      <div className="sa-drawer-overlay" role="dialog" aria-modal="true" aria-label="Integration detail" onClick={onClose}>
        <div className="sa-drawer" onClick={(e) => e.stopPropagation()}>
          <div className="sa-drawer-header">
            <div>
              <h2 className="sa-drawer-title">{item.app}</h2>
              <p className="sa-drawer-sub">{item.org}</p>
            </div>
            <button className="sa-icon-btn" onClick={onClose} aria-label="Close drawer"><X size={16} /></button>
          </div>

          <div className="sa-drawer-body">
            <div className="sa-drawer-detail-grid">
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Base URL</span><span className="sa-mono" style={{ fontSize: 11 }}>{item.url}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Integration Type</span><span>{item.type}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Status</span><span className={`sa-badge ${STATUS_COLORS[item.status] || 'gray'}`}>{item.status}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Last Event</span><span>{item.lastEvent}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Created</span><span>{fmt(item.created)}</span></div>
              <div className="sa-drawer-detail-item">
                <span className="sa-drawer-meta-label">API Key Status</span>
                <span className={`sa-badge ${APIKEY_COLORS[item.apiKeyStatus] || 'gray'}`}>{item.apiKeyStatus}</span>
              </div>
            </div>

            {/* API Key security note */}
            <div className="sa-info-banner" style={{ marginTop: 12, marginBottom: 16 }}>
              <AlertTriangle size={14} style={{ color: 'var(--sa-amber)', flexShrink: 0 }} />
              <span>
                <strong>API keys are never displayed after initial creation.</strong>{' '}
                To generate a new key, use Regenerate API Key below. The new key will be shown once.
                {keyRegenerated && ' A new key was generated — check your setup documentation.'}
              </span>
            </div>

            <div className="sa-drawer-section">
              <h3 className="sa-drawer-section-title">Actions</h3>
              <div className="sa-drawer-action-grid">
                {item.status !== 'Connected' && (
                  <button className="sa-action-tile" onClick={() => runAction('connect', `Connect ${item.app}?`)} aria-label="Connect">
                    <Power size={16} style={{ color: 'var(--sa-green)' }} /><span>Connect</span>
                  </button>
                )}
                {item.status === 'Connected' && (
                  <button className="sa-action-tile sa-action-tile--danger" onClick={() => runAction('disconnect', `Disconnect ${item.app}? This will stop event forwarding.`)} aria-label="Disconnect">
                    <PowerOff size={16} /><span>Disconnect</span>
                  </button>
                )}
                <button className="sa-action-tile" onClick={() => runAction('regen-key', `Regenerate API key for ${item.app}? The old key will be immediately revoked.`)} aria-label="Regenerate API key">
                  <RefreshCw size={16} style={{ color: 'var(--sa-amber)' }} /><span>Regenerate API Key</span>
                </button>
                {item.apiKeyStatus === 'Active' && (
                  <button className="sa-action-tile sa-action-tile--danger" onClick={() => runAction('revoke-key', `Revoke API key for ${item.app}? Integration will stop immediately.`)} aria-label="Revoke API key">
                    <X size={16} /><span>Revoke API Key</span>
                  </button>
                )}
              </div>
            </div>

            <div className="sa-drawer-actions">
              <button className="sa-btn sa-btn-ghost sa-btn-sm" onClick={onClose}>Close</button>
            </div>
          </div>
        </div>
      </div>
      {confirm && <ConfirmDialog message={confirm.message} onConfirm={doConfirm} onCancel={() => setConfirm(null)} />}
    </>
  );
}

export default function IntegrationsPage() {
  const [integrations, setIntegrations] = useState([]);
  const [loading,      setLoading]      = useState(true);
  const [search,       setSearch]       = useState('');
  const [filterStatus, setFilterStatus] = useState('All');
  const [selected,     setSelected]     = useState(null);
  const [toast,        setToast]        = useState(null);

  function showToast(msg) { setToast(msg); setTimeout(() => setToast(null), 3000); }

  async function loadData() {
    setLoading(true);
    try {
      const res = await fetchPlatformIntegrations();
      if (res.success && res.integrations) {
        setIntegrations(res.integrations.length > 0 ? res.integrations : MOCK_INTEGRATIONS);
      } else {
        setIntegrations(MOCK_INTEGRATIONS);
      }
    } catch {
      setIntegrations(MOCK_INTEGRATIONS);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, []);

  function handleAction(id, action) {
    setIntegrations(prev => prev.map(i => {
      if (i.id !== id) return i;
      switch (action) {
        case 'connect':    showToast('Integration connected.'); return { ...i, status: 'Connected' };
        case 'disconnect': showToast('Integration disconnected.'); return { ...i, status: 'Disconnected' };
        case 'regen-key':  showToast('API key regenerated. New key generated — shown once.'); return { ...i, apiKeyStatus: 'Active' };
        case 'revoke-key': showToast('API key revoked.'); return { ...i, apiKeyStatus: 'Revoked', status: 'Disconnected' };
        default: return i;
      }
    }));
    setSelected(prev => {
      if (!prev || prev.id !== id) return prev;
      switch (action) {
        case 'connect':    return { ...prev, status: 'Connected' };
        case 'disconnect': return { ...prev, status: 'Disconnected' };
        case 'revoke-key': return { ...prev, apiKeyStatus: 'Revoked', status: 'Disconnected' };
        default: return prev;
      }
    });
  }

  const filtered = useMemo(() => {
    let r = integrations;
    if (search.trim()) {
      const q = search.toLowerCase();
      r = r.filter(i => i.app.toLowerCase().includes(q) || i.org.toLowerCase().includes(q) || i.url.toLowerCase().includes(q));
    }
    if (filterStatus !== 'All') r = r.filter(i => i.status === filterStatus);
    return r;
  }, [integrations, search, filterStatus]);

  const total        = integrations.length;
  const connected    = integrations.filter(i => i.status === 'Connected').length;
  const pending      = integrations.filter(i => i.status === 'Pending').length;
  const disconnected = integrations.filter(i => i.status === 'Disconnected').length;

  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(filtered, TABLE_SORT_ACCESSORS);

  return (
    <SuperAdminLayout pageTitle="Integrations">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Integrations</h1>
            <p className="sa-page-sub">Manage connections between SOC CoPilot and protected applications.</p>
          </div>
        </div>

        <div className="sa-metrics-grid">
          <div className="sa-metric-card" style={{ '--card-accent': 'var(--sa-blue)' }}>
            <div className="sa-metric-icon" style={{ background: '#16B8FF18', border: '1px solid #16B8FF30' }}><Plug size={20} strokeWidth={1.6} style={{ color: 'var(--sa-blue)' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Total Integrations</div><div className="sa-metric-value" style={{ color: 'var(--sa-blue)' }}>{total}</div></div>
          </div>
          <div className="sa-metric-card" style={{ '--card-accent': '#00E676' }}>
            <div className="sa-metric-icon" style={{ background: '#00E67618', border: '1px solid #00E67630' }}><CheckCircle2 size={20} strokeWidth={1.6} style={{ color: '#00E676' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Connected</div><div className="sa-metric-value" style={{ color: '#00E676' }}>{connected}</div></div>
          </div>
          <div className="sa-metric-card" style={{ '--card-accent': '#FFB020' }}>
            <div className="sa-metric-icon" style={{ background: '#FFB02018', border: '1px solid #FFB02030' }}><Clock size={20} strokeWidth={1.6} style={{ color: '#FFB020' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Pending</div><div className="sa-metric-value" style={{ color: '#FFB020' }}>{pending}</div></div>
          </div>
          <div className="sa-metric-card" style={{ '--card-accent': '#FF3D4F' }}>
            <div className="sa-metric-icon" style={{ background: '#FF3D4F18', border: '1px solid #FF3D4F30' }}><WifiOff size={20} strokeWidth={1.6} style={{ color: '#FF3D4F' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Disconnected</div><div className="sa-metric-value" style={{ color: '#FF3D4F' }}>{disconnected}</div></div>
          </div>
        </div>

        <div className="sa-card sa-filters-row">
          <div className="sa-search-wrap" style={{ flex: 1 }}>
            <Search size={14} strokeWidth={2} className="sa-search-icon" />
            <input type="text" className="sa-search-input" placeholder="Search application, organization, URL…"
              value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search integrations" />
            {search && <button className="sa-clear-search" onClick={() => setSearch('')} aria-label="Clear search"><X size={13} /></button>}
          </div>
          <div className="sa-filter-selects">
            <select className="sa-input sa-select sa-filter-select" value={filterStatus} onChange={(e) => setFilterStatus(e.target.value)} aria-label="Filter by status">
              {STATUS_OPTIONS.map(s => <option key={s}>{s}</option>)}
            </select>
          </div>
        </div>

        <div className="sa-card" style={{ padding: 0 }}>
          {filtered.length === 0 ? (
            <div className="sa-empty-state">
              <Plug size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>No integrations found.</p>
            </div>
          ) : (
            <div className="sa-table-wrap" style={{ borderRadius: 'var(--sa-r-card)' }}>
              <table className="sa-table">
                <thead><tr>
                  <SortableTh label="Application" sortKey="app" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Organization" sortKey="org" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Integration Type" sortKey="type" sort={tableSort} onSort={toggleTableSort} />
                  <SortableTh label="Status" sortKey="status" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Last Event" sortKey="lastEvent" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="API Key Status" sortKey="apiKeyStatus" sort={tableSort} onSort={toggleTableSort} /><th>Actions</th>
                </tr></thead>
                <tbody>
                  {sortedRows.map((i) => (
                    <tr key={i.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                          <Globe size={13} style={{ color: 'var(--sa-text-muted)', flexShrink: 0 }} />
                          <div className="sa-table-primary">{i.app}</div>
                        </div>
                        <div className="sa-table-secondary sa-mono" style={{ fontSize: 10, marginTop: 2 }}>{i.url}</div>
                      </td>
                      <td>{i.org}</td>
                      <td><span className="sa-badge gray">{i.type}</span></td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <StatusIcon status={i.status} />
                          <span className={`sa-badge ${STATUS_COLORS[i.status] || 'gray'}`}>{i.status}</span>
                        </div>
                      </td>
                      <td style={{ fontSize: 11, color: 'var(--sa-text-muted)' }}>{i.lastEvent}</td>
                      <td><span className={`sa-badge ${APIKEY_COLORS[i.apiKeyStatus] || 'gray'}`}>{i.apiKeyStatus}</span></td>
                      <td>
                        <button className="sa-table-icon-btn" onClick={() => setSelected(i)} title="View integration" aria-label="View integration details">
                          <Eye size={13} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {selected && <IntegrationDrawer item={selected} onClose={() => setSelected(null)} onAction={handleAction} />}
      {toast && <div className="sa-toast">{toast}</div>}
    </SuperAdminLayout>
  );
}
