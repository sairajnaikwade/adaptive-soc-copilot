/**
 * ManagementActivityPage.jsx
 * Route: /super-admin/management-activity
 *
 * Audit trail of Super Admin platform-management actions.
 * Does NOT contain security incident logs — management-only events.
 * Passwords, OTPs, and secrets are never shown.
 */
import React, { useState, useMemo } from 'react';
import { History, Search, X, Filter, Building2, UserCog, Globe, KeyRound, Settings, Headphones, CheckCircle } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';

const TABLE_SORT_ACCESSORS = {};

const MOCK_ACTIVITY = [
  { id: 'ma-1',  time: '2026-09-30T10:05:00Z', actor: 'superadmin@soc.com', action: 'CLIENT_CREATED',        target: 'Sanjivani College',          org: 'Sanjivani College', result: 'SUCCESS' },
  { id: 'ma-2',  time: '2026-09-30T10:10:00Z', actor: 'superadmin@soc.com', action: 'WEBSITE_CONNECTED',      target: 'College ERP',                org: 'Sanjivani College', result: 'SUCCESS' },
  { id: 'ma-3',  time: '2026-09-30T10:30:00Z', actor: 'superadmin@soc.com', action: 'ADMIN_CREATED',          target: 'admin@sanjivani.edu',         org: 'Sanjivani College', result: 'SUCCESS' },
  { id: 'ma-4',  time: '2026-09-30T10:45:00Z', actor: 'superadmin@soc.com', action: 'ANALYST_CREATED',        target: 'analyst@sanjivani.edu',       org: 'Sanjivani College', result: 'SUCCESS' },
  { id: 'ma-5',  time: '2026-09-30T11:00:00Z', actor: 'superadmin@soc.com', action: 'PASSWORD_RESET_INITIATED', target: 'admin@abc.edu',             org: 'ABC University',    result: 'SUCCESS' },
  { id: 'ma-6',  time: '2026-09-30T11:20:00Z', actor: 'superadmin@soc.com', action: 'API_KEY_REGENERATED',    target: 'Faculty Portal',             org: 'XYZ Institute',     result: 'SUCCESS' },
  { id: 'ma-7',  time: '2026-09-30T11:45:00Z', actor: 'superadmin@soc.com', action: 'PLATFORM_SETTING_CHANGED', target: 'otp_expiry_minutes: 5→10', org: '—',                 result: 'SUCCESS' },
  { id: 'ma-8',  time: '2026-09-30T12:00:00Z', actor: 'superadmin@soc.com', action: 'SUPPORT_REQUEST_RESOLVED', target: 'sr-3',                     org: 'XYZ Institute',     result: 'SUCCESS' },
  { id: 'ma-9',  time: '2026-09-30T12:15:00Z', actor: 'superadmin@soc.com', action: 'ACCOUNT_DISABLED',       target: 'analyst@xyz.edu',             org: 'XYZ Institute',     result: 'SUCCESS' },
  { id: 'ma-10', time: '2026-09-30T12:30:00Z', actor: 'superadmin@soc.com', action: 'INTEGRATION_DISCONNECTED', target: 'HR Management',            org: 'Tech Solutions',    result: 'SUCCESS' },
];

const ACTION_LABELS = {
  CLIENT_CREATED:           'Client Created',
  WEBSITE_CONNECTED:        'Website Connected',
  ADMIN_CREATED:            'Admin Created',
  ANALYST_CREATED:          'Analyst Created',
  PASSWORD_RESET_INITIATED: 'Password Reset Initiated',
  API_KEY_REGENERATED:      'API Key Regenerated',
  PLATFORM_SETTING_CHANGED: 'Platform Setting Changed',
  SUPPORT_REQUEST_RESOLVED: 'Support Request Resolved',
  ACCOUNT_DISABLED:         'Account Disabled',
  INTEGRATION_DISCONNECTED: 'Integration Disconnected',
};

const ACTION_ICONS = {
  CLIENT_CREATED:           Building2,
  WEBSITE_CONNECTED:        Globe,
  ADMIN_CREATED:            UserCog,
  ANALYST_CREATED:          UserCog,
  PASSWORD_RESET_INITIATED: KeyRound,
  API_KEY_REGENERATED:      KeyRound,
  PLATFORM_SETTING_CHANGED: Settings,
  SUPPORT_REQUEST_RESOLVED: Headphones,
  ACCOUNT_DISABLED:         UserCog,
  INTEGRATION_DISCONNECTED: Globe,
};

const ACTION_COLORS = {
  CLIENT_CREATED:           '#16B8FF',
  WEBSITE_CONNECTED:        '#00E676',
  ADMIN_CREATED:            '#FFB020',
  ANALYST_CREATED:          '#9B5CFF',
  PASSWORD_RESET_INITIATED: '#FFB020',
  API_KEY_REGENERATED:      '#FF2F6D',
  PLATFORM_SETTING_CHANGED: '#06b6d4',
  SUPPORT_REQUEST_RESOLVED: '#00E676',
  ACCOUNT_DISABLED:         '#FF3D4F',
  INTEGRATION_DISCONNECTED: '#FF3D4F',
};

const ACTION_FILTER_OPTIONS = ['All', ...Object.keys(ACTION_LABELS)];

function fmt(ts) { if (!ts) return '--'; try { return new Date(ts).toLocaleString(); } catch { return ts; } }

export default function ManagementActivityPage() {
  const [search,      setSearch]      = useState('');
  const [filterAction, setFilterAction] = useState('All');
  const [filterOrg,   setFilterOrg]   = useState('');

  const orgs = useMemo(() => {
    const set = new Set(MOCK_ACTIVITY.map(a => a.org).filter(o => o !== '—'));
    return ['All', ...Array.from(set)];
  }, []);

  const filtered = useMemo(() => {
    let r = MOCK_ACTIVITY;
    if (search.trim()) {
      const q = search.toLowerCase();
      r = r.filter(a =>
        a.actor.toLowerCase().includes(q) ||
        a.action.toLowerCase().includes(q) ||
        (ACTION_LABELS[a.action] || '').toLowerCase().includes(q) ||
        a.target.toLowerCase().includes(q) ||
        a.org.toLowerCase().includes(q)
      );
    }
    if (filterAction !== 'All') r = r.filter(a => a.action === filterAction);
    if (filterOrg    !== 'All' && filterOrg) r = r.filter(a => a.org === filterOrg);
    return r;
  }, [search, filterAction, filterOrg]);

  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(filtered, TABLE_SORT_ACCESSORS);

  return (
    <SuperAdminLayout pageTitle="Management Activity">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Management Activity</h1>
            <p className="sa-page-sub">Audit trail of Super Admin platform-management actions. Sensitive data is never logged here.</p>
          </div>
        </div>

        {/* Filters */}
        <div className="sa-card sa-filters-row">
          <div className="sa-search-wrap" style={{ flex: 1 }}>
            <Search size={14} strokeWidth={2} className="sa-search-icon" />
            <input type="text" className="sa-search-input" placeholder="Search actor, action, target, organization…"
              value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search activity" />
            {search && <button className="sa-clear-search" onClick={() => setSearch('')} aria-label="Clear search"><X size={13} /></button>}
          </div>
          <div className="sa-filter-selects">
            <select className="sa-input sa-select sa-filter-select" value={filterAction} onChange={(e) => setFilterAction(e.target.value)} aria-label="Filter by action">
              {ACTION_FILTER_OPTIONS.map(a => <option key={a} value={a}>{a === 'All' ? 'All Actions' : ACTION_LABELS[a] || a}</option>)}
            </select>
            <select className="sa-input sa-select sa-filter-select" value={filterOrg} onChange={(e) => setFilterOrg(e.target.value)} aria-label="Filter by organization">
              {orgs.map(o => <option key={o}>{o}</option>)}
            </select>
          </div>
        </div>

        {/* Activity table */}
        <div className="sa-card" style={{ padding: 0 }}>
          {filtered.length === 0 ? (
            <div className="sa-empty-state">
              <History size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>No management activity found.</p>
            </div>
          ) : (
            <div className="sa-table-wrap" style={{ borderRadius: 'var(--sa-r-card)' }}>
              <table className="sa-table">
                <thead><tr>
                  <SortableTh label="Time" sortKey="time" sort={tableSort} onSort={toggleTableSort} />
                  <SortableTh label="Super Admin" sortKey="actor" sort={tableSort} onSort={toggleTableSort} />
                  <SortableTh label="Action" sortKey="action" sort={tableSort} onSort={toggleTableSort} />
                  <SortableTh label="Target" sortKey="target" sort={tableSort} onSort={toggleTableSort} />
                  <SortableTh label="Organization" sortKey="org" sort={tableSort} onSort={toggleTableSort} />
                  <SortableTh label="Result" sortKey="result" sort={tableSort} onSort={toggleTableSort} />
                </tr></thead>
                <tbody>
                  {sortedRows.map((a) => {
                    const Icon  = ACTION_ICONS[a.action] || History;
                    const color = ACTION_COLORS[a.action] || 'var(--sa-text-muted)';
                    return (
                      <tr key={a.id}>
                        <td style={{ whiteSpace: 'nowrap', fontSize: 11, color: 'var(--sa-text-muted)' }}>
                          {fmt(a.time)}
                        </td>
                        <td>
                          <span className="sa-mono" style={{ fontSize: 11 }}>{a.actor}</span>
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <div style={{
                              width: 26, height: 26, borderRadius: 7, flexShrink: 0,
                              background: `${color}15`, border: `1px solid ${color}25`,
                              display: 'flex', alignItems: 'center', justifyContent: 'center',
                            }}>
                              <Icon size={13} strokeWidth={1.8} style={{ color }} />
                            </div>
                            <div className="sa-table-primary" style={{ fontSize: 12 }}>
                              {ACTION_LABELS[a.action] || a.action}
                            </div>
                          </div>
                        </td>
                        <td style={{ maxWidth: 200 }}>
                          <div className="sa-table-secondary" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                            {a.target}
                          </div>
                        </td>
                        <td>{a.org !== '—' ? a.org : <span style={{ color: 'var(--sa-text-muted)' }}>—</span>}</td>
                        <td>
                          {a.result === 'SUCCESS'
                            ? <span className="sa-badge green"><CheckCircle size={9} style={{ display: 'inline', marginRight: 3 }} />Success</span>
                            : <span className="sa-badge red">{a.result}</span>
                          }
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="sa-info-banner">
          <History size={14} style={{ color: 'var(--sa-green)', flexShrink: 0 }} />
          <span>This log contains platform-management actions only. Security incident logs and threat events are available in client-specific Security Operations dashboards.</span>
        </div>
      </div>
    </SuperAdminLayout>
  );
}
