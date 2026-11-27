/**
 * AccountAccessPage.jsx
 * Route: /super-admin/account-access
 *
 * Helps Super Admin manage account access for Admins and Analysts.
 * SECURITY: Passwords are NEVER displayed. Only email/role/status shown.
 */
import React, { useState, useMemo } from 'react';
import {
  UserCog, Users, UserX, UserCheck, Search, X, Eye,
  Lock, KeyRound, Mail, RefreshCw, ShieldOff, Shield,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';

const TABLE_SORT_ACCESSORS = {};

const MOCK_ACCOUNTS = [
  { id: 'u-1', name: 'Ravi Kumar',   email: 'admin@sanjivani.edu', org: 'Sanjivani College', role: 'ADMIN',   status: 'Active',   lastLogin: '2026-09-30T08:00:00Z', createdAt: '2026-01-15T00:00:00Z', locked: false },
  { id: 'u-2', name: 'Priya Sharma', email: 'analyst@sanjivani.edu', org: 'Sanjivani College', role: 'ANALYST', status: 'Active', lastLogin: '2026-09-29T14:30:00Z', createdAt: '2026-02-01T00:00:00Z', locked: false },
  { id: 'u-3', name: 'Amit Patel',   email: 'admin@abc.edu', org: 'ABC University', role: 'ADMIN',   status: 'Active',   lastLogin: '2026-09-28T10:00:00Z', createdAt: '2026-01-20T00:00:00Z', locked: false },
  { id: 'u-4', name: 'Sunita Rao',   email: 'analyst@xyz.edu', org: 'XYZ Institute', role: 'ANALYST', status: 'Disabled', lastLogin: '2026-09-01T08:00:00Z', createdAt: '2026-03-10T00:00:00Z', locked: false },
  { id: 'u-5', name: 'Kiran Mehta',  email: 'admin@demo.com', org: 'Demo Company',  role: 'ADMIN',   status: 'Active',   lastLogin: '2026-09-25T16:00:00Z', createdAt: '2026-04-05T00:00:00Z', locked: true  },
  { id: 'u-6', name: 'Deepa Singh',  email: 'analyst@tech.com', org: 'Tech Solutions', role: 'ANALYST', status: 'Active', lastLogin: '2026-09-30T07:00:00Z', createdAt: '2026-05-12T00:00:00Z', locked: false },
];

const ROLES    = ['All', 'ADMIN', 'ANALYST'];
const STATUSES = ['All', 'Active', 'Disabled'];

function fmt(ts) { if (!ts) return 'Never'; try { return new Date(ts).toLocaleString(); } catch { return ts; } }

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

function AccountDrawer({ acc, onClose, onAction }) {
  const [confirm, setConfirm] = useState(null);

  function runAction(action, message) {
    setConfirm({ action, message });
  }

  function doConfirm() {
    onAction(acc.id, confirm.action);
    setConfirm(null);
  }

  return (
    <>
      <div className="sa-drawer-overlay" role="dialog" aria-modal="true" aria-label="Account detail" onClick={onClose}>
        <div className="sa-drawer" onClick={(e) => e.stopPropagation()}>
          <div className="sa-drawer-header">
            <div>
              <h2 className="sa-drawer-title">{acc.name}</h2>
              <p className="sa-drawer-sub">{acc.org} &middot; <span className="sa-badge gray" style={{ fontSize: 9 }}>{acc.role}</span></p>
            </div>
            <button className="sa-icon-btn" onClick={onClose} aria-label="Close drawer"><X size={16} /></button>
          </div>

          <div className="sa-drawer-body">
            {/* Details */}
            <div className="sa-drawer-detail-grid">
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Email</span><span className="sa-mono" style={{ fontSize: 12 }}>{acc.email}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Organization</span><span>{acc.org}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Role</span><span className={`sa-badge ${acc.role === 'ADMIN' ? 'amber' : 'violet'}`}>{acc.role}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Account Status</span><span className={`sa-badge ${acc.status === 'Active' ? 'green' : 'red'}`}>{acc.status}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Account Locked</span><span className={`sa-badge ${acc.locked ? 'red' : 'green'}`}>{acc.locked ? 'Locked' : 'Unlocked'}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Last Login</span><span style={{ fontSize: 12 }}>{fmt(acc.lastLogin)}</span></div>
              <div className="sa-drawer-detail-item"><span className="sa-drawer-meta-label">Created At</span><span style={{ fontSize: 12 }}>{fmt(acc.createdAt)}</span></div>
              <div className="sa-drawer-detail-item">
                <span className="sa-drawer-meta-label">Password</span>
                <span className="sa-security-note"><Lock size={11} /> Never displayed for security</span>
              </div>
            </div>

            {/* Actions */}
            <div className="sa-drawer-section" style={{ marginTop: 20 }}>
              <h3 className="sa-drawer-section-title">Account Actions</h3>
              <div className="sa-drawer-action-grid">
                <button className="sa-action-tile" onClick={() => runAction('force-reset', `Force password reset for ${acc.name}?`)} aria-label="Force password reset">
                  <KeyRound size={16} style={{ color: 'var(--sa-amber)' }} />
                  <span>Force Password Reset</span>
                </button>
                {acc.locked && (
                  <button className="sa-action-tile" onClick={() => runAction('unlock', `Unlock account for ${acc.name}?`)} aria-label="Unlock account">
                    <Lock size={16} style={{ color: 'var(--sa-green)' }} />
                    <span>Unlock Account</span>
                  </button>
                )}
                <button className="sa-action-tile" onClick={() => runAction('resend-email', `Resend account email to ${acc.email}?`)} aria-label="Resend account email">
                  <Mail size={16} style={{ color: 'var(--sa-blue)' }} />
                  <span>Resend Account Email</span>
                </button>
                {acc.status === 'Active' ? (
                  <button className="sa-action-tile sa-action-tile--danger" onClick={() => runAction('disable', `Disable account for ${acc.name}? They will not be able to log in.`)} aria-label="Disable account">
                    <ShieldOff size={16} />
                    <span>Disable Account</span>
                  </button>
                ) : (
                  <button className="sa-action-tile" onClick={() => runAction('enable', `Enable account for ${acc.name}?`)} aria-label="Enable account">
                    <Shield size={16} style={{ color: 'var(--sa-green)' }} />
                    <span>Enable Account</span>
                  </button>
                )}
              </div>
            </div>

            <div className="sa-drawer-actions" style={{ marginTop: 8 }}>
              <button className="sa-btn sa-btn-ghost sa-btn-sm" onClick={onClose}>Close</button>
            </div>
          </div>
        </div>
      </div>
      {confirm && (
        <ConfirmDialog message={confirm.message} onConfirm={doConfirm} onCancel={() => setConfirm(null)} />
      )}
    </>
  );
}

export default function AccountAccessPage() {
  const [accounts, setAccounts] = useState(MOCK_ACCOUNTS);
  const [search,   setSearch]   = useState('');
  const [filterRole,   setFilterRole]   = useState('All');
  const [filterStatus, setFilterStatus] = useState('All');
  const [selected, setSelected] = useState(null);
  const [toast,    setToast]    = useState(null);

  function showToast(msg) {
    setToast(msg);
    setTimeout(() => setToast(null), 3000);
  }

  function handleAction(id, action) {
    setAccounts(prev => prev.map(a => {
      if (a.id !== id) return a;
      switch (action) {
        case 'disable':      return { ...a, status: 'Disabled' };
        case 'enable':       return { ...a, status: 'Active' };
        case 'unlock':       return { ...a, locked: false };
        case 'force-reset':  showToast('Password reset email sent.'); return a;
        case 'resend-email': showToast('Account email resent.'); return a;
        default: return a;
      }
    }));
    setSelected(prev => {
      if (!prev || prev.id !== id) return prev;
      switch (action) {
        case 'disable': return { ...prev, status: 'Disabled' };
        case 'enable':  return { ...prev, status: 'Active' };
        case 'unlock':  return { ...prev, locked: false };
        default: return prev;
      }
    });
    if (action === 'disable') showToast('Account disabled.');
    if (action === 'enable')  showToast('Account enabled.');
    if (action === 'unlock')  showToast('Account unlocked.');
  }

  const filtered = useMemo(() => {
    let r = accounts;
    if (search.trim()) {
      const q = search.toLowerCase();
      r = r.filter(a => a.name.toLowerCase().includes(q) || a.email.toLowerCase().includes(q) || a.org.toLowerCase().includes(q) || a.role.toLowerCase().includes(q));
    }
    if (filterRole   !== 'All') r = r.filter(a => a.role === filterRole);
    if (filterStatus !== 'All') r = r.filter(a => a.status === filterStatus);
    return r;
  }, [accounts, search, filterRole, filterStatus]);

  const totalActive   = accounts.filter(a => a.status === 'Active').length;
  const totalDisabled = accounts.filter(a => a.status === 'Disabled').length;
  const totalLocked   = accounts.filter(a => a.locked).length;
  const totalAdmins   = accounts.filter(a => a.role === 'ADMIN').length;

  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(filtered, TABLE_SORT_ACCESSORS);

  return (
    <SuperAdminLayout pageTitle="Account &amp; Access">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Account &amp; Access</h1>
            <p className="sa-page-sub">Help administrators and analysts manage account access.</p>
          </div>
        </div>

        <div className="sa-metrics-grid">
          <div className="sa-metric-card" style={{ '--card-accent': '#00E676' }}>
            <div className="sa-metric-icon" style={{ background: '#00E67618', border: '1px solid #00E67630' }}><UserCheck size={20} strokeWidth={1.6} style={{ color: '#00E676' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Active Accounts</div><div className="sa-metric-value" style={{ color: '#00E676' }}>{totalActive}</div></div>
          </div>
          <div className="sa-metric-card" style={{ '--card-accent': '#FF3D4F' }}>
            <div className="sa-metric-icon" style={{ background: '#FF3D4F18', border: '1px solid #FF3D4F30' }}><UserX size={20} strokeWidth={1.6} style={{ color: '#FF3D4F' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Disabled Accounts</div><div className="sa-metric-value" style={{ color: '#FF3D4F' }}>{totalDisabled}</div></div>
          </div>
          <div className="sa-metric-card" style={{ '--card-accent': '#FFB020' }}>
            <div className="sa-metric-icon" style={{ background: '#FFB02018', border: '1px solid #FFB02030' }}><Lock size={20} strokeWidth={1.6} style={{ color: '#FFB020' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Locked Accounts</div><div className="sa-metric-value" style={{ color: '#FFB020' }}>{totalLocked}</div></div>
          </div>
          <div className="sa-metric-card" style={{ '--card-accent': '#9B5CFF' }}>
            <div className="sa-metric-icon" style={{ background: '#9B5CFF18', border: '1px solid #9B5CFF30' }}><UserCog size={20} strokeWidth={1.6} style={{ color: '#9B5CFF' }} /></div>
            <div className="sa-metric-body"><div className="sa-metric-label">Client Admins</div><div className="sa-metric-value" style={{ color: '#9B5CFF' }}>{totalAdmins}</div></div>
          </div>
        </div>

        {/* Search & filters */}
        <div className="sa-card sa-filters-row">
          <div className="sa-search-wrap" style={{ flex: 1 }}>
            <Search size={14} strokeWidth={2} className="sa-search-icon" />
            <input type="text" className="sa-search-input" placeholder="Search by name, email, organization, role…"
              value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search accounts" />
            {search && <button className="sa-clear-search" onClick={() => setSearch('')} aria-label="Clear search"><X size={13} /></button>}
          </div>
          <div className="sa-filter-selects">
            <select className="sa-input sa-select sa-filter-select" value={filterRole}   onChange={(e) => setFilterRole(e.target.value)}   aria-label="Filter by role">{ROLES.map(r => <option key={r}>{r}</option>)}</select>
            <select className="sa-input sa-select sa-filter-select" value={filterStatus} onChange={(e) => setFilterStatus(e.target.value)} aria-label="Filter by status">{STATUSES.map(s => <option key={s}>{s}</option>)}</select>
          </div>
        </div>

        <div className="sa-card" style={{ padding: 0 }}>
          {filtered.length === 0 ? (
            <div className="sa-empty-state">
              <Users size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>No matching accounts found.</p>
            </div>
          ) : (
            <div className="sa-table-wrap" style={{ borderRadius: 'var(--sa-r-card)' }}>
              <table className="sa-table">
                <thead><tr>
                  <SortableTh label="Name" sortKey="name" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Email" sortKey="email" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Organization" sortKey="org" sort={tableSort} onSort={toggleTableSort} />
                  <SortableTh label="Role" sortKey="role" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Status" sortKey="status" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Last Login" sortKey="lastLogin" sort={tableSort} onSort={toggleTableSort} /><th>Actions</th>
                </tr></thead>
                <tbody>
                  {sortedRows.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <div className="sa-table-primary">{a.name}</div>
                        {a.locked && <div className="sa-table-secondary" style={{ color: 'var(--sa-amber)' }}>⚠ Account locked</div>}
                      </td>
                      <td><span className="sa-mono" style={{ fontSize: 11 }}>{a.email}</span></td>
                      <td>{a.org}</td>
                      <td><span className={`sa-badge ${a.role === 'ADMIN' ? 'amber' : 'violet'}`}>{a.role}</span></td>
                      <td><span className={`sa-badge ${a.status === 'Active' ? 'green' : 'red'}`}>{a.status}</span></td>
                      <td style={{ fontSize: 11, color: 'var(--sa-text-muted)', whiteSpace: 'nowrap' }}>{fmt(a.lastLogin)}</td>
                      <td>
                        <button className="sa-table-icon-btn" onClick={() => setSelected(a)} title="View account" aria-label="View account details">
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

      {selected && <AccountDrawer acc={selected} onClose={() => setSelected(null)} onAction={handleAction} />}
      {toast && <div className="sa-toast">{toast}</div>}
    </SuperAdminLayout>
  );
}
