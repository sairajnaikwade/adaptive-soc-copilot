/**
 * SupportRequestsPage.jsx
 * Route: /super-admin/support-requests
 *
 * Manages assistance requests from client admins and analysts.
 * UI-complete with local data structure ready for backend connection.
 * No passwords or secrets are displayed.
 */
import React, { useState, useEffect, useMemo } from 'react';
import {
  AlertCircle, Clock, CheckCircle, Loader,
  Search, X, Eye, Flag, StickyNote, Inbox,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';
import { fetchSupportRequests, updateSupportRequest } from '../../services/superAdminApi';

// Column sort accessors for values that need converting before comparison
const TABLE_SORT_ACCESSORS = {
  priority: (r) => ({ Critical: 4, High: 3, Medium: 2, Low: 1 }[r.priority] || 0),
};

/* ─── Mock data — replace with API call when backend is ready ─── */
const MOCK_REQUESTS = [
  { id: 'sr-1', request: 'Password reset', org: 'Sanjivani College', requestedBy: 'analyst@sanjivani.edu', category: 'Account Access', priority: 'High', status: 'Open', created: '2026-09-30T10:00:00Z', notes: [] },
  { id: 'sr-2', request: 'Website integration issue', org: 'ABC University', requestedBy: 'admin@abc.edu', category: 'Integration', priority: 'Medium', status: 'In Progress', created: '2026-09-30T08:30:00Z', notes: ['Investigating API key mismatch.'] },
  { id: 'sr-3', request: 'Email not received', org: 'XYZ Institute', requestedBy: 'analyst@xyz.edu', category: 'Email', priority: 'Low', status: 'Resolved', created: '2026-09-29T16:00:00Z', notes: ['Whitelist added. Resolved.'] },
  { id: 'sr-4', request: 'Unable to login', org: 'Demo Company', requestedBy: 'admin@demo.com', category: 'Account Access', priority: 'High', status: 'Open', created: '2026-09-30T09:15:00Z', notes: [] },
  { id: 'sr-5', request: 'Website not connecting', org: 'Tech Solutions', requestedBy: 'admin@tech.com', category: 'Integration', priority: 'Medium', status: 'In Progress', created: '2026-09-29T14:00:00Z', notes: [] },
  { id: 'sr-6', request: 'Account locked after OTP failure', org: 'Sanjivani College', requestedBy: 'admin@sanjivani.edu', category: 'Account Access', priority: 'High', status: 'Open', created: '2026-09-30T11:00:00Z', notes: [] },
];

const PRIORITY_COLORS = { High: 'red', Medium: 'amber', Low: 'green' };
const STATUS_COLORS   = { Open: 'red', 'In Progress': 'cyan', Resolved: 'green' };
const CATEGORIES = ['All', 'Account Access', 'Integration', 'Email', 'Other'];
const PRIORITIES  = ['All', 'High', 'Medium', 'Low'];
const STATUSES    = ['All', 'Open', 'In Progress', 'Resolved'];

function fmt(ts) {
  if (!ts) return '--';
  try { return new Date(ts).toLocaleString(); } catch { return ts; }
}

function SummaryCard({ icon: Icon, label, value, color }) {
  return (
    <div className="sa-metric-card" style={{ '--card-accent': color }}>
      <div className="sa-metric-icon" style={{ background: `${color}18`, border: `1px solid ${color}30` }}>
        <Icon size={20} strokeWidth={1.6} style={{ color }} />
      </div>
      <div className="sa-metric-body">
        <div className="sa-metric-label">{label}</div>
        <div className="sa-metric-value" style={{ color }}>{value}</div>
      </div>
    </div>
  );
}

function RequestDrawer({ req, onClose, onUpdateStatus, onUpdatePriority, onAddNote }) {
  const [noteText, setNoteText] = useState('');
  const [localStatus,   setLocalStatus]   = useState(req.status);
  const [localPriority, setLocalPriority] = useState(req.priority);

  function submitNote(e) {
    e.preventDefault();
    if (!noteText.trim()) return;
    onAddNote(req.id, noteText.trim());
    setNoteText('');
  }

  return (
    <div className="sa-drawer-overlay" role="dialog" aria-modal="true" aria-label="Request detail" onClick={onClose}>
      <div className="sa-drawer" onClick={(e) => e.stopPropagation()}>
        <div className="sa-drawer-header">
          <div>
            <h2 className="sa-drawer-title">{req.request}</h2>
            <p className="sa-drawer-sub">{req.org} &middot; {req.requestedBy}</p>
          </div>
          <button className="sa-icon-btn" onClick={onClose} aria-label="Close drawer"><X size={16} /></button>
        </div>

        <div className="sa-drawer-body">
          <div className="sa-drawer-meta-row">
            <div className="sa-drawer-meta-item">
              <span className="sa-drawer-meta-label">Category</span>
              <span className="sa-badge gray">{req.category}</span>
            </div>
            <div className="sa-drawer-meta-item">
              <span className="sa-drawer-meta-label">Created</span>
              <span className="sa-drawer-meta-val">{fmt(req.created)}</span>
            </div>
          </div>

          <div className="sa-drawer-controls">
            <div className="sa-field">
              <label className="sa-label">Status</label>
              <select className="sa-input sa-select" value={localStatus}
                onChange={(e) => { setLocalStatus(e.target.value); onUpdateStatus(req.id, e.target.value); }}
                aria-label="Change status">
                {STATUSES.filter(s => s !== 'All').map(s => <option key={s}>{s}</option>)}
              </select>
            </div>
            <div className="sa-field">
              <label className="sa-label">Priority</label>
              <select className="sa-input sa-select" value={localPriority}
                onChange={(e) => { setLocalPriority(e.target.value); onUpdatePriority(req.id, e.target.value); }}
                aria-label="Change priority">
                {PRIORITIES.filter(p => p !== 'All').map(p => <option key={p}>{p}</option>)}
              </select>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, marginBottom: 18 }}>
            <span className={`sa-badge ${STATUS_COLORS[localStatus] || 'gray'}`}>{localStatus}</span>
            <span className={`sa-badge ${PRIORITY_COLORS[localPriority] || 'gray'}`}>{localPriority} Priority</span>
          </div>

          <div className="sa-drawer-section">
            <h3 className="sa-drawer-section-title">Internal Notes</h3>
            {req.notes.length === 0
              ? <p style={{ color: 'var(--sa-text-muted)', fontSize: 12 }}>No notes yet.</p>
              : req.notes.map((n, i) => (
                  <div key={i} className="sa-note-item">
                    <StickyNote size={12} style={{ color: 'var(--sa-amber)', flexShrink: 0, marginTop: 2 }} />
                    <span>{n}</span>
                  </div>
                ))
            }
          </div>

          <form onSubmit={submitNote} className="sa-drawer-note-form">
            <textarea className="sa-textarea" placeholder="Add an internal note…" value={noteText}
              onChange={(e) => setNoteText(e.target.value)} rows={3} aria-label="Internal note" />
            <button type="submit" className="sa-btn sa-btn-outline sa-btn-sm" disabled={!noteText.trim()}>
              <StickyNote size={13} /> Add Note
            </button>
          </form>

          <div className="sa-drawer-actions">
            {localStatus !== 'Resolved' && (
              <button className="sa-btn sa-btn-primary sa-btn-sm"
                onClick={() => { setLocalStatus('Resolved'); onUpdateStatus(req.id, 'Resolved'); }}>
                <CheckCircle size={13} /> Resolve Request
              </button>
            )}
            {localStatus === 'Open' && (
              <button className="sa-btn sa-btn-outline sa-btn-sm"
                onClick={() => { setLocalStatus('In Progress'); onUpdateStatus(req.id, 'In Progress'); }}>
                <Loader size={13} /> Mark In Progress
              </button>
            )}
            <button className="sa-btn sa-btn-ghost sa-btn-sm" onClick={onClose}>Close</button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function SupportRequestsPage() {
  const [requests,    setRequests]    = useState([]);
  const [loading,     setLoading]     = useState(true);
  const [search,      setSearch]      = useState('');
  const [filterCat,   setFilterCat]   = useState('All');
  const [filterPri,   setFilterPri]   = useState('All');
  const [filterStat,  setFilterStat]  = useState('All');
  const [selected,    setSelected]    = useState(null);

  async function loadData() {
    setLoading(true);
    try {
      const res = await fetchSupportRequests();
      if (res.success && res.requests) {
        setRequests(res.requests.length > 0 ? res.requests : MOCK_REQUESTS);
      } else {
        setRequests(MOCK_REQUESTS);
      }
    } catch {
      setRequests(MOCK_REQUESTS);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, []);

  const open       = requests.filter(r => r.status === 'Open').length;
  const inProgress = requests.filter(r => r.status === 'In Progress').length;
  const highPri    = requests.filter(r => r.priority === 'High' || r.priority === 'Critical').length;
  const resolved   = requests.filter(r => r.status === 'Resolved' || r.status === 'Closed').length;

  const filtered = useMemo(() => {
    let r = requests;
    if (search.trim()) {
      const q = search.toLowerCase();
      r = r.filter(x => x.request.toLowerCase().includes(q) || x.org.toLowerCase().includes(q) || x.requestedBy.toLowerCase().includes(q) || x.category.toLowerCase().includes(q));
    }
    if (filterCat  !== 'All') r = r.filter(x => x.category === filterCat);
    if (filterPri  !== 'All') r = r.filter(x => x.priority === filterPri);
    if (filterStat !== 'All') r = r.filter(x => x.status   === filterStat);
    return r;
  }, [requests, search, filterCat, filterPri, filterStat]);

  async function updateStatus(id, status) {
    setRequests(prev => prev.map(r => r.id === id ? { ...r, status } : r));
    if (selected?.id === id) setSelected(p => ({ ...p, status }));
    try { await updateSupportRequest(id, { status }); } catch (e) { console.error(e); }
  }

  async function updatePriority(id, priority) {
    setRequests(prev => prev.map(r => r.id === id ? { ...r, priority } : r));
    if (selected?.id === id) setSelected(p => ({ ...p, priority }));
    try { await updateSupportRequest(id, { priority }); } catch (e) { console.error(e); }
  }

  async function addNote(id, note) {
    setRequests(prev => prev.map(r => r.id === id ? { ...r, notes: [...r.notes, note] } : r));
    if (selected?.id === id) setSelected(p => ({ ...p, notes: [...p.notes, note] }));
    try { await updateSupportRequest(id, { note }); } catch (e) { console.error(e); }
  }

  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(filtered, TABLE_SORT_ACCESSORS);

  return (
    <SuperAdminLayout pageTitle="Support Requests">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Support Requests</h1>
            <p className="sa-page-sub">Manage assistance requests from client admins and analysts.</p>
          </div>
        </div>

        <div className="sa-metrics-grid">
          <SummaryCard icon={AlertCircle} label="Open Requests" value={open}       color="#FF3D4F" />
          <SummaryCard icon={Loader}      label="In Progress"   value={inProgress}  color="#06b6d4" />
          <SummaryCard icon={Flag}        label="High Priority" value={highPri}     color="#FFB020" />
          <SummaryCard icon={CheckCircle} label="Resolved"      value={resolved}    color="#00E676" />
        </div>

        <div className="sa-card sa-filters-row">
          <div className="sa-search-wrap" style={{ flex: 1 }}>
            <Search size={14} strokeWidth={2} className="sa-search-icon" />
            <input type="text" className="sa-search-input" placeholder="Search requests, organization, email…"
              value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search support requests" />
            {search && <button className="sa-clear-search" onClick={() => setSearch('')} aria-label="Clear search"><X size={13} /></button>}
          </div>
          <div className="sa-filter-selects">
            <select className="sa-input sa-select sa-filter-select" value={filterCat}  onChange={(e) => setFilterCat(e.target.value)}  aria-label="Filter by category">{CATEGORIES.map(c => <option key={c}>{c}</option>)}</select>
            <select className="sa-input sa-select sa-filter-select" value={filterPri}  onChange={(e) => setFilterPri(e.target.value)}  aria-label="Filter by priority">{PRIORITIES.map(p => <option key={p}>{p}</option>)}</select>
            <select className="sa-input sa-select sa-filter-select" value={filterStat} onChange={(e) => setFilterStat(e.target.value)} aria-label="Filter by status">{STATUSES.map(s => <option key={s}>{s}</option>)}</select>
          </div>
        </div>

        <div className="sa-card" style={{ padding: 0 }}>
          {filtered.length === 0 ? (
            <div className="sa-empty-state">
              <Inbox size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>No matching support requests.</p>
            </div>
          ) : (
            <div className="sa-table-wrap" style={{ borderRadius: 'var(--sa-r-card)' }}>
              <table className="sa-table">
                <thead><tr>
                  <SortableTh label="Request" sortKey="request" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Organization" sortKey="org" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Requested By" sortKey="requestedBy" sort={tableSort} onSort={toggleTableSort} />
                  <SortableTh label="Category" sortKey="category" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Priority" sortKey="priority" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Status" sortKey="status" sort={tableSort} onSort={toggleTableSort} /><SortableTh label="Created" sortKey="created" sort={tableSort} onSort={toggleTableSort} /><th>Actions</th>
                </tr></thead>
                <tbody>
                  {sortedRows.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <div className="sa-table-primary">{r.request}</div>
                        {r.notes.length > 0 && <div className="sa-table-secondary">{r.notes.length} note{r.notes.length > 1 ? 's' : ''}</div>}
                      </td>
                      <td>{r.org}</td>
                      <td><span className="sa-mono" style={{ fontSize: 11 }}>{r.requestedBy}</span></td>
                      <td><span className="sa-badge gray">{r.category}</span></td>
                      <td><span className={`sa-badge ${PRIORITY_COLORS[r.priority] || 'gray'}`}>{r.priority}</span></td>
                      <td><span className={`sa-badge ${STATUS_COLORS[r.status] || 'gray'}`}>{r.status}</span></td>
                      <td style={{ whiteSpace: 'nowrap', fontSize: 11, color: 'var(--sa-text-muted)' }}>{fmt(r.created)}</td>
                      <td>
                        <button className="sa-table-icon-btn" onClick={() => setSelected(r)} title="View details" aria-label="View request details">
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

      {selected && (
        <RequestDrawer req={selected} onClose={() => setSelected(null)}
          onUpdateStatus={updateStatus} onUpdatePriority={updatePriority} onAddNote={addNote} />
      )}
    </SuperAdminLayout>
  );
}
