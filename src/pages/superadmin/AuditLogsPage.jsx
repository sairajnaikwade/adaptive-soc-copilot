/**
 * AuditLogsPage.jsx
 * Route: /super-admin/audit-logs
 *
 * Displays platform-wide audit log entries.
 * Search, sorting and paging run on the server so they cover every entry, not just one page.
 *
 * IMPORTANT: Does NOT display passwords, OTPs, JWTs, or credentials.
 */
import React, { useEffect, useRef, useState } from 'react';
import { ScrollText, Search } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { toggleSortState } from '../../hooks/useSortableData';
import { fetchAuditLogs } from '../../services/superAdminApi';

const PAGE_SIZE = 50;

function formatTimestamp(ts) {
  if (!ts) return '--';
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString();
}

/** Short, non-sensitive summary of an entry's metadata (same priority as the server's `details` sort). */
function summarizeDetails(metadata) {
  if (!metadata || typeof metadata !== 'object') return '--';
  const parts = [metadata.website_id, metadata.name || metadata.website_name, metadata.email].filter(Boolean);
  return parts.length ? parts.join(' · ') : '--';
}

export default function AuditLogsPage() {
  const [logs, setLogs] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [sort, setSort] = useState({ key: 'created_at', dir: 'desc' });
  const searchTimer = useRef(null);

  // Debounce typing; a new search starts again from the first page
  useEffect(() => {
    clearTimeout(searchTimer.current);
    searchTimer.current = setTimeout(() => {
      setDebouncedSearch(search);
      setPage(1);
    }, 350);
    return () => clearTimeout(searchTimer.current);
  }, [search]);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true); setError(null);
      try {
        const { ok, data } = await fetchAuditLogs({
          page,
          limit: PAGE_SIZE,
          sortBy: sort.key,
          order: sort.dir,
          search: debouncedSearch,
        });
        if (cancelled) return;
        if (ok && data.success) {
          setLogs(data.logs || []);
          setTotal(data.total || 0);
        } else {
          setError(data.error || 'Unable to load audit logs.');
        }
      } catch {
        if (!cancelled) setError('Network error. Please try again.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => { cancelled = true; };
  }, [page, sort, debouncedSearch]);

  function handleSort(key) {
    setSort((prev) => toggleSortState(prev, key));
    setPage(1);
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <SuperAdminLayout pageTitle="Audit Logs">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Audit Logs</h1>
            <p className="sa-page-sub">
              Platform-wide activity records.
              Sensitive information is never displayed here.
            </p>
          </div>
        </div>

        {/* Search bar */}
        <div className="sa-card sa-search-bar-card">
          <div className="sa-search-wrap">
            <Search size={14} strokeWidth={2} className="sa-search-icon" />
            <input
              type="search"
              className="sa-search-input"
              placeholder="Search by action, actor name or email, or IP address…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search audit logs"
            />
          </div>
        </div>

        <div className="sa-card">
          {loading && logs.length === 0 && <div className="sa-loading-row">Loading audit logs…</div>}
          {error && <div className="sa-error-row">{error}</div>}
          {!loading && !error && logs.length === 0 && (
            <div className="sa-empty-state">
              <ScrollText size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>{debouncedSearch ? 'No matching audit log entries.' : 'No recent platform activity.'}</p>
            </div>
          )}
          {!error && logs.length > 0 && (
            <>
              <div className="sa-table-wrap" aria-busy={loading}>
                <table className="sa-table">
                  <thead>
                    <tr>
                      <SortableTh label="Timestamp" sortKey="created_at" sort={sort} onSort={handleSort} />
                      <SortableTh label="Actor" sortKey="user_name" sort={sort} onSort={handleSort} />
                      <SortableTh label="Role" sortKey="user_role" sort={sort} onSort={handleSort} />
                      <SortableTh label="Action" sortKey="event_type" sort={sort} onSort={handleSort} />
                      <SortableTh label="Details" sortKey="details" sort={sort} onSort={handleSort} />
                      <SortableTh label="IP Address" sortKey="ip_address" sort={sort} onSort={handleSort} />
                    </tr>
                  </thead>
                  <tbody>
                    {logs.map((log) => (
                      <tr key={log.id}>
                        <td className="sa-mono" style={{ whiteSpace: 'nowrap' }}>{formatTimestamp(log.created_at)}</td>
                        <td>
                          <div className="sa-table-primary">{log.user_name || 'System / integration'}</div>
                          <div className="sa-table-secondary">{log.user_email || ''}</div>
                        </td>
                        <td>
                          {log.user_role
                            ? <span className="sa-badge gray">{log.user_role.replace('_', ' ')}</span>
                            : '--'}
                        </td>
                        <td className="sa-mono">{log.event_type || '--'}</td>
                        <td>{summarizeDetails(log.metadata)}</td>
                        <td className="sa-mono">{log.ip_address || '--'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="sa-pager">
                <span className="sa-pager-info">
                  {total.toLocaleString()} entries · page {page} of {totalPages}
                </span>
                <div className="sa-pager-btns">
                  <button
                    type="button"
                    className="sa-btn sa-btn-subtle sa-btn-sm"
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    disabled={page <= 1 || loading}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="sa-btn sa-btn-subtle sa-btn-sm"
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    disabled={page >= totalPages || loading}
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </SuperAdminLayout>
  );
}
