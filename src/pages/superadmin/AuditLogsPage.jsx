/**
 * AuditLogsPage.jsx
 * Route: /super-admin/audit-logs
 *
 * Displays platform-wide audit log entries.
 * Prepared for the existing audit_logs database table.
 *
 * IMPORTANT: Does NOT display passwords, OTPs, JWTs, or credentials.
 */
import React, { useEffect, useState } from 'react';
import { ScrollText, Search, Filter } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { fetchAuditLogs } from '../../services/superAdminApi';

function formatTimestamp(ts) {
  if (!ts) return '--';
  try { return new Date(ts).toLocaleString(); } catch { return ts; }
}

function resultBadge(result) {
  if (!result) return <span className="sa-badge gray">--</span>;
  const lower = String(result).toLowerCase();
  if (lower.includes('success') || lower === 'ok') return <span className="sa-badge green">{result}</span>;
  if (lower.includes('fail') || lower.includes('error') || lower.includes('denied'))
    return <span className="sa-badge red">{result}</span>;
  return <span className="sa-badge gray">{result}</span>;
}

export default function AuditLogsPage() {
  const [logs, setLogs]     = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]   = useState(null);
  const [search, setSearch] = useState('');

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true); setError(null);
      try {
        const { ok, data } = await fetchAuditLogs();
        if (cancelled) return;
        if (ok && data.success) setLogs(data.logs);
        else setError(data.error || 'Unable to load audit logs.');
      } catch {
        if (!cancelled) setError('Network error. Please try again.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => { cancelled = true; };
  }, []);

  const filtered = search.trim()
    ? logs.filter((l) =>
        [l.actorEmail, l.action, l.resource, l.role].some(
          (v) => v && String(v).toLowerCase().includes(search.toLowerCase())
        )
      )
    : logs;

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
              type="text"
              className="sa-search-input"
              placeholder="Search by actor, action, resource, or role…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search audit logs"
            />
          </div>
        </div>

        <div className="sa-card">
          {loading && <div className="sa-loading-row">Loading audit logs…</div>}
          {error   && <div className="sa-error-row">{error}</div>}
          {!loading && !error && filtered.length === 0 && (
            <div className="sa-empty-state">
              <ScrollText size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>{search ? 'No matching audit log entries.' : 'No recent platform activity.'}</p>
            </div>
          )}
          {!loading && !error && filtered.length > 0 && (
            <div className="sa-table-wrap">
              <table className="sa-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Role</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((log, i) => (
                    <tr key={log.id || i}>
                      <td className="sa-mono" style={{ whiteSpace: 'nowrap' }}>{formatTimestamp(log.createdAt)}</td>
                      <td>
                        <div className="sa-table-primary">{log.actorEmail || '--'}</div>
                        <div className="sa-table-secondary">{log.actorName || ''}</div>
                      </td>
                      <td>
                        {log.role
                          ? <span className="sa-badge gray">{log.role.replace('_', ' ')}</span>
                          : '--'}
                      </td>
                      <td className="sa-mono">{log.action || '--'}</td>
                      <td>{log.resource || '--'}</td>
                      <td>{resultBadge(log.result)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </SuperAdminLayout>
  );
}
