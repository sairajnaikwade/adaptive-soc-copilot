/**
 * ClientsPage.jsx
 * Route: /super-admin/clients
 *
 * All client organizations table.
 */
import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Building2, PlusCircle } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { fetchClients } from '../../services/superAdminApi';

export default function ClientsPage() {
  const [clients, setClients] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const { ok, status, data } = await fetchClients();
        if (cancelled) return;
        if (ok && data.success) {
          setClients(data.clients || []);
        } else {
          if (status === 401) {
            setError(data.error || 'Session expired. Please sign in again.');
          } else if (status === 403) {
            setError(data.error || 'Access denied. Insufficient permissions.');
          } else {
            setError(data.error || 'Unable to load client organizations.');
          }
        }
      } catch {
        if (!cancelled) setError('Network error. Please try again.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => { cancelled = true; };
  }, []);

  return (
    <SuperAdminLayout pageTitle="Client Organizations">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Client Organizations</h1>
            <p className="sa-page-sub">Manage organizations connected to SOC CoPilot.</p>
          </div>
          <Link to="/super-admin/clients/new" className="sa-btn sa-btn-primary">
            <PlusCircle size={14} strokeWidth={2} />
            Add Client
          </Link>
        </div>

        <div className="sa-card">
          {loading && <div className="sa-loading-row">Loading client organizations…</div>}
          {error && (
            <div className="sa-error-row" style={{ padding: '24px 16px', textAlign: 'center' }}>
              <p style={{ margin: 0, color: '#ff6b7a', fontWeight: 500 }}>{error}</p>
              {error.includes('Session expired') || error.includes('sign in') ? (
                <a
                  href="/super-admin/login"
                  className="sa-btn sa-btn-primary"
                  style={{ marginTop: 12, display: 'inline-flex' }}
                >
                  Sign In Again
                </a>
              ) : (
                <button
                  type="button"
                  className="sa-btn sa-btn-primary"
                  onClick={() => window.location.reload()}
                  style={{ marginTop: 12 }}
                >
                  Try Again
                </button>
              )}
            </div>
          )}
          {!loading && !error && clients.length === 0 && (
            <div className="sa-empty-state">
              <Building2 size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>No client organizations registered yet.</p>
              <Link to="/super-admin/clients/new" className="sa-btn sa-btn-primary" style={{ marginTop: 12 }}>
                <PlusCircle size={13} strokeWidth={2} /> Add First Client
              </Link>
            </div>
          )}
          {!loading && !error && clients.length > 0 && (
            <div className="sa-table-wrap">
              <table className="sa-table">
                <thead>
                  <tr>
                    <th>Organization</th>
                    <th>Status</th>
                    <th>Websites</th>
                    <th>Users</th>
                    <th>Created</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {clients.map((c) => (
                    <tr key={c.id}>
                      <td>
                        <div className="sa-table-primary">{c.name}</div>
                        <div className="sa-table-secondary">{c.email}</div>
                      </td>
                      <td>
                        <span className={`sa-badge ${c.status === 'ACTIVE' ? 'green' : 'gray'}`}>{c.status}</span>
                      </td>
                      <td>{c.websiteCount ?? 0}</td>
                      <td>{(c.adminCount ?? 0) + (c.analystCount ?? 0)}</td>
                      <td>{c.createdAt ? new Date(c.createdAt).toLocaleDateString() : '--'}</td>
                      <td>
                        <Link to={`/super-admin/clients/${c.id}`} className="sa-text-link">Manage</Link>
                      </td>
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
