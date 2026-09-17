/**
 * WebsitesPage.jsx
 * Route: /super-admin/websites
 */
import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Globe, PlusCircle } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { fetchWebsites } from '../../services/superAdminApi';

export default function WebsitesPage() {
  const [websites, setWebsites] = useState([]);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true); setError(null);
      try {
        const { ok, data } = await fetchWebsites();
        if (cancelled) return;
        if (ok && data.success) setWebsites(data.websites);
        else setError(data.error || 'Unable to load websites.');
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
    <SuperAdminLayout pageTitle="Websites">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Platform Websites</h1>
            <p className="sa-page-sub">All websites registered on the SOC CoPilot platform.</p>
          </div>
          <Link to="/super-admin/websites/new" className="sa-btn sa-btn-primary">
            <PlusCircle size={14} strokeWidth={2} /> Register Website
          </Link>
        </div>

        <div className="sa-card">
          {loading && <div className="sa-loading-row">Loading websites…</div>}
          {error   && <div className="sa-error-row">{error}</div>}
          {!loading && !error && websites.length === 0 && (
            <div className="sa-empty-state">
              <Globe size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>No websites registered yet.</p>
              <Link to="/super-admin/websites/new" className="sa-btn sa-btn-primary" style={{ marginTop: 12 }}>
                <PlusCircle size={13} strokeWidth={2} /> Register First Website
              </Link>
            </div>
          )}
          {!loading && !error && websites.length > 0 && (
            <div className="sa-table-wrap">
              <table className="sa-table">
                <thead>
                  <tr>
                    <th>Website</th>
                    <th>Client</th>
                    <th>Status</th>
                    <th>Last Activity</th>
                    <th>Threat Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {websites.map((w) => (
                    <tr key={w.id}>
                      <td>
                        <div className="sa-table-primary">{w.name}</div>
                        <div className="sa-table-secondary sa-mono">{w.url}</div>
                      </td>
                      <td>{w.clientName || '--'}</td>
                      <td><span className={`sa-badge ${w.status === 'ACTIVE' ? 'green' : 'gray'}`}>{w.status}</span></td>
                      <td>{w.lastActivity ? new Date(w.lastActivity).toLocaleString() : '--'}</td>
                      <td><span className="sa-badge gray">{w.threatStatus || '--'}</span></td>
                      <td><Link to={`/super-admin/websites/${w.id}`} className="sa-text-link">Manage</Link></td>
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
