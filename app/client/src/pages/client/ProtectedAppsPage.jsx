import React, { useState, useEffect } from 'react';
import {
  Layers,
  Globe,
  Radio,
  Clock,
  Shield,
  Activity,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import { fetchProtectedWebsites } from '../../services/securityApi';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';

const APP_SORT_ACCESSORS = {
  name: (w) => w.name || w.website_name,
};

function formatRelativeTime(dateStr) {
  if (!dateStr) return 'Never';
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return 'Never';
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);

  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

export default function ProtectedAppsPage() {
  const [websites, setWebsites] = useState([]);
  const [loading, setLoading] = useState(true);
  const { sorted: sortedWebsites, sort, toggleSort } = useSortableData(websites, APP_SORT_ACCESSORS);

  async function loadWebsites() {
    setLoading(true);
    try {
      const { ok, data } = await fetchProtectedWebsites();
      if (ok && data.success) {
        setWebsites(data.websites || []);
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadWebsites();
  }, []);

  return (
    <ClientLayout pageTitle="Protected Applications" onRefresh={loadWebsites} loading={loading}>
      <div className="client-page">
        <div className="sec-table-card">
          <div className="sec-table-header-bar">
            <div className="sec-table-title-wrap">
              <h2 className="sec-table-title">Monitored Web Applications & APIs</h2>
              <span className="sec-badge-count">{websites.length} apps</span>
            </div>
          </div>

        <div className="sec-table-wrap">
          <table className="sec-table">
            <thead>
              <tr>
                <SortableTh label="App ID" sortKey="website_id" sort={sort} onSort={toggleSort} />
                <SortableTh label="Application Name" sortKey="name" sort={sort} onSort={toggleSort} />
                <SortableTh label="Target URL" sortKey="website_url" sort={sort} onSort={toggleSort} />
                <SortableTh label="Environment" sortKey="environment" sort={sort} onSort={toggleSort} />
                <SortableTh label="Integration Status" sortKey="integration_status" sort={sort} onSort={toggleSort} />
                <SortableTh label="Last Ingested Event" sortKey="last_event_at" sort={sort} onSort={toggleSort} />
                <SortableTh label="Total Events" sortKey="event_count" sort={sort} onSort={toggleSort} />
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
                    <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
                    <div>Loading protected applications...</div>
                  </td>
                </tr>
              ) : websites.length === 0 ? (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', padding: '48px 20px', color: 'var(--sa-text-sub)' }}>
                      <Layers size={32} style={{ color: 'var(--sa-text-muted)', marginBottom: 8 }} />
                      <div style={{ fontWeight: 600, fontSize: '0.95rem', color: 'var(--sa-text)' }}>
                        No Registered Applications Found
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 4 }}>
                        Contact your Super Administrator to register web applications under your organization.
                      </div>
                    </td>
                  </tr>
                ) : (
                  sortedWebsites.map((w) => (
                    <tr key={w.id}>
                      <td>
                        <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: 'var(--sa-green-bright)' }}>
                          {w.website_id}
                        </span>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600, color: 'var(--sa-text)' }}>
                          {w.name || w.website_name}
                        </div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)' }}>
                          {w.website_type || 'Web Application'}
                        </div>
                      </td>
                      <td>
                        <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.78rem', color: 'var(--sa-text-sub)' }}>
                          {w.website_url}
                        </span>
                      </td>
                      <td>
                        <span className="sa-badge sa-badge-default" style={{ fontSize: '0.7rem' }}>
                          {w.environment || 'Production'}
                        </span>
                      </td>
                      <td>
                        <span className={`sa-badge ${
                          w.integration_status === 'CONNECTED' ? 'sa-badge-active' :
                          w.integration_status === 'REVOKED' ? 'sa-badge-revoked' : 'sa-badge-pending'
                        }`}>
                          {w.integration_status}
                        </span>
                      </td>
                      <td>
                        <div style={{ color: 'var(--sa-text)', fontSize: '0.82rem' }}>
                          {formatRelativeTime(w.last_event_at)}
                        </div>
                      </td>
                      <td>
                        <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: 'var(--sa-text)' }}>
                          {w.event_count || 0}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </ClientLayout>
  );
}
