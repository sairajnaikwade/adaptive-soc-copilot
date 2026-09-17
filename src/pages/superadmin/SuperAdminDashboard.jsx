/**
 * SuperAdminDashboard.jsx
 * Route: /super-admin  (index)
 *
 * Platform overview — metric cards, security summary,
 * client list, website list, recent activity, and quick actions.
 * All values start at 0 / empty until real APIs are connected.
 */
import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Building2,
  Globe,
  UserCog,
  UserCheck,
  ShieldAlert,
  AlertTriangle,
  Bell,
  Activity,
  PlusCircle,
  ArrowRight,
  Clock,
  TrendingUp,
  Server,
  Wifi,
  ChevronRight,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { fetchDashboardMetrics, fetchClients, fetchWebsites } from '../../services/superAdminApi';

// ---------------------------------------------------------------------------
// Metric Card
// ---------------------------------------------------------------------------
function MetricCard({ icon: Icon, label, value, sub, accentColor = '#3b82f6' }) {
  return (
    <div className="sa-metric-card" style={{ '--card-accent': accentColor }}>
      <div className="sa-metric-icon" style={{ background: `${accentColor}14`, border: `1px solid ${accentColor}28` }}>
        <Icon size={18} strokeWidth={1.8} style={{ color: accentColor }} />
      </div>
      <div className="sa-metric-body">
        <span className="sa-metric-label">{label}</span>
        <span className="sa-metric-value" style={{ color: accentColor }}>{value}</span>
        {sub && <span className="sa-metric-sub">{sub}</span>}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Section header
// ---------------------------------------------------------------------------
function SectionHeader({ title, sub, action }) {
  return (
    <div className="sa-section-header">
      <div>
        <h2 className="sa-section-title">{title}</h2>
        {sub && <p className="sa-section-sub">{sub}</p>}
      </div>
      {action}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Empty state
// ---------------------------------------------------------------------------
function EmptyState({ icon: Icon, message }) {
  return (
    <div className="sa-empty-state">
      <Icon size={28} strokeWidth={1.2} className="sa-empty-icon" />
      <p>{message}</p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Dashboard page
// ---------------------------------------------------------------------------
export default function SuperAdminDashboard() {
  const [metrics, setMetrics] = useState(null);
  const [clients, setClients] = useState([]);
  const [websites, setWebsites] = useState([]);
  const [loadingMetrics, setLoadingMetrics] = useState(true);

  useEffect(() => {
    let cancelled = false;

    async function load() {
      setLoadingMetrics(true);
      try {
        const [mRes, cRes, wRes] = await Promise.all([
          fetchDashboardMetrics(),
          fetchClients(),
          fetchWebsites(),
        ]);
        if (cancelled) return;
        if (mRes.ok && mRes.data.success) setMetrics(mRes.data.metrics);
        if (cRes.ok && cRes.data.success)  setClients(cRes.data.clients);
        if (wRes.ok && wRes.data.success)  setWebsites(wRes.data.websites);
      } catch {
        // Silently handle — stubs won't throw, real APIs might
      } finally {
        if (!cancelled) setLoadingMetrics(false);
      }
    }

    load();
    return () => { cancelled = true; };
  }, []);

  const m = metrics || {
    totalClients: 0, totalWebsites: 0, totalAdmins: 0, totalAnalysts: 0,
    activeThreats: 0, criticalIncidents: 0, flaggedAlerts: 0, platformTrust: '--',
  };

  return (
    <SuperAdminLayout pageTitle="Platform Overview">
      <div className="sa-page">

        {/* ---- Page heading ---- */}
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Platform Overview</h1>
            <p className="sa-page-sub">Monitor and manage the SOC CoPilot security platform.</p>
          </div>
          <div className="sa-page-heading-actions">
            <Link to="/super-admin/clients/new" className="sa-btn sa-btn-primary">
              <PlusCircle size={14} strokeWidth={2} />
              Add Client
            </Link>
          </div>
        </div>

        {/* ---- Primary metric cards ---- */}
        <div className="sa-metrics-grid">
          <MetricCard
            icon={Building2}
            label="Total Clients"
            value={loadingMetrics ? '…' : m.totalClients}
            sub="Client organizations"
            accentColor="#3b82f6"
          />
          <MetricCard
            icon={Globe}
            label="Total Websites"
            value={loadingMetrics ? '…' : m.totalWebsites}
            sub="Registered & monitored"
            accentColor="#06b6d4"
          />
          <MetricCard
            icon={UserCog}
            label="Total Admins"
            value={loadingMetrics ? '…' : m.totalAdmins}
            sub="Client administrators"
            accentColor="#8b5cf6"
          />
          <MetricCard
            icon={UserCheck}
            label="Total Analysts"
            value={loadingMetrics ? '…' : m.totalAnalysts}
            sub="Security analysts"
            accentColor="#22c55e"
          />
        </div>

        {/* ---- Security overview + Quick actions row ---- */}
        <div className="sa-two-col-grid">

          {/* Security overview */}
          <div className="sa-card">
            <SectionHeader title="Platform Security Overview" />
            <div className="sa-security-grid">
              <div className="sa-security-stat">
                <ShieldAlert size={16} strokeWidth={1.8} style={{ color: '#ef4444' }} />
                <span className="sa-security-label">Active Threats</span>
                <span className="sa-security-value" style={{ color: '#ef4444' }}>
                  {loadingMetrics ? '…' : m.activeThreats}
                </span>
              </div>
              <div className="sa-security-stat">
                <AlertTriangle size={16} strokeWidth={1.8} style={{ color: '#f59e0b' }} />
                <span className="sa-security-label">Critical Incidents</span>
                <span className="sa-security-value" style={{ color: '#f59e0b' }}>
                  {loadingMetrics ? '…' : m.criticalIncidents}
                </span>
              </div>
              <div className="sa-security-stat">
                <Bell size={16} strokeWidth={1.8} style={{ color: '#3b82f6' }} />
                <span className="sa-security-label">Flagged Alerts</span>
                <span className="sa-security-value" style={{ color: '#3b82f6' }}>
                  {loadingMetrics ? '…' : m.flaggedAlerts}
                </span>
              </div>
              <div className="sa-security-stat">
                <Activity size={16} strokeWidth={1.8} style={{ color: '#22c55e' }} />
                <span className="sa-security-label">Platform Trust</span>
                <span className="sa-security-value" style={{ color: '#22c55e' }}>
                  {loadingMetrics ? '…' : m.platformTrust}
                </span>
              </div>
            </div>
            <div className="sa-card-footer-link">
              <Link to="/super-admin/security" className="sa-text-link">
                View Security Overview <ChevronRight size={12} strokeWidth={2} />
              </Link>
            </div>
          </div>

          {/* Quick actions */}
          <div className="sa-card">
            <SectionHeader title="Quick Actions" />
            <div className="sa-quick-actions">
              <Link to="/super-admin/clients/new" className="sa-quick-action-btn">
                <Building2 size={16} strokeWidth={1.8} style={{ color: '#3b82f6' }} />
                <div>
                  <div className="sa-qa-label">Add Client</div>
                  <div className="sa-qa-sub">Register a new organization</div>
                </div>
                <ArrowRight size={14} strokeWidth={1.8} className="sa-qa-arrow" />
              </Link>
              <Link to="/super-admin/websites/new" className="sa-quick-action-btn">
                <Globe size={16} strokeWidth={1.8} style={{ color: '#06b6d4' }} />
                <div>
                  <div className="sa-qa-label">Register Website</div>
                  <div className="sa-qa-sub">Add a website for monitoring</div>
                </div>
                <ArrowRight size={14} strokeWidth={1.8} className="sa-qa-arrow" />
              </Link>
              <Link to="/super-admin/users/new" className="sa-quick-action-btn">
                <UserCog size={16} strokeWidth={1.8} style={{ color: '#8b5cf6' }} />
                <div>
                  <div className="sa-qa-label">Create Admin</div>
                  <div className="sa-qa-sub">Add a client administrator</div>
                </div>
                <ArrowRight size={14} strokeWidth={1.8} className="sa-qa-arrow" />
              </Link>
              <Link to="/super-admin/users/new" className="sa-quick-action-btn">
                <UserCheck size={16} strokeWidth={1.8} style={{ color: '#22c55e' }} />
                <div>
                  <div className="sa-qa-label">Create Analyst</div>
                  <div className="sa-qa-sub">Add a security analyst</div>
                </div>
                <ArrowRight size={14} strokeWidth={1.8} className="sa-qa-arrow" />
              </Link>
            </div>
          </div>
        </div>

        {/* ---- Client organizations table ---- */}
        <div className="sa-card">
          <SectionHeader
            title="Client Organizations"
            sub="Organizations connected to the SOC CoPilot platform."
            action={
              <Link to="/super-admin/clients/new" className="sa-btn sa-btn-outline">
                <PlusCircle size={13} strokeWidth={2} />
                Add Client
              </Link>
            }
          />
          {clients.length === 0 ? (
            <EmptyState icon={Building2} message="No client organizations registered yet." />
          ) : (
            <div className="sa-table-wrap">
              <table className="sa-table">
                <thead>
                  <tr>
                    <th>Client</th>
                    <th>Websites</th>
                    <th>Admins</th>
                    <th>Analysts</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {clients.map((c) => (
                    <tr key={c.id}>
                      <td>{c.name}</td>
                      <td>{c.websiteCount ?? 0}</td>
                      <td>{c.adminCount ?? 0}</td>
                      <td>{c.analystCount ?? 0}</td>
                      <td><span className={`sa-badge ${c.status === 'ACTIVE' ? 'green' : 'gray'}`}>{c.status}</span></td>
                      <td>{c.createdAt ? new Date(c.createdAt).toLocaleDateString() : '--'}</td>
                      <td>
                        <Link to={`/super-admin/clients/${c.id}`} className="sa-text-link">View</Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="sa-card-footer-link">
            <Link to="/super-admin/clients" className="sa-text-link">
              View all clients <ChevronRight size={12} strokeWidth={2} />
            </Link>
          </div>
        </div>

        {/* ---- Websites + Recent Activity row ---- */}
        <div className="sa-two-col-grid">

          {/* Website overview */}
          <div className="sa-card">
            <SectionHeader
              title="Platform Websites"
              action={
                <Link to="/super-admin/websites/new" className="sa-btn sa-btn-outline">
                  <PlusCircle size={13} strokeWidth={2} />
                  Register
                </Link>
              }
            />
            {websites.length === 0 ? (
              <EmptyState icon={Globe} message="No websites registered yet." />
            ) : (
              <div className="sa-table-wrap">
                <table className="sa-table">
                  <thead>
                    <tr>
                      <th>Website</th>
                      <th>Client</th>
                      <th>Status</th>
                      <th>Threat</th>
                    </tr>
                  </thead>
                  <tbody>
                    {websites.map((w) => (
                      <tr key={w.id}>
                        <td>{w.name}</td>
                        <td>{w.clientName || '--'}</td>
                        <td><span className={`sa-badge ${w.status === 'ACTIVE' ? 'green' : 'gray'}`}>{w.status}</span></td>
                        <td><span className="sa-badge gray">{w.threatStatus || '--'}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="sa-card-footer-link">
              <Link to="/super-admin/websites" className="sa-text-link">
                View all websites <ChevronRight size={12} strokeWidth={2} />
              </Link>
            </div>
          </div>

          {/* Recent activity */}
          <div className="sa-card">
            <SectionHeader title="Recent Platform Activity" />
            <EmptyState icon={Clock} message="No recent platform activity." />
            <div className="sa-card-footer-link">
              <Link to="/super-admin/audit-logs" className="sa-text-link">
                View audit logs <ChevronRight size={12} strokeWidth={2} />
              </Link>
            </div>
          </div>
        </div>

      </div>
    </SuperAdminLayout>
  );
}
