/**
 * SecurityOverviewPage.jsx
 * Route: /super-admin/security
 */
import React, { useEffect, useState } from 'react';
import { ShieldAlert, AlertTriangle, Bell, Activity, Eye } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { fetchSecurityOverview } from '../../services/superAdminApi';

function StatCard({ icon: Icon, label, value, color, description }) {
  return (
    <div className="sa-security-card" style={{ '--sec-accent': color }}>
      <div className="sa-security-card-icon" style={{ background: `${color}14`, border: `1px solid ${color}28` }}>
        <Icon size={22} strokeWidth={1.6} style={{ color }} />
      </div>
      <div className="sa-security-card-value" style={{ color }}>{value}</div>
      <div className="sa-security-card-label">{label}</div>
      {description && <div className="sa-security-card-desc">{description}</div>}
    </div>
  );
}

export default function SecurityOverviewPage() {
  const [overview, setOverview] = useState(null);
  const [loading, setLoading]   = useState(true);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const { ok, data } = await fetchSecurityOverview();
        if (cancelled) return;
        if (ok && data.success) setOverview(data.overview);
      } catch {}
      finally { if (!cancelled) setLoading(false); }
    }
    load();
    return () => { cancelled = true; };
  }, []);

  const o = overview || { activeThreats: 0, criticalIncidents: 0, flaggedAlerts: 0, platformStatus: '--' };

  return (
    <SuperAdminLayout pageTitle="Security Overview">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Platform Security Overview</h1>
            <p className="sa-page-sub">Real-time platform-wide threat and incident status.</p>
          </div>
        </div>

        {/* Stat cards */}
        <div className="sa-security-stats-grid">
          <StatCard icon={ShieldAlert} label="Active Threats"     value={loading ? '…' : o.activeThreats}     color="#ef4444" description="Threats detected across all monitored websites" />
          <StatCard icon={AlertTriangle} label="Critical Incidents" value={loading ? '…' : o.criticalIncidents} color="#f59e0b" description="High-severity incidents requiring immediate action" />
          <StatCard icon={Bell}        label="Flagged Alerts"     value={loading ? '…' : o.flaggedAlerts}     color="#3b82f6" description="Alerts awaiting review or acknowledgment" />
          <StatCard icon={Activity}    label="Platform Trust"     value={loading ? '…' : o.platformStatus}    color="#22c55e" description="Overall platform health and trust score" />
        </div>

        {/* Sections (prepared for future data) */}
        <div className="sa-two-col-grid">
          <div className="sa-card">
            <div className="sa-section-header">
              <div>
                <h2 className="sa-section-title">Threat Intelligence</h2>
                <p className="sa-section-sub">Active threats across all client websites.</p>
              </div>
            </div>
            <div className="sa-empty-state">
              <ShieldAlert size={28} strokeWidth={1.2} className="sa-empty-icon" style={{ color: '#ef444460' }} />
              <p>No active threats detected.</p>
            </div>
          </div>

          <div className="sa-card">
            <div className="sa-section-header">
              <div>
                <h2 className="sa-section-title">Critical Incidents</h2>
                <p className="sa-section-sub">High-severity incidents requiring attention.</p>
              </div>
            </div>
            <div className="sa-empty-state">
              <AlertTriangle size={28} strokeWidth={1.2} className="sa-empty-icon" style={{ color: '#f59e0b60' }} />
              <p>No critical incidents at this time.</p>
            </div>
          </div>
        </div>

        <div className="sa-card">
          <div className="sa-section-header">
            <div>
              <h2 className="sa-section-title">Flagged Alerts</h2>
              <p className="sa-section-sub">Security alerts flagged for review across all clients.</p>
            </div>
          </div>
          <div className="sa-empty-state">
            <Eye size={28} strokeWidth={1.2} className="sa-empty-icon" style={{ color: '#3b82f660' }} />
            <p>No flagged alerts. Platform security looks clean.</p>
          </div>
        </div>

        <div className="sa-card">
          <div className="sa-section-header">
            <div>
              <h2 className="sa-section-title">Platform Security Status</h2>
              <p className="sa-section-sub">Overall health indicators for the SOC CoPilot platform.</p>
            </div>
          </div>
          <div className="sa-empty-state">
            <Activity size={28} strokeWidth={1.2} className="sa-empty-icon" style={{ color: '#22c55e60' }} />
            <p>Platform security status data will appear here once clients and websites are connected.</p>
          </div>
        </div>
      </div>
    </SuperAdminLayout>
  );
}
