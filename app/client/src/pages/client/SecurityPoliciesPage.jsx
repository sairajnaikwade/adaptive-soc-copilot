import React, { useState, useEffect } from 'react';
import ClientLayout from '../../components/client/ClientLayout';
import {
  Sliders,
  ShieldCheck,
  AlertTriangle,
  RefreshCw,
  Save,
  Lock,
  Mail,
  Zap,
  Gauge,
  CheckCircle2,
} from 'lucide-react';
import {
  fetchSecurityPolicies,
  updateSecurityPolicies,
} from '../../services/securityApi';
import { getSessionUser } from '../../services/authApi';

export default function SecurityPoliciesPage() {
  const currentUser = getSessionUser() || { role: 'ANALYST', name: 'User' };
  const isAdmin = currentUser.role === 'ADMIN';

  const [policies, setPolicies] = useState({
    brute_force_threshold: 5,
    velocity_window_sec: 60,
    anomaly_threshold: 0.65,
    trust_penalty_step: 15,
    auto_block_enabled: false,
    auto_block_duration_hrs: 24,
    approval_required: true,
    alert_email_enabled: true,
    alert_email_recipients: [],
  });

  const [recipientInput, setRecipientInput] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState(null);

  async function loadPolicies() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchSecurityPolicies();
      if (res.success && res.policies) {
        setPolicies({
          ...res.policies,
          anomaly_threshold: parseFloat(res.policies.anomaly_threshold) || 0.65,
          alert_email_recipients: res.policies.alert_email_recipients || [],
        });
      }
    } catch (err) {
      setError(err.message || 'Failed to load security policies.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadPolicies();
  }, []);

  function handleAddEmail() {
    const email = recipientInput.trim().toLowerCase();
    if (!email || !email.includes('@')) return;
    if (policies.alert_email_recipients.includes(email)) return;

    setPolicies((prev) => ({
      ...prev,
      alert_email_recipients: [...prev.alert_email_recipients, email],
    }));
    setRecipientInput('');
  }

  function handleRemoveEmail(idx) {
    setPolicies((prev) => ({
      ...prev,
      alert_email_recipients: prev.alert_email_recipients.filter((_, i) => i !== idx),
    }));
  }

  async function handleSave(e) {
    e.preventDefault();
    if (!isAdmin) {
      setError('Only Client Administrators can modify tenant detection and response policies.');
      return;
    }

    setSaving(true);
    setError(null);
    setSuccessMsg(null);

    try {
      const res = await updateSecurityPolicies(policies);
      if (res.success) {
        setSuccessMsg('Security detection and automation policies saved successfully.');
        setPolicies((prev) => ({ ...prev, ...res.policies }));
      } else {
        setError(res.error || 'Failed to update security policies.');
      }
    } catch (err) {
      setError(err.message || 'Error communicating with policy service.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <ClientLayout title="Security Policies">
      <div className="sa-page-container" style={{ padding: '24px 32px', maxWidth: 1000, margin: '0 auto' }}>
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
          <div>
            <h1 style={{ fontSize: '1.45rem', fontWeight: 700, margin: '0 0 6px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 10 }}>
              <Sliders size={26} style={{ color: '#FFB020' }} />
              Security Detection & Governance Policies
            </h1>
            <p style={{ margin: 0, fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)' }}>
              Configure threat burst thresholds, Isolation Forest sensitivity, and automated containment approval rules.
            </p>
          </div>
          <button
            onClick={loadPolicies}
            disabled={loading}
            className="sa-btn sa-btn-outline"
            style={{ display: 'flex', alignItems: 'center', gap: 6 }}
          >
            <RefreshCw size={14} className={loading ? 'sa-spin' : ''} /> Refresh
          </button>
        </div>

        {/* Role Notice */}
        {!isAdmin && (
          <div className="sa-alert sa-alert-info" style={{ marginBottom: 20 }}>
            <Lock size={16} />
            <span>Read-Only Mode: You are logged in as a SOC Analyst. Only Client Administrators can modify security policies.</span>
          </div>
        )}

        {/* Alerts */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 20 }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}
        {successMsg && (
          <div className="sa-alert sa-alert-success" style={{ marginBottom: 20 }}>
            <CheckCircle2 size={16} /> <span>{successMsg}</span>
          </div>
        )}

        <form onSubmit={handleSave}>
          {/* Section 1: Detection Thresholds */}
          <div className="sec-table-card" style={{ padding: 24, marginBottom: 24 }}>
            <h2 style={{ fontSize: '1.1rem', fontWeight: 600, color: '#fff', margin: '0 0 16px 0', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Zap size={18} style={{ color: '#16B8FF' }} /> Threat Engine Detection Thresholds
            </h2>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, color: 'rgba(255,255,255,0.85)', marginBottom: 4 }}>
                  Brute Force Failure Limit
                </label>
                <div style={{ fontSize: '0.74rem', color: 'rgba(255,255,255,0.5)', marginBottom: 8 }}>
                  Consecutive failed logins before triggering a critical threat burst.
                </div>
                <input
                  type="number"
                  min="2"
                  max="50"
                  disabled={!isAdmin || loading}
                  value={policies.brute_force_threshold}
                  onChange={(e) => setPolicies({ ...policies, brute_force_threshold: parseInt(e.target.value, 10) || 5 })}
                  className="sa-input"
                  style={{ width: '100%', fontSize: '0.85rem' }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, color: 'rgba(255,255,255,0.85)', marginBottom: 4 }}>
                  Velocity Burst Window (Seconds)
                </label>
                <div style={{ fontSize: '0.74rem', color: 'rgba(255,255,255,0.5)', marginBottom: 8 }}>
                  Time interval for tracking high-frequency authentication attempts.
                </div>
                <input
                  type="number"
                  min="10"
                  max="600"
                  disabled={!isAdmin || loading}
                  value={policies.velocity_window_sec}
                  onChange={(e) => setPolicies({ ...policies, velocity_window_sec: parseInt(e.target.value, 10) || 60 })}
                  className="sa-input"
                  style={{ width: '100%', fontSize: '0.85rem' }}
                />
              </div>
            </div>
          </div>

          {/* Section 2: AI & Risk Sensitivity */}
          <div className="sec-table-card" style={{ padding: 24, marginBottom: 24 }}>
            <h2 style={{ fontSize: '1.1rem', fontWeight: 600, color: '#fff', margin: '0 0 16px 0', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Gauge size={18} style={{ color: '#00FF88' }} /> AI & Trust Score Sensitivity
            </h2>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 20 }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, color: 'rgba(255,255,255,0.85)', marginBottom: 4 }}>
                  Isolation Forest Anomaly Cutoff: {policies.anomaly_threshold}
                </label>
                <div style={{ fontSize: '0.74rem', color: 'rgba(255,255,255,0.5)', marginBottom: 8 }}>
                  Contamination sensitivity for behavioral outlier classification (0.1 to 0.9).
                </div>
                <input
                  type="range"
                  min="0.1"
                  max="0.95"
                  step="0.05"
                  disabled={!isAdmin || loading}
                  value={policies.anomaly_threshold}
                  onChange={(e) => setPolicies({ ...policies, anomaly_threshold: parseFloat(e.target.value) || 0.65 })}
                  style={{ width: '100%' }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, color: 'rgba(255,255,255,0.85)', marginBottom: 4 }}>
                  Trust Score Penalty per Burst (-{policies.trust_penalty_step} pts)
                </label>
                <div style={{ fontSize: '0.74rem', color: 'rgba(255,255,255,0.5)', marginBottom: 8 }}>
                  Magnitude deducted from entity Trust Score upon high-severity alert.
                </div>
                <input
                  type="number"
                  min="5"
                  max="50"
                  disabled={!isAdmin || loading}
                  value={policies.trust_penalty_step}
                  onChange={(e) => setPolicies({ ...policies, trust_penalty_step: parseInt(e.target.value, 10) || 15 })}
                  className="sa-input"
                  style={{ width: '100%', fontSize: '0.85rem' }}
                />
              </div>
            </div>
          </div>

          {/* Section 3: Containment & Approvals */}
          <div className="sec-table-card" style={{ padding: 24, marginBottom: 24 }}>
            <h2 style={{ fontSize: '1.1rem', fontWeight: 600, color: '#fff', margin: '0 0 16px 0', display: 'flex', alignItems: 'center', gap: 8 }}>
              <ShieldCheck size={18} style={{ color: '#FF3D4F' }} /> Containment & Response Governance
            </h2>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: 10, cursor: isAdmin ? 'pointer' : 'default' }}>
                <input
                  type="checkbox"
                  disabled={!isAdmin || loading}
                  checked={policies.approval_required}
                  onChange={(e) => setPolicies({ ...policies, approval_required: e.target.checked })}
                  style={{ width: 16, height: 16 }}
                />
                <div>
                  <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#fff' }}>
                    Require Client Admin Approval for Containment Actions
                  </div>
                  <div style={{ fontSize: '0.74rem', color: 'rgba(255,255,255,0.5)' }}>
                    When enabled, Analyst block recommendations must be reviewed and authorized by an Admin before ERP sync.
                  </div>
                </div>
              </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: 10, cursor: isAdmin ? 'pointer' : 'default' }}>
                <input
                  type="checkbox"
                  disabled={!isAdmin || loading}
                  checked={policies.alert_email_enabled}
                  onChange={(e) => setPolicies({ ...policies, alert_email_enabled: e.target.checked })}
                  style={{ width: 16, height: 16 }}
                />
                <div>
                  <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#fff' }}>
                    Send Automated Critical Incident Email Alerts (Brevo SMTP)
                  </div>
                  <div style={{ fontSize: '0.74rem', color: 'rgba(255,255,255,0.5)' }}>
                    Instantly dispatch emergency incident summaries to tenant security administrators.
                  </div>
                </div>
              </label>
            </div>
          </div>

          {/* Submit */}
          {isAdmin && (
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 16 }}>
              <button
                type="submit"
                disabled={saving || loading}
                className="sa-btn sa-btn-primary"
                style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '10px 24px', fontSize: '0.88rem' }}
              >
                {saving ? <RefreshCw size={15} className="sa-spin" /> : <Save size={15} />}
                Save Security Policies
              </button>
            </div>
          )}
        </form>
      </div>
    </ClientLayout>
  );
}
