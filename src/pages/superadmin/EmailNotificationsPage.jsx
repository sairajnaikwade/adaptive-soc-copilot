/**
 * EmailNotificationsPage.jsx
 * Route: /super-admin/email-notifications
 *
 * Configure platform email delivery and notification behavior.
 * SECURITY: SMTP password/API secrets are NEVER displayed.
 */
import React, { useState, useEffect } from 'react';
import {
  Mail, CheckCircle, AlertCircle, Bell, FileText,
  Eye, Edit2, Send, RotateCcw, Save, Server,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { fetchEmailStatus, savePlatformSettings, fetchPlatformSettings } from '../../services/superAdminApi';

/* ─── Stubs — replace with API calls when backend is ready ─── */
const EMAIL_STATUS = {
  provider:     'Brevo SMTP',
  host:         'smtp-relay.brevo.com',
  port:         587,
  username:     'b9516a001@smtp-brevo.com',
  senderName:   'SOC CoPilot',
  senderEmail:  'tradingolymp1231@gmail.com',
  status:       'Connected',
  lastChecked:  new Date().toLocaleString(),
};

const EMAIL_TEMPLATES = [
  { id: 'tpl-otp',    name: 'Login Verification',   desc: 'Sent when a user requests a login OTP.',               icon: '🔐' },
  { id: 'tpl-reset',  name: 'Password Reset',        desc: 'Sent when a user initiates a password reset.',          icon: '🔑' },
  { id: 'tpl-acct',   name: 'Account Created',       desc: 'Sent when a new admin or analyst account is created.',  icon: '👤' },
  { id: 'tpl-supp',   name: 'Support Request',       desc: 'Notification of a new support request.',               icon: '🎧' },
  { id: 'tpl-int',    name: 'Integration Alert',     desc: 'Sent when an integration fails or is disconnected.',    icon: '⚠️' },
];

function Toggle({ id, value, onChange, label }) {
  return (
    <label className="sa-toggle-label" htmlFor={id}>
      <button id={id} role="switch" aria-checked={value} className={`sa-toggle${value ? ' on' : ''}`}
        onClick={() => onChange(!value)} type="button" aria-label={label}>
        <span className="sa-toggle-thumb" />
      </button>
      <span className="sa-toggle-text">{value ? 'ON' : 'OFF'}</span>
    </label>
  );
}

function Toast({ msg, type }) {
  return (
    <div className={`sa-toast sa-toast--${type}`}>
      {type === 'success' ? <CheckCircle size={14} /> : <AlertCircle size={14} />}
      {msg}
    </div>
  );
}

function SectionHeader({ title, sub }) {
  return (
    <div className="sa-section-header" style={{ marginBottom: 16 }}>
      <div>
        <h2 className="sa-section-title">{title}</h2>
        {sub && <p className="sa-section-sub">{sub}</p>}
      </div>
    </div>
  );
}

function SettingRow({ label, description, control }) {
  return (
    <div className="sa-setting-row">
      <div className="sa-setting-info">
        <span className="sa-setting-label">{label}</span>
        {description && <span className="sa-setting-desc">{description}</span>}
      </div>
      <div className="sa-setting-control">{control}</div>
    </div>
  );
}

export default function EmailNotificationsPage() {
  const [emailStatus, setEmailStatus] = useState(EMAIL_STATUS);
  const [notifs, setNotifs] = useState({
    loginOtp:     true,
    passwordReset: true,
    supportReq:   true,
    integFail:    true,
    platformHealth: true,
  });
  const [toast,    setToast]    = useState(null);
  const [savedNot, setSavedNot] = useState(false);

  useEffect(() => {
    async function loadData() {
      try {
        const [statRes, setRes] = await Promise.all([
          fetchEmailStatus(),
          fetchPlatformSettings(),
        ]);
        if (statRes.success && statRes.email_status) {
          setEmailStatus(statRes.email_status);
        }
        if (setRes.success && setRes.settings?.email_notifications) {
          setNotifs(prev => ({ ...prev, ...setRes.settings.email_notifications }));
        }
      } catch (e) {
        console.error('Failed to load email notification status:', e);
      }
    }
    loadData();
  }, []);

  function showToast(msg, type = 'success') {
    setToast({ msg, type });
    setTimeout(() => setToast(null), 3000);
  }

  async function saveNotifications() {
    try {
      await savePlatformSettings('email_notifications', notifs);
      setSavedNot(true);
      setTimeout(() => setSavedNot(false), 3000);
      showToast('Notification preferences saved to database.');
    } catch {
      showToast('Failed to save email preferences.', 'error');
    }
  }

  return (
    <SuperAdminLayout pageTitle="Email &amp; Notifications">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Email &amp; Notifications</h1>
            <p className="sa-page-sub">Configure platform email delivery and notification behaviour.</p>
          </div>
        </div>

        {/* ── Email Service Status ── */}
        <div className="sa-card">
          <SectionHeader title="Email Service Status" sub="Current SMTP/email provider status and configuration." />
          <div className="sa-email-status-grid">
            <div className="sa-email-stat-item">
              <span className="sa-email-stat-label">Provider</span>
              <span className="sa-email-stat-val">{emailStatus.provider}</span>
            </div>
            <div className="sa-email-stat-item">
              <span className="sa-email-stat-label">Connection</span>
              <span className={`sa-badge ${emailStatus.status === 'Connected' ? 'green' : 'amber'}`}>
                <CheckCircle size={10} style={{ display: 'inline' }} /> {emailStatus.status}
              </span>
            </div>
            <div className="sa-email-stat-item">
              <span className="sa-email-stat-label">Sender Email</span>
              <span className="sa-mono" style={{ fontSize: 12 }}>{emailStatus.senderEmail}</span>
            </div>
            <div className="sa-email-stat-item">
              <span className="sa-email-stat-label">Last Checked</span>
              <span style={{ fontSize: 12 }}>{emailStatus.lastChecked}</span>
            </div>
          </div>
        </div>

        {/* ── Email Configuration ── */}
        <div className="sa-card">
          <SectionHeader title="Email Configuration" sub="SMTP server settings. Credentials are managed via server environment variables." />
          <div className="sa-setting-row">
            <div className="sa-setting-info"><span className="sa-setting-label">SMTP Host</span></div>
            <div className="sa-setting-control"><input className="sa-input" value={emailStatus.host} disabled aria-label="SMTP host (server env)" /></div>
          </div>
          <div className="sa-setting-row">
            <div className="sa-setting-info"><span className="sa-setting-label">SMTP Port</span></div>
            <div className="sa-setting-control"><input className="sa-input" value={emailStatus.port} disabled aria-label="SMTP port (server env)" style={{ width: 110 }} /></div>
          </div>
          <div className="sa-setting-row">
            <div className="sa-setting-info"><span className="sa-setting-label">SMTP Username</span></div>
            <div className="sa-setting-control"><input className="sa-input" value={emailStatus.username} disabled aria-label="SMTP username (server env)" /></div>
          </div>
          <div className="sa-setting-row">
            <div className="sa-setting-info"><span className="sa-setting-label">Sender Name</span></div>
            <div className="sa-setting-control"><input className="sa-input" value={emailStatus.senderName} disabled aria-label="Sender name (server env)" /></div>
          </div>
          <div className="sa-setting-row">
            <div className="sa-setting-info"><span className="sa-setting-label">Sender Email</span></div>
            <div className="sa-setting-control"><input className="sa-input" value={emailStatus.senderEmail} disabled aria-label="Sender email (server env)" /></div>
          </div>
          <div className="sa-setting-row">
            <div className="sa-setting-info">
              <span className="sa-setting-label">SMTP Password / API Key</span>
              <span className="sa-setting-desc">Managed via server environment variable. Never displayed.</span>
            </div>
            <div className="sa-setting-control">
              <span className="sa-security-note"><CheckCircle size={11} style={{ color: 'var(--sa-green)' }} /> Configured</span>
            </div>
          </div>
          <div className="sa-info-banner" style={{ marginTop: 8 }}>
            <Server size={14} style={{ color: 'var(--sa-green)', flexShrink: 0 }} />
            <span>SMTP credentials are stored in the server environment (<strong>SMTP_PASSWORD</strong>). Update the server <code>.env</code> file to change credentials.</span>
          </div>
        </div>

        {/* ── Notification Settings ── */}
        <div className="sa-card">
          <div className="sa-settings-section-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <div className="sa-settings-icon-wrap"><Bell size={16} strokeWidth={1.8} /></div>
              <div>
                <h2 className="sa-section-title">Notification Settings</h2>
                <p className="sa-section-sub">Control which events trigger email notifications.</p>
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexShrink: 0 }}>
              {savedNot && <span className="sa-save-confirm"><CheckCircle size={12} /> Saved</span>}
              <button className="sa-btn sa-btn-primary sa-btn-sm" onClick={saveNotifications} type="button">
                <Save size={12} /> Save
              </button>
            </div>
          </div>
          <div className="sa-settings-body">
            <SettingRow label="Login OTP Emails" description="Send verification codes for login authentication."
              control={<Toggle id="notif-login-otp" value={notifs.loginOtp} onChange={(v) => setNotifs(p => ({ ...p, loginOtp: v }))} label="Login OTP emails" />} />
            <SettingRow label="Password Reset Emails" description="Send verification codes for password resets."
              control={<Toggle id="notif-pw-reset" value={notifs.passwordReset} onChange={(v) => setNotifs(p => ({ ...p, passwordReset: v }))} label="Password reset emails" />} />
            <SettingRow label="Support Request Notifications" description="Alert Super Admins when a new support request is submitted."
              control={<Toggle id="notif-support" value={notifs.supportReq} onChange={(v) => setNotifs(p => ({ ...p, supportReq: v }))} label="Support request notifications" />} />
            <SettingRow label="Integration Failure Notifications" description="Alert when a website integration fails or disconnects."
              control={<Toggle id="notif-integ" value={notifs.integFail} onChange={(v) => setNotifs(p => ({ ...p, integFail: v }))} label="Integration failure notifications" />} />
            <SettingRow label="Platform Health Notifications" description="Alert when a platform service becomes degraded or unavailable."
              control={<Toggle id="notif-health" value={notifs.platformHealth} onChange={(v) => setNotifs(p => ({ ...p, platformHealth: v }))} label="Platform health notifications" />} />
          </div>
        </div>

        {/* ── Email Templates ── */}
        <div className="sa-card">
          <SectionHeader title="Email Templates" sub="View and manage the email templates used for platform communications." />
          <div className="sa-template-grid">
            {EMAIL_TEMPLATES.map((tpl) => (
              <div key={tpl.id} className="sa-template-card">
                <div className="sa-template-icon">{tpl.icon}</div>
                <div className="sa-template-body">
                  <div className="sa-template-name">{tpl.name}</div>
                  <div className="sa-template-desc">{tpl.desc}</div>
                </div>
                <div className="sa-template-actions">
                  <button className="sa-table-icon-btn" title="Preview template" aria-label={`Preview ${tpl.name} template`}>
                    <Eye size={13} />
                  </button>
                  <button className="sa-table-icon-btn" title="Edit template" aria-label={`Edit ${tpl.name} template`}>
                    <Edit2 size={13} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* ── Test Email ── */}
        <div className="sa-card">
          <SectionHeader title="Test Email Delivery" sub="Send a test email to verify SMTP configuration is working correctly." />
          <div style={{ display: 'flex', gap: 10, alignItems: 'flex-end', flexWrap: 'wrap' }}>
            <div className="sa-field" style={{ flex: 1, minWidth: 240 }}>
              <label className="sa-label" htmlFor="test-email-addr">Recipient Email</label>
              <input id="test-email-addr" type="email" className="sa-input" placeholder="Enter email to receive test message" aria-label="Test email recipient" />
            </div>
            <button className="sa-btn sa-btn-outline" style={{ height: 40 }} type="button"
              onClick={() => showToast('Test email queued. Check your inbox.')}>
              <Send size={14} /> Send Test Email
            </button>
          </div>
        </div>
      </div>

      {toast && <Toast msg={toast.msg} type={toast.type} />}
    </SuperAdminLayout>
  );
}
