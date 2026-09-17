/**
 * SettingsPage.jsx
 * Route: /super-admin/settings
 *
 * Platform settings UI foundation.
 * Phase 1: UI structure only — does not write to environment variables or server config.
 */
import React from 'react';
import { Settings, Shield, Bell, Globe } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';

function SettingsSection({ icon: Icon, title, sub, children }) {
  return (
    <div className="sa-card sa-settings-section">
      <div className="sa-settings-section-header">
        <Icon size={16} strokeWidth={1.8} className="sa-settings-icon" />
        <div>
          <h2 className="sa-section-title">{title}</h2>
          {sub && <p className="sa-section-sub">{sub}</p>}
        </div>
      </div>
      <div className="sa-settings-body">{children}</div>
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

export default function SettingsPage() {
  return (
    <SuperAdminLayout pageTitle="Settings">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Platform Settings</h1>
            <p className="sa-page-sub">
              Configure SOC CoPilot platform behaviour.
              Server-level settings are managed through environment variables.
            </p>
          </div>
        </div>

        {/* Platform Settings */}
        <SettingsSection
          icon={Globe}
          title="Platform Settings"
          sub="General platform configuration and defaults."
        >
          <SettingRow
            label="Platform Name"
            description="Display name for this SOC CoPilot deployment."
            control={
              <input
                className="sa-input"
                defaultValue="SOC CoPilot"
                disabled
                aria-label="Platform name (read-only in Phase 1)"
                title="Editable in a future phase"
              />
            }
          />
          <SettingRow
            label="Platform Region"
            description="Deployment region for audit and compliance purposes."
            control={
              <input
                className="sa-input"
                placeholder="--"
                disabled
                aria-label="Platform region (coming soon)"
              />
            }
          />
          <SettingRow
            label="Max OTP Attempts"
            description="Maximum failed OTP attempts before lockout. Configured via server environment."
            control={
              <input
                className="sa-input"
                defaultValue="5 (server-configured)"
                disabled
                aria-label="OTP max attempts (server-configured)"
              />
            }
          />
          <div className="sa-settings-phase-note">
            <Settings size={12} strokeWidth={2} />
            <span>Full platform settings management will be available in a future phase.</span>
          </div>
        </SettingsSection>

        {/* Security Settings */}
        <SettingsSection
          icon={Shield}
          title="Security Settings"
          sub="Authentication, OTP, and session security configuration."
        >
          <SettingRow
            label="OTP Expiry"
            description="Time in minutes before a verification code expires."
            control={
              <input className="sa-input" defaultValue="5 minutes (server-configured)" disabled
                aria-label="OTP expiry (server-configured)" />
            }
          />
          <SettingRow
            label="Session Duration"
            description="JWT access token lifetime. Managed via server environment."
            control={
              <input className="sa-input" defaultValue="15 minutes (server-configured)" disabled
                aria-label="Session duration (server-configured)" />
            }
          />
          <SettingRow
            label="Rate Limiting"
            description="Login and OTP request rate limits. Managed server-side."
            control={
              <input className="sa-input" defaultValue="Server-configured" disabled
                aria-label="Rate limiting (server-configured)" />
            }
          />
          <div className="sa-settings-phase-note">
            <Shield size={12} strokeWidth={2} />
            <span>Security settings are enforced server-side and cannot be modified from the frontend.</span>
          </div>
        </SettingsSection>

        {/* Notification Settings */}
        <SettingsSection
          icon={Bell}
          title="Notification Settings"
          sub="Configure alerts and notification preferences."
        >
          <SettingRow
            label="Email Notifications"
            description="SMTP/Brevo configuration for outgoing emails."
            control={
              <input className="sa-input" defaultValue="Brevo SMTP (server-configured)" disabled
                aria-label="Email notifications (server-configured)" />
            }
          />
          <SettingRow
            label="Alert Thresholds"
            description="Configure when platform alerts are triggered."
            control={
              <input className="sa-input" placeholder="Coming in a future phase" disabled
                aria-label="Alert thresholds (coming soon)" />
            }
          />
          <div className="sa-settings-phase-note">
            <Bell size={12} strokeWidth={2} />
            <span>Notification configuration will be available in a future phase.</span>
          </div>
        </SettingsSection>
      </div>
    </SuperAdminLayout>
  );
}
