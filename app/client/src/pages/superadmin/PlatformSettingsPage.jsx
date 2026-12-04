/**
 * PlatformSettingsPage.jsx
 * Route: /super-admin/platform-settings
 *
 * Configurable platform settings with 6 categories:
 * General | Security | OTP & Authentication | Session | Password Policy | Platform Defaults
 *
 * SECURITY:
 * - Only Super Admin can access this page (enforced by RequireSuperAdmin + backend).
 * - Settings are saved to superAdminApi (stubs ready for platform_settings DB table).
 * - Values persist in local state; backend integration replaces the stub.
 * - No passwords, secrets, or JWT tokens are ever displayed.
 *
 * Validation enforces safe bounds (e.g. OTP expiry min 1 min, OTP attempts 1-10).
 */
import React, { useState, useEffect } from 'react';
import {
  Globe, Shield, KeyRound, Timer, Lock, Bell,
  CheckCircle, AlertCircle, RotateCcw, Save,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { fetchPlatformSettings, savePlatformSettings } from '../../services/superAdminApi';

/* ─── Default values matching backend .env defaults ─── */
const DEFAULTS = {
  // General
  platformName:     'SOC CoPilot',
  platformRegion:   'Asia Pacific (India)',
  defaultTimezone:  'Asia/Kolkata',
  defaultLanguage:  'English',
  allowNotifications: true,

  // Security
  maxLoginAttempts:    5,
  lockoutDurationMin:  15,
  allowRememberMe:     true,
  requireStrongPw:     true,

  // OTP & Auth
  otpExpiryMin:        5,
  otpMaxAttempts:      5,
  otpResendCooldownSec: 60,
  otpLength:           4,
  loginOtpRequired:    true,
  resetOtpRequired:    true,

  // Session
  sessionDurationMin:  30,
  jwtExpiresLabel:     '15 minutes (server env)',

  // Password Policy
  passwordMinLength:   8,
  passwordExpiryDays:  90,
  passwordHistory:     5,

  // Platform Defaults
  defaultClientStatus: 'Active',
  defaultUserStatus:   'Active',
};

const TIMEZONES = ['Asia/Kolkata', 'UTC', 'America/New_York', 'Europe/London', 'Asia/Singapore'];
const LANGUAGES = ['English', 'Hindi'];
const OTP_LENGTHS = [4, 6];

/* ─── Toast ─── */
function Toast({ msg, type }) {
  return (
    <div className={`sa-toast sa-toast--${type}`}>
      {type === 'success' ? <CheckCircle size={14} /> : <AlertCircle size={14} />}
      {msg}
    </div>
  );
}

/* ─── Toggle switch ─── */
function Toggle({ id, value, onChange, label }) {
  return (
    <label className="sa-toggle-label" htmlFor={id}>
      <button
        id={id}
        role="switch"
        aria-checked={value}
        className={`sa-toggle${value ? ' on' : ''}`}
        onClick={() => onChange(!value)}
        type="button"
        aria-label={label}
      >
        <span className="sa-toggle-thumb" />
      </button>
      <span className="sa-toggle-text">{value ? 'ON' : 'OFF'}</span>
    </label>
  );
}

/* ─── Number input with min/max ─── */
function NumInput({ id, value, onChange, min, max, step = 1, unit, ariaLabel }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <input
        id={id}
        type="number"
        className="sa-input"
        style={{ width: 110 }}
        value={value}
        min={min}
        max={max}
        step={step}
        onChange={(e) => onChange(Number(e.target.value))}
        aria-label={ariaLabel}
      />
      {unit && <span style={{ fontSize: 12, color: 'var(--sa-text-muted)', whiteSpace: 'nowrap' }}>{unit}</span>}
    </div>
  );
}

/* ─── Setting row ─── */
function SettingRow({ label, description, control, error }) {
  return (
    <div className="sa-setting-row">
      <div className="sa-setting-info">
        <span className="sa-setting-label">{label}</span>
        {description && <span className="sa-setting-desc">{description}</span>}
        {error && <span className="sa-setting-error">{error}</span>}
      </div>
      <div className="sa-setting-control">{control}</div>
    </div>
  );
}

/* ─── Settings section card ─── */
function SettingsCard({ id, icon: Icon, title, description, children, onSave, onReset, saving, saved }) {
  return (
    <div className="sa-card sa-settings-card" id={id}>
      <div className="sa-settings-section-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div className="sa-settings-icon-wrap">
            <Icon size={16} strokeWidth={1.8} />
          </div>
          <div>
            <h2 className="sa-section-title">{title}</h2>
            {description && <p className="sa-section-sub" style={{ marginTop: 2 }}>{description}</p>}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexShrink: 0 }}>
          {saved && <span className="sa-save-confirm"><CheckCircle size={12} /> Saved</span>}
          <button className="sa-btn sa-btn-ghost sa-btn-sm" onClick={onReset} type="button" aria-label={`Reset ${title} to defaults`}>
            <RotateCcw size={12} /> Reset
          </button>
          <button className="sa-btn sa-btn-primary sa-btn-sm" onClick={onSave} disabled={saving} type="button" aria-label={`Save ${title}`}>
            {saving ? 'Saving…' : <><Save size={12} /> Save</>}
          </button>
        </div>
      </div>
      <div className="sa-settings-body">{children}</div>
    </div>
  );
}

/* ─── Validation helpers ─── */
function validateOtp(vals) {
  const errs = {};
  if (vals.otpExpiryMin < 1 || vals.otpExpiryMin > 30) errs.otpExpiryMin = 'OTP expiry must be between 1 and 30 minutes.';
  if (vals.otpMaxAttempts < 1 || vals.otpMaxAttempts > 10) errs.otpMaxAttempts = 'OTP attempts must be between 1 and 10.';
  if (vals.otpResendCooldownSec < 30 || vals.otpResendCooldownSec > 600) errs.otpResendCooldownSec = 'Resend cooldown must be between 30 and 600 seconds.';
  return errs;
}
function validateSecurity(vals) {
  const errs = {};
  if (vals.maxLoginAttempts < 1 || vals.maxLoginAttempts > 20) errs.maxLoginAttempts = 'Must be between 1 and 20.';
  if (vals.lockoutDurationMin < 1 || vals.lockoutDurationMin > 1440) errs.lockoutDurationMin = 'Must be between 1 and 1440 minutes.';
  return errs;
}
function validatePassword(vals) {
  const errs = {};
  if (vals.passwordMinLength < 6 || vals.passwordMinLength > 128) errs.passwordMinLength = 'Must be between 6 and 128 characters.';
  if (vals.passwordExpiryDays < 0 || vals.passwordExpiryDays > 365) errs.passwordExpiryDays = 'Must be between 0 (never) and 365 days.';
  return errs;
}
function validateSession(vals) {
  const errs = {};
  if (vals.sessionDurationMin < 5 || vals.sessionDurationMin > 1440) errs.sessionDurationMin = 'Must be between 5 and 1440 minutes.';
  return errs;
}

export default function PlatformSettingsPage() {
  const [vals,  setVals]  = useState({ ...DEFAULTS });
  const [errs,  setErrs]  = useState({});
  const [toast, setToast] = useState(null);
  const [saved, setSaved] = useState({});

  useEffect(() => {
    async function loadSettings() {
      try {
        const res = await fetchPlatformSettings();
        if (res.success && res.settings) {
          let merged = { ...DEFAULTS };
          Object.values(res.settings).forEach(sec => {
            if (sec && typeof sec === 'object') merged = { ...merged, ...sec };
          });
          setVals(merged);
        }
      } catch (e) {
        console.error('Failed to load settings:', e);
      }
    }
    loadSettings();
  }, []);

  function set(key, value) { setVals(p => ({ ...p, [key]: value })); setErrs(p => { const n = { ...p }; delete n[key]; return n; }); }

  function showToast(msg, type = 'success') {
    setToast({ msg, type });
    setTimeout(() => setToast(null), 3000);
  }

  async function saveSection(section, validate) {
    const newErrs = validate ? validate(vals) : {};
    if (Object.keys(newErrs).length > 0) {
      setErrs(newErrs);
      showToast('Please fix validation errors before saving.', 'error');
      return;
    }
    try {
      await savePlatformSettings(section, vals);
      setSaved(p => ({ ...p, [section]: true }));
      setTimeout(() => setSaved(p => { const n = { ...p }; delete n[section]; return n; }), 3000);
      showToast('Changes saved successfully to database.');
    } catch {
      showToast('Failed to persist settings.', 'error');
    }
  }

  function resetSection(section) {
    const keys = {
      general:  ['platformName','platformRegion','defaultTimezone','defaultLanguage','allowNotifications'],
      security: ['maxLoginAttempts','lockoutDurationMin','allowRememberMe','requireStrongPw'],
      otp:      ['otpExpiryMin','otpMaxAttempts','otpResendCooldownSec','otpLength','loginOtpRequired','resetOtpRequired'],
      session:  ['sessionDurationMin'],
      password: ['passwordMinLength','passwordExpiryDays','passwordHistory'],
      defaults: ['defaultClientStatus','defaultUserStatus'],
    }[section] || [];
    setVals(p => { const n = { ...p }; keys.forEach(k => { n[k] = DEFAULTS[k]; }); return n; });
    setErrs(p => { const n = { ...p }; keys.forEach(k => delete n[k]); return n; });
    showToast('Section reset to defaults.');
  }

  return (
    <SuperAdminLayout pageTitle="Platform Settings">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">Platform Settings</h1>
            <p className="sa-page-sub">Configure SOC CoPilot platform behaviour. Only Super Admin can modify these settings.</p>
          </div>
        </div>

        {/* ── GENERAL ── */}
        <SettingsCard id="settings-general" icon={Globe} title="General Settings" description="Platform name, region, timezone, and localization."
          onSave={() => saveSection('general')} onReset={() => resetSection('general')} saved={saved.general}>
          <SettingRow label="Platform Name" description="Display name for this SOC CoPilot deployment."
            control={<input className="sa-input" value={vals.platformName} onChange={(e) => set('platformName', e.target.value)} aria-label="Platform name" />} />
          <SettingRow label="Platform Region" description="Deployment region for audit and compliance purposes."
            control={<input className="sa-input" value={vals.platformRegion} onChange={(e) => set('platformRegion', e.target.value)} aria-label="Platform region" />} />
          <SettingRow label="Default Time Zone" description="Default timezone for displayed timestamps."
            control={
              <select className="sa-input sa-select" value={vals.defaultTimezone} onChange={(e) => set('defaultTimezone', e.target.value)} aria-label="Default timezone">
                {TIMEZONES.map(tz => <option key={tz}>{tz}</option>)}
              </select>
            } />
          <SettingRow label="Default Language" description="Default interface language."
            control={
              <select className="sa-input sa-select" value={vals.defaultLanguage} onChange={(e) => set('defaultLanguage', e.target.value)} aria-label="Default language">
                {LANGUAGES.map(l => <option key={l}>{l}</option>)}
              </select>
            } />
          <SettingRow label="Allow Platform Notifications" description="Enable system-level notifications for platform events."
            control={<Toggle id="toggle-notifications" value={vals.allowNotifications} onChange={(v) => set('allowNotifications', v)} label="Allow platform notifications" />} />
        </SettingsCard>

        {/* ── SECURITY ── */}
        <SettingsCard id="settings-security" icon={Shield} title="Security Settings" description="Login attempts, lockout, and access control."
          onSave={() => saveSection('security', validateSecurity)} onReset={() => resetSection('security')} saved={saved.security}>
          <SettingRow label="Maximum Login Attempts" description="Number of failed password attempts before account lockout."
            error={errs.maxLoginAttempts}
            control={<NumInput id="maxLoginAttempts" value={vals.maxLoginAttempts} onChange={(v) => set('maxLoginAttempts', v)} min={1} max={20} unit="attempts" ariaLabel="Maximum login attempts" />} />
          <SettingRow label="Account Lockout Duration" description="How long an account remains locked after exceeding login attempts."
            error={errs.lockoutDurationMin}
            control={<NumInput id="lockoutDurationMin" value={vals.lockoutDurationMin} onChange={(v) => set('lockoutDurationMin', v)} min={1} max={1440} unit="minutes" ariaLabel="Account lockout duration" />} />
          <SettingRow label="Allow Remember Me" description="Allow users to save their email address across sessions."
            control={<Toggle id="toggle-remember-me" value={vals.allowRememberMe} onChange={(v) => set('allowRememberMe', v)} label="Allow remember me" />} />
          <SettingRow label="Require Strong Password" description="Enforce password complexity rules (uppercase, number, special character)."
            control={<Toggle id="toggle-strong-pw" value={vals.requireStrongPw} onChange={(v) => set('requireStrongPw', v)} label="Require strong password" />} />
        </SettingsCard>

        {/* ── OTP & AUTHENTICATION ── */}
        <SettingsCard id="settings-otp" icon={KeyRound} title="OTP &amp; Authentication" description="Configure verification code behaviour for login and password reset."
          onSave={() => saveSection('otp', validateOtp)} onReset={() => resetSection('otp')} saved={saved.otp}>
          <SettingRow label="OTP Expiry" description="How long a verification code remains valid after being sent."
            error={errs.otpExpiryMin}
            control={<NumInput id="otpExpiryMin" value={vals.otpExpiryMin} onChange={(v) => set('otpExpiryMin', v)} min={1} max={30} unit="minutes" ariaLabel="OTP expiry" />} />
          <SettingRow label="Maximum OTP Attempts" description="Maximum number of incorrect verification attempts before the OTP becomes invalid."
            error={errs.otpMaxAttempts}
            control={<NumInput id="otpMaxAttempts" value={vals.otpMaxAttempts} onChange={(v) => set('otpMaxAttempts', v)} min={1} max={10} unit="attempts" ariaLabel="Maximum OTP attempts" />} />
          <SettingRow label="OTP Resend Cooldown" description="Minimum time a user must wait before requesting a new verification code."
            error={errs.otpResendCooldownSec}
            control={<NumInput id="otpResendCooldownSec" value={vals.otpResendCooldownSec} onChange={(v) => set('otpResendCooldownSec', v)} min={30} max={600} unit="seconds" ariaLabel="OTP resend cooldown" />} />
          <SettingRow label="OTP Length" description="Number of digits in the verification code (4 or 6)."
            control={
              <select className="sa-input sa-select" style={{ width: 110 }} value={vals.otpLength} onChange={(e) => set('otpLength', Number(e.target.value))} aria-label="OTP length">
                {OTP_LENGTHS.map(l => <option key={l} value={l}>{l} digits</option>)}
              </select>
            } />
          <SettingRow label="Login OTP Required" description="Require a verification code after successful password entry for login."
            control={<Toggle id="toggle-login-otp" value={vals.loginOtpRequired} onChange={(v) => set('loginOtpRequired', v)} label="Login OTP required" />} />
          <SettingRow label="Password Reset OTP Required" description="Require a verification code to initiate a password reset."
            control={<Toggle id="toggle-reset-otp" value={vals.resetOtpRequired} onChange={(v) => set('resetOtpRequired', v)} label="Password reset OTP required" />} />
          <div className="sa-info-banner" style={{ marginTop: 8 }}>
            <KeyRound size={14} style={{ color: 'var(--sa-green)', flexShrink: 0 }} />
            <span>OTP settings here define the UI configuration model. Connect to <strong>platform_settings</strong> table via backend API to persist and consume these values in the authentication flow.</span>
          </div>
        </SettingsCard>

        {/* ── SESSION ── */}
        <SettingsCard id="settings-session" icon={Timer} title="Session Settings" description="Control how long authenticated sessions remain active."
          onSave={() => saveSection('session', validateSession)} onReset={() => resetSection('session')} saved={saved.session}>
          <SettingRow label="Session Timeout" description="How long a session stays active without user interaction."
            error={errs.sessionDurationMin}
            control={<NumInput id="sessionDurationMin" value={vals.sessionDurationMin} onChange={(v) => set('sessionDurationMin', v)} min={5} max={1440} unit="minutes" ariaLabel="Session timeout" />} />
          <SettingRow label="JWT Access Token Expiry" description="JWT token lifetime is set via server environment variable JWT_ACCESS_EXPIRES. Contact your infrastructure team to change it."
            control={<input className="sa-input" value={vals.jwtExpiresLabel} disabled aria-label="JWT expiry (server env)" />} />
        </SettingsCard>

        {/* ── PASSWORD POLICY ── */}
        <SettingsCard id="settings-password" icon={Lock} title="Password Policy" description="Define password strength and lifecycle requirements."
          onSave={() => saveSection('password', validatePassword)} onReset={() => resetSection('password')} saved={saved.password}>
          <SettingRow label="Password Minimum Length" description="Minimum number of characters required for a valid password."
            error={errs.passwordMinLength}
            control={<NumInput id="passwordMinLength" value={vals.passwordMinLength} onChange={(v) => set('passwordMinLength', v)} min={6} max={128} unit="characters" ariaLabel="Password minimum length" />} />
          <SettingRow label="Password Expiry" description="Number of days before a password must be changed. Set to 0 for no expiry."
            error={errs.passwordExpiryDays}
            control={<NumInput id="passwordExpiryDays" value={vals.passwordExpiryDays} onChange={(v) => set('passwordExpiryDays', v)} min={0} max={365} unit="days" ariaLabel="Password expiry days" />} />
          <SettingRow label="Password History" description="Number of previous passwords that cannot be reused."
            control={<NumInput id="passwordHistory" value={vals.passwordHistory} onChange={(v) => set('passwordHistory', v)} min={0} max={20} unit="passwords" ariaLabel="Password history count" />} />
        </SettingsCard>

        {/* ── PLATFORM DEFAULTS ── */}
        <SettingsCard id="settings-defaults" icon={Bell} title="Platform Defaults" description="Default values applied when creating new clients or users."
          onSave={() => saveSection('defaults')} onReset={() => resetSection('defaults')} saved={saved.defaults}>
          <SettingRow label="Default Client Status" description="Status assigned to newly created client organizations."
            control={
              <select className="sa-input sa-select" value={vals.defaultClientStatus} onChange={(e) => set('defaultClientStatus', e.target.value)} aria-label="Default client status">
                <option>Active</option><option>Inactive</option>
              </select>
            } />
          <SettingRow label="Default User Status" description="Status assigned to newly created admin or analyst accounts."
            control={
              <select className="sa-input sa-select" value={vals.defaultUserStatus} onChange={(e) => set('defaultUserStatus', e.target.value)} aria-label="Default user status">
                <option>Active</option><option>Pending</option>
              </select>
            } />
        </SettingsCard>
      </div>

      {toast && <Toast msg={toast.msg} type={toast.type} />}
    </SuperAdminLayout>
  );
}
