import React, { useState, useEffect } from 'react';
import {
  Shield,
  Mail,
  Lock,
  Eye,
  EyeOff,
  ArrowRight,
  Check,
  RotateCcw,
  ArrowLeft,
  KeyRound,
  Building2,
  Users,
  User,
  ChevronRight,
} from 'lucide-react';
import RoleSelector from './RoleSelector';
import LoginInput from './LoginInput';
import OtpInput from './OtpInput';
import logoImg from '../assets/images/soc-copilot-logo.png';
import mapImg from '../assets/images/cyber-world-map.png';
import {
  loginRequest,
  verifyOtpRequest,
  resendOtpRequest,
  forgotPasswordRequest,
  verifyResetOtpRequest,
  resetPasswordRequest,
  saveSession,
  getRememberedEmail,
  clearRememberedEmail,
  clearSession,
  isTokenExpired,
  getValidAccessToken,
  getSessionUser,
} from '../services/authApi';

/**
 * LoginContainer
 *
 * Props:
 *   mode : 'super-admin' | 'client'
 *
 * Auth phases:
 *   'credentials'    — Email + Password
 *   'account-select' — Choose from multiple accounts associated with the email
 *   'otp'            — 4-digit LOGIN OTP
 *   'forgot-email'   — Enter email for password reset
 *   'forgot-otp'     — 4-digit PASSWORD_RESET OTP
 *   'forgot-reset'   — New password + Confirm
 *
 * Remember Me:
 *   ONLY saves the email address to localStorage.
 *   Does NOT bypass password, OTP, or create a persistent session.
 */
export default function LoginContainer({ mode = 'client' }) {
  const isSuperAdmin = mode === 'super-admin';

  // ---- Form state ----
  const [selectedRole, setSelectedRole] = useState(isSuperAdmin ? 'super-admin' : 'admin');
  const [email, setEmail]               = useState('');
  const [password, setPassword]         = useState('');
  const [otp, setOtp]                   = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe]     = useState(false);

  // Multi-account selection state
  const [availableAccounts, setAvailableAccounts] = useState([]);
  const [selectedAccountId, setSelectedAccountId] = useState(null);
  const [selectedAccount, setSelectedAccount]     = useState(null);

  // Forgot-password specific state
  const [forgotEmail, setForgotEmail]         = useState('');
  const [forgotOtp, setForgotOtp]             = useState('');
  const [newPassword, setNewPassword]         = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showNewPw, setShowNewPw]             = useState(false);
  const [showConfirmPw, setShowConfirmPw]     = useState(false);

  /**
   * Auth phases:
   *   'credentials' | 'account-select' | 'otp' | 'forgot-email' | 'forgot-otp' | 'forgot-reset'
   */
  const [phase, setPhase] = useState('credentials');

  // UI state
  const [loading, setLoading]               = useState(false);
  const [resending, setResending]           = useState(false);
  const [resendCooldown, setResendCooldown] = useState(0);
  const [status, setStatus]                 = useState(null); // { type: 'success'|'error', msg: '' }

  // Load remembered email and check session expiration on mount
  useEffect(() => {
    const remembered = getRememberedEmail();
    if (remembered) {
      setEmail(remembered);
      setRememberMe(true);
    }
    const params = new URLSearchParams(window.location.search);
    if (params.get('session') === 'expired') {
      clearSession();
      setStatus({
        type: 'error',
        msg: 'Your security session has expired or is invalid. Please sign in again.',
      });
      // Clean query parameter from URL so subsequent reloads don't re-trigger warning
      if (window.history && window.history.replaceState) {
        window.history.replaceState({}, document.title, window.location.pathname);
      }
    } else {
      // Check if an existing session can be restored seamlessly (e.g. Remember Me)
      (async () => {
        try {
          const validToken = await getValidAccessToken();
          const existingUser = getSessionUser();
          if (validToken && existingUser) {
            if (isSuperAdmin && existingUser.role === 'SUPER_ADMIN') {
              window.location.href = '/super-admin';
            } else if (!isSuperAdmin && (existingUser.role === 'ADMIN' || existingUser.role === 'ANALYST')) {
              window.location.href = '/dashboard';
            }
          }
        } catch {}
      })();
    }
  }, []);

  // ---- Resend cooldown timer ----
  function startResendCooldown(seconds = 60) {
    setResendCooldown(seconds);
    const interval = setInterval(() => {
      setResendCooldown((prev) => {
        if (prev <= 1) { clearInterval(interval); return 0; }
        return prev - 1;
      });
    }, 1000);
  }

  // ---- Remember Me handler ----
  function handleRememberMeToggle() {
    const next = !rememberMe;
    setRememberMe(next);
    if (!next) {
      // User un-checked "Remember me" — clear stored email
      clearRememberedEmail();
    }
  }

  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // Phase: credentials — Email + Password
  // -------------------------------------------------------------------------
  async function handleCredentialSubmit(e) {
    e.preventDefault();

    if (!email.trim()) {
      setStatus({ type: 'error', msg: 'Please enter your email address.' });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setStatus({ type: 'error', msg: 'Please enter a valid email address.' });
      return;
    }
    if (!password) {
      setStatus({ type: 'error', msg: 'Please enter your password.' });
      return;
    }

    setStatus(null);
    setLoading(true);

    try {
      const loginType = isSuperAdmin ? 'super-admin' : 'client';
      const { ok, data } = await loginRequest(email.trim(), password, loginType, selectedRole, selectedAccountId);

      if (ok && data.success) {
        if (data.requiresAccountSelection && Array.isArray(data.accounts) && data.accounts.length > 0) {
          setAvailableAccounts(data.accounts);
          setPhase('account-select');
          setStatus({
            type: 'success',
            msg: data.message || 'Multiple accounts found. Please choose an account to proceed.',
          });
          return;
        }

        setSelectedAccountId(data.accountId || null);
        if (data.role) {
          setSelectedRole(data.role.toLowerCase().replace('_', '-'));
        }
        setPhase('otp');
        setOtp('');
        setStatus({ type: 'success', msg: data.message || 'A 4-digit code has been sent to your email.' });
        startResendCooldown(60);
      } else {
        setStatus({ type: 'error', msg: data.error || 'Invalid email or password.' });
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please check your connection and try again.' });
    } finally {
      setLoading(false);
    }
  }

  // -------------------------------------------------------------------------
  // Phase: account-select — Disambiguate multi-role accounts
  // -------------------------------------------------------------------------
  async function handleAccountSelect(acc) {
    setSelectedAccountId(acc.id);
    setSelectedAccount(acc);
    setStatus(null);
    setLoading(true);

    try {
      const loginType = isSuperAdmin ? 'super-admin' : 'client';
      const { ok, data } = await loginRequest(email.trim(), password, loginType, acc.role, acc.id);

      if (ok && data.success && data.requiresOtp) {
        setSelectedAccountId(data.accountId || acc.id);
        setPhase('otp');
        setOtp('');
        setStatus({
          type: 'success',
          msg: data.message || `A 4-digit verification code has been sent for your ${acc.role.replace('_', ' ')} account.`,
        });
        startResendCooldown(60);
      } else {
        setStatus({ type: 'error', msg: data?.error || 'Failed to select account. Please try again.' });
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please try again.' });
    } finally {
      setLoading(false);
    }
  }

  // -------------------------------------------------------------------------
  // Phase: otp — Login OTP
  // -------------------------------------------------------------------------
  async function handleOtpSubmit(e) {
    e.preventDefault();

    const cleanOtp = otp.replace(/\D/g, '');
    if (cleanOtp.length !== 4) {
      setStatus({ type: 'error', msg: 'Please enter the complete 4-digit verification code.' });
      return;
    }

    setStatus(null);
    setLoading(true);

    try {
      const { ok, data } = await verifyOtpRequest(email.trim(), cleanOtp, selectedAccountId, rememberMe);

      if (ok && data.success && data.authenticated) {
        // Persist email if "Remember me" is checked
        saveSession(data.accessToken, data.user, rememberMe);

        setStatus({ type: 'success', msg: `Signed in as ${data.user.role.replace('_', ' ')}. Redirecting…` });

        setTimeout(() => {
          const role = data.user.role;
          if (role === 'SUPER_ADMIN') {
            window.location.href = '/super-admin';
          } else {
            window.location.href = '/dashboard';
          }
        }, 1200);
      } else {
        const msg = data.error || 'Invalid OTP. Please try again.';
        if (data.expired || data.maxAttemptsExceeded) {
          if (availableAccounts.length > 1) {
            setPhase('account-select');
          } else {
            setPhase('credentials');
          }
          setOtp('');
        }
        setStatus({ type: 'error', msg });
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please check your connection and try again.' });
    } finally {
      setLoading(false);
    }
  }

  // -------------------------------------------------------------------------
  // Resend OTP (LOGIN purpose)
  // -------------------------------------------------------------------------
  async function handleResendOtp() {
    if (resendCooldown > 0 || resending) return;
    setResending(true);
    setStatus(null);

    try {
      const { ok, data } = await resendOtpRequest(email.trim(), 'LOGIN', selectedAccountId);
      if (ok && data.success) {
        setOtp('');
        setStatus({ type: 'success', msg: 'A new 4-digit code has been sent to your email.' });
        startResendCooldown(data.retryAfterSeconds || 60);
      } else {
        setStatus({ type: 'error', msg: data.error || 'Failed to resend OTP. Please try again.' });
        if (data.retryAfterSeconds) startResendCooldown(data.retryAfterSeconds);
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please try again.' });
    } finally {
      setResending(false);
    }
  }

  // -------------------------------------------------------------------------
  // Forgot password — Step 1: submit email
  // -------------------------------------------------------------------------
  async function handleForgotEmailSubmit(e) {
    e.preventDefault();

    if (!forgotEmail.trim()) {
      setStatus({ type: 'error', msg: 'Please enter your email address.' });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(forgotEmail.trim())) {
      setStatus({ type: 'error', msg: 'Please enter a valid email address.' });
      return;
    }

    setStatus(null);
    setLoading(true);

    try {
      const { data } = await forgotPasswordRequest(forgotEmail.trim());
      // Always show generic message regardless of whether email exists
      setStatus({
        type: 'success',
        msg: data.message || 'If an account exists for this email, a verification code has been sent.',
      });
      setPhase('forgot-otp');
      setForgotOtp('');
      startResendCooldown(60);
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please check your connection and try again.' });
    } finally {
      setLoading(false);
    }
  }

  // -------------------------------------------------------------------------
  // Forgot password — Step 2: verify OTP
  // -------------------------------------------------------------------------
  async function handleForgotOtpSubmit(e) {
    e.preventDefault();

    const cleanOtp = forgotOtp.replace(/\D/g, '');
    if (cleanOtp.length !== 4) {
      setStatus({ type: 'error', msg: 'Please enter the complete 4-digit verification code.' });
      return;
    }

    setStatus(null);
    setLoading(true);

    try {
      const { ok, data } = await verifyResetOtpRequest(forgotEmail.trim(), cleanOtp);

      if (ok && data.success && data.otpValid) {
        setPhase('forgot-reset');
        setNewPassword('');
        setConfirmPassword('');
        setStatus({ type: 'success', msg: 'OTP verified. Please set your new password.' });
      } else {
        const msg = data.error || 'Invalid OTP. Please try again.';
        if (data.expired || data.maxAttemptsExceeded) {
          setPhase('forgot-email');
          setForgotOtp('');
        }
        setStatus({ type: 'error', msg });
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please check your connection and try again.' });
    } finally {
      setLoading(false);
    }
  }

  // -------------------------------------------------------------------------
  // Forgot password — Resend reset OTP
  // -------------------------------------------------------------------------
  async function handleResendResetOtp() {
    if (resendCooldown > 0 || resending) return;
    setResending(true);
    setStatus(null);

    try {
      const { ok, data } = await resendOtpRequest(forgotEmail.trim(), 'PASSWORD_RESET');
      if (ok && data.success) {
        setForgotOtp('');
        setStatus({ type: 'success', msg: 'A new reset code has been sent to your email.' });
        startResendCooldown(data.retryAfterSeconds || 60);
      } else {
        setStatus({ type: 'error', msg: data.error || 'Failed to resend OTP. Please try again.' });
        if (data.retryAfterSeconds) startResendCooldown(data.retryAfterSeconds);
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please try again.' });
    } finally {
      setResending(false);
    }
  }

  // -------------------------------------------------------------------------
  // Forgot password — Step 3: reset password
  // -------------------------------------------------------------------------
  async function handleResetPasswordSubmit(e) {
    e.preventDefault();

    if (!newPassword) {
      setStatus({ type: 'error', msg: 'Please enter a new password.' });
      return;
    }
    if (newPassword.length < 8) {
      setStatus({ type: 'error', msg: 'Password must be at least 8 characters.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setStatus({ type: 'error', msg: 'Passwords do not match.' });
      return;
    }

    setStatus(null);
    setLoading(true);

    try {
      const cleanOtp = forgotOtp.replace(/\D/g, '');
      const { ok, data } = await resetPasswordRequest(
        forgotEmail.trim(),
        cleanOtp,
        newPassword,
        confirmPassword
      );

      if (ok && data.success) {
        setStatus({ type: 'success', msg: 'Password reset successfully! Returning to sign in…' });
        setTimeout(() => {
          // Pre-fill the login email with the reset email for convenience
          setEmail(forgotEmail.trim());
          setPassword('');
          setForgotEmail('');
          setForgotOtp('');
          setNewPassword('');
          setConfirmPassword('');
          setPhase('credentials');
        }, 2000);
      } else {
        setStatus({ type: 'error', msg: data.error || 'Password reset failed. Please try again.' });
        if (data.error && (data.error.includes('expired') || data.error.includes('Invalid'))) {
          // OTP expired during reset — go back to forgot-email
          setTimeout(() => {
            setPhase('forgot-email');
            setForgotOtp('');
          }, 2000);
        }
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please check your connection and try again.' });
    } finally {
      setLoading(false);
    }
  }

  // -------------------------------------------------------------------------
  // Route the form submit to the right handler
  // -------------------------------------------------------------------------
  function handleSubmit(e) {
    if (phase === 'credentials')   return handleCredentialSubmit(e);
    if (phase === 'otp')           return handleOtpSubmit(e);
    if (phase === 'forgot-email')  return handleForgotEmailSubmit(e);
    if (phase === 'forgot-otp')    return handleForgotOtpSubmit(e);
    if (phase === 'forgot-reset')  return handleResetPasswordSubmit(e);
    e.preventDefault();
  }

  // -------------------------------------------------------------------------
  // Button label
  // -------------------------------------------------------------------------
  const signInLabel = loading ? 'Please wait…'
    : phase === 'credentials'  ? 'Continue'
    : phase === 'otp'          ? 'Verify & Sign In'
    : phase === 'forgot-email' ? 'Send Reset Code'
    : phase === 'forgot-otp'   ? 'Verify Code'
    : phase === 'forgot-reset' ? 'Reset Password'
    : 'Continue';

  // -------------------------------------------------------------------------
  // "Back" button — shown in account-select, otp, and forgot-password phases
  // -------------------------------------------------------------------------
  function handleBack() {
    setStatus(null);
    if (phase === 'account-select') {
      setPhase('credentials');
      setAvailableAccounts([]);
      setSelectedAccountId(null);
      setSelectedAccount(null);
    } else if (phase === 'otp') {
      if (availableAccounts.length > 1) {
        setPhase('account-select');
      } else {
        setPhase('credentials');
      }
      setOtp('');
    } else if (phase === 'forgot-email') {
      setPhase('credentials');
      setForgotEmail('');
    } else if (phase === 'forgot-otp') {
      setPhase('forgot-email');
      setForgotOtp('');
    } else if (phase === 'forgot-reset') {
      setPhase('forgot-otp');
    }
  }

  const isForgotPhase = phase.startsWith('forgot-');
  const canGoBack = isForgotPhase || phase === 'account-select' || phase === 'otp';

  // -------------------------------------------------------------------------
  // Render
  // -------------------------------------------------------------------------
  return (
    <div className="login-container" role="main">
      {/* ======= LEFT PANEL ======= */}
      <section className="left-panel" aria-label="SOC CoPilot branding">
        <div className="left-logo-section">
          <img
            src={logoImg}
            alt="SOC CoPilot Owl Shield Logo"
            className="left-logo-img"
            draggable={false}
          />
          <div className="left-platform-label">
            <span />
            <p>Security Operations Platform</p>
            <span />
          </div>
          <div className="left-tagline">
            <h2>Detect. Analyze. Respond.</h2>
            <p>Stay ahead of every threat.</p>
          </div>
        </div>

        <div className="left-map-section">
          <div className="left-map-glow" />
          <img
            src={mapImg}
            alt="Global Cybersecurity Network Map"
            className="left-map-img"
            draggable={false}
          />
        </div>

        <div className="left-footer">
          <Shield size={10} color="var(--text-muted)" />
          <p>© 2025 SOC CoPilot. All rights reserved.</p>
        </div>
      </section>

      {/* ======= RIGHT PANEL ======= */}
      <section className="right-panel" aria-label="Sign in form">
        {/* Header */}
        <header className="right-header">
          {phase === 'account-select' ? (
            <>
              <h1>Select Account</h1>
              <p>Choose the organization account you want to access</p>
            </>
          ) : isForgotPhase ? (
            <>
              <h1>Reset Password</h1>
              <p>
                {phase === 'forgot-email' && 'Enter your registered email to receive a reset code.'}
                {phase === 'forgot-otp'   && 'Enter the 4-digit code sent to your email.'}
                {phase === 'forgot-reset' && 'Choose a strong new password.'}
              </p>
            </>
          ) : (
            <>
              <h1>Welcome Back!</h1>
              <p>Sign in to continue to your account</p>
            </>
          )}
        </header>

        {/* Super Admin Badge */}
        {isSuperAdmin && !isForgotPhase && phase !== 'account-select' && (
          <div className="super-admin-badge" role="status" aria-label="Super Admin login">
            <div className="super-admin-badge-icon">
              <Shield size={16} strokeWidth={1.8} />
            </div>
            <div className="super-admin-badge-body">
              <div className="super-admin-badge-text">Super Admin</div>
              <div className="super-admin-badge-sub">SOC CoPilot Platform Administrator</div>
            </div>
          </div>
        )}

        {/* Role Selector */}
        {!isSuperAdmin && phase === 'credentials' && (
          <RoleSelector
            selectedRole={selectedRole}
            onSelectRole={(role) => {
              setSelectedRole(role);
              if (status?.type === 'error') setStatus(null);
            }}
            roles={['admin', 'analyst']}
          />
        )}

        {/* Reset Password icon header for forgot phases */}
        {isForgotPhase && (
          <div className="super-admin-badge" role="status" style={{ marginBottom: 14 }}>
            <div className="super-admin-badge-icon">
              <KeyRound size={16} strokeWidth={1.8} />
            </div>
            <div className="super-admin-badge-body">
              <div className="super-admin-badge-text">Password Reset</div>
              <div className="super-admin-badge-sub">
                {phase === 'forgot-email' && 'Step 1 of 3 — Enter email'}
                {phase === 'forgot-otp'   && 'Step 2 of 3 — Enter OTP'}
                {phase === 'forgot-reset' && 'Step 3 of 3 — Set new password'}
              </div>
            </div>
          </div>
        )}

        {/* Form */}
        <form className="form-section" onSubmit={handleSubmit} noValidate>

          {/* ---- CREDENTIALS PHASE ---- */}
          {phase === 'credentials' && (
            <>
              <LoginInput
                id="email-input"
                label="Email Address"
                type="email"
                placeholder="Enter your email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (status?.type === 'error') setStatus(null);
                }}
                iconLeft={<Mail size={15} strokeWidth={1.8} />}
              />
              <LoginInput
                id="password-input"
                label="Password"
                type={showPassword ? 'text' : 'password'}
                placeholder="Enter your password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (status?.type === 'error') setStatus(null);
                }}
                iconLeft={<Lock size={15} strokeWidth={1.8} />}
                iconRight={
                  showPassword
                    ? <EyeOff size={15} strokeWidth={1.8} />
                    : <Eye size={15} strokeWidth={1.8} />
                }
                onIconRightClick={() => setShowPassword((v) => !v)}
              />
            </>
          )}

          {/* ---- ACCOUNT SELECTION PHASE ---- */}
          {phase === 'account-select' && (
            <div className="account-select-section" role="radiogroup" aria-label="Select an account to access">
              {availableAccounts.map((acc) => {
                const isSelected = selectedAccountId === acc.id;
                const roleBadgeClass = acc.role === 'SUPER_ADMIN' ? 'super-admin' : acc.role === 'ADMIN' ? 'admin' : 'analyst';
                const roleDisplay = acc.role === 'SUPER_ADMIN' ? 'Super Admin' : acc.role === 'ADMIN' ? 'Client Admin' : 'Security Analyst';
                const IconComponent = acc.role === 'SUPER_ADMIN' ? Shield : acc.role === 'ADMIN' ? Users : User;

                return (
                  <button
                    key={acc.id}
                    type="button"
                    className={`account-select-card${isSelected ? ' selected' : ''}`}
                    onClick={() => handleAccountSelect(acc)}
                    disabled={loading}
                    aria-label={`Access account as ${roleDisplay} at ${acc.clientName}`}
                  >
                    <div className="account-card-left">
                      <div className={`account-card-icon ${roleBadgeClass}`}>
                        <IconComponent size={18} strokeWidth={2} />
                      </div>
                      <div className="account-card-info">
                        <div className="account-card-role-row">
                          <span className="account-card-role-title">{acc.name || 'Account User'}</span>
                          <span className={`account-card-badge ${roleBadgeClass}`}>{roleDisplay}</span>
                        </div>
                        <div className="account-card-org">
                          <Building2 size={12} strokeWidth={1.8} style={{ opacity: 0.7 }} />
                          <span>{acc.clientName || 'Platform'}</span>
                        </div>
                      </div>
                    </div>
                    <div className="account-card-arrow">
                      <ChevronRight size={16} strokeWidth={2} />
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {/* ---- OTP PHASE (Login) ---- */}
          {phase === 'otp' && (
            <>
              {selectedAccount && (
                <div style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '7px 12px',
                  background: 'rgba(0, 255, 102, 0.06)',
                  border: '1px solid rgba(0, 255, 102, 0.18)',
                  borderRadius: 6,
                  marginBottom: 12,
                  fontSize: 12,
                  color: 'var(--text-secondary, #a0beaf)'
                }}>
                  <Building2 size={14} style={{ color: 'var(--sa-green-bright, #00ff66)', flexShrink: 0 }} />
                  <span>
                    Signing in as <strong>{selectedAccount.role.replace('_', ' ')}</strong> &bull; {selectedAccount.clientName}
                  </span>
                </div>
              )}

              <OtpInput
                value={otp}
                onChange={(val) => {
                  setOtp(val);
                  if (status?.type === 'error') setStatus(null);
                }}
                disabled={loading}
              />

              <div style={{ textAlign: 'right', marginTop: '-4px' }}>
                <button
                  type="button"
                  className="forgot-link"
                  onClick={handleResendOtp}
                  disabled={resendCooldown > 0 || resending}
                  style={{ opacity: resendCooldown > 0 ? 0.5 : 1, cursor: resendCooldown > 0 ? 'default' : 'pointer' }}
                  aria-label="Resend verification code"
                >
                  {resending ? (
                    'Sending…'
                  ) : resendCooldown > 0 ? (
                    `Resend in ${resendCooldown}s`
                  ) : (
                    <>
                      <RotateCcw size={11} style={{ display: 'inline', marginRight: 4 }} />
                      Resend OTP
                    </>
                  )}
                </button>
              </div>
            </>
          )}

          {/* ---- FORGOT EMAIL PHASE ---- */}
          {phase === 'forgot-email' && (
            <LoginInput
              id="forgot-email-input"
              label="Registered Email"
              type="email"
              placeholder="Enter your registered email"
              value={forgotEmail}
              onChange={(e) => setForgotEmail(e.target.value)}
              iconLeft={<Mail size={15} strokeWidth={1.8} />}
            />
          )}

          {/* ---- FORGOT OTP PHASE ---- */}
          {phase === 'forgot-otp' && (
            <>
              <OtpInput value={forgotOtp} onChange={setForgotOtp} disabled={loading} />

              <div style={{ textAlign: 'right', marginTop: '-4px' }}>
                <button
                  type="button"
                  className="forgot-link"
                  onClick={handleResendResetOtp}
                  disabled={resendCooldown > 0 || resending}
                  style={{ opacity: resendCooldown > 0 ? 0.5 : 1, cursor: resendCooldown > 0 ? 'default' : 'pointer' }}
                  aria-label="Resend reset code"
                >
                  {resending ? (
                    'Sending…'
                  ) : resendCooldown > 0 ? (
                    `Resend in ${resendCooldown}s`
                  ) : (
                    <>
                      <RotateCcw size={11} style={{ display: 'inline', marginRight: 4 }} />
                      Resend Code
                    </>
                  )}
                </button>
              </div>
            </>
          )}

          {/* ---- FORGOT RESET PHASE ---- */}
          {phase === 'forgot-reset' && (
            <>
              <LoginInput
                id="new-password-input"
                label="New Password"
                type={showNewPw ? 'text' : 'password'}
                placeholder="Minimum 8 characters"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                iconLeft={<Lock size={15} strokeWidth={1.8} />}
                iconRight={
                  showNewPw
                    ? <EyeOff size={15} strokeWidth={1.8} />
                    : <Eye size={15} strokeWidth={1.8} />
                }
                onIconRightClick={() => setShowNewPw((v) => !v)}
              />
              <LoginInput
                id="confirm-password-input"
                label="Confirm New Password"
                type={showConfirmPw ? 'text' : 'password'}
                placeholder="Re-enter new password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                iconLeft={<Lock size={15} strokeWidth={1.8} />}
                iconRight={
                  showConfirmPw
                    ? <EyeOff size={15} strokeWidth={1.8} />
                    : <Eye size={15} strokeWidth={1.8} />
                }
                onIconRightClick={() => setShowConfirmPw((v) => !v)}
              />
            </>
          )}

          {/* ---- REMEMBER ME + FORGOT LINK (credentials phase only) ---- */}
          {phase === 'credentials' && (
            <div className="remember-row">
              <button
                type="button"
                className="remember-label"
                id="remember-me-toggle"
                onClick={handleRememberMeToggle}
                aria-pressed={rememberMe}
                title="Remember my email address on this device"
              >
                <span className={`remember-checkbox${rememberMe ? ' checked' : ''}`}>
                  {rememberMe && <Check size={10} strokeWidth={3} />}
                </span>
                <span className="remember-text">Remember me</span>
              </button>
              <a
                href="#"
                id="forgot-password-link"
                className="forgot-link"
                onClick={(e) => {
                  e.preventDefault();
                  setStatus(null);
                  setForgotEmail(email.trim()); // pre-fill from login email if available
                  setForgotOtp('');
                  setNewPassword('');
                  setConfirmPassword('');
                  setPhase('forgot-email');
                }}
                aria-label="Forgot password"
              >
                Forgot password?
              </a>
            </div>
          )}

          {/* ---- BACK BUTTON ---- */}
          {canGoBack && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 2 }}>
              <button
                type="button"
                className="forgot-link"
                onClick={handleBack}
                aria-label="Go back"
                style={{ display: 'flex', alignItems: 'center', gap: 4 }}
              >
                <ArrowLeft size={11} style={{ display: 'inline' }} />
                Back
              </button>
            </div>
          )}

          {/* Status message */}
          {status && (
            <div className={`status-message ${status.type}`} role="alert">
              {status.msg}
            </div>
          )}

          {/* Submit Button (Hidden in account-select phase since clicking an account card selects it) */}
          {phase !== 'account-select' && (
            <button
              type="submit"
              id="sign-in-btn"
              className={`signin-btn${loading ? ' loading' : ''}`}
              disabled={loading}
              aria-label="Submit"
            >
              {loading ? (
                <>
                  <span className="spinner" />
                  <span>Please wait…</span>
                </>
              ) : (
                <>
                  <span>{signInLabel}</span>
                  <ArrowRight size={16} strokeWidth={2.2} />
                </>
              )}
            </button>
          )}
        </form>

        {/* Terms Footer */}
        <p className="terms-footer" style={{ marginTop: '12px' }}>
          By signing in, you agree to our{' '}
          <a href="#" id="terms-link" className="terms-link" onClick={(e) => e.preventDefault()}>
            Terms of Service
          </a>{' '}
          and{' '}
          <a href="#" id="privacy-link" className="terms-link" onClick={(e) => e.preventDefault()}>
            Privacy Policy
          </a>
        </p>
      </section>
    </div>
  );
}
