import React, { useState } from 'react';
import {
  Shield,
  Mail,
  Lock,
  Eye,
  EyeOff,
  ArrowRight,
  Check,
} from 'lucide-react';
import RoleSelector from './RoleSelector';
import LoginInput from './LoginInput';
import logoImg from '../assets/images/soc-copilot-logo.png';
import mapImg from '../assets/images/cyber-world-map.png';

export default function LoginContainer() {
  const [selectedRole, setSelectedRole] = useState('super-admin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState(null); // { type: 'success'|'error', msg: '' }

  const handleSubmit = async (e) => {
    e.preventDefault();

    // Validation
    if (!email.trim()) {
      setStatus({ type: 'error', msg: 'Please enter your email address.' });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      setStatus({ type: 'error', msg: 'Please enter a valid email address.' });
      return;
    }
    if (!password) {
      setStatus({ type: 'error', msg: 'Please enter your password.' });
      return;
    }

    setStatus(null);
    setLoading(true);

    // Simulate auth delay
    await new Promise((r) => setTimeout(r, 1800));

    setLoading(false);
    setStatus({
      type: 'success',
      msg: `Signed in as ${selectedRole.replace('-', ' ')}. Redirecting...`,
    });
  };

  return (
    <div className="login-container" role="main">
      {/* ======= LEFT PANEL ======= */}
      <section className="left-panel" aria-label="SOC CoPilot branding">
        {/* Logo */}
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

        {/* World Map */}
        <div className="left-map-section">
          <div className="left-map-glow" />
          <img
            src={mapImg}
            alt="Global Cybersecurity Network Map"
            className="left-map-img"
            draggable={false}
          />
        </div>

        {/* Footer */}
        <div className="left-footer">
          <Shield size={10} color="var(--text-muted)" />
          <p>© 2025 SOC CoPilot. All rights reserved.</p>
        </div>
      </section>

      {/* ======= RIGHT PANEL ======= */}
      <section className="right-panel" aria-label="Sign in form">
        {/* Header */}
        <header className="right-header">
          <h1>Welcome Back!</h1>
          <p>Sign in to continue to your account</p>
        </header>

        {/* Role Selector */}
        <RoleSelector selectedRole={selectedRole} onSelectRole={setSelectedRole} />

        {/* Form */}
        <form className="form-section" onSubmit={handleSubmit} noValidate>
          {/* Email */}
          <LoginInput
            id="email-input"
            label="Email Address"
            type="email"
            placeholder="Enter your email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            iconLeft={<Mail size={15} strokeWidth={1.8} />}
          />

          {/* Password */}
          <LoginInput
            id="password-input"
            label="Password"
            type={showPassword ? 'text' : 'password'}
            placeholder="Enter your password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            iconLeft={<Lock size={15} strokeWidth={1.8} />}
            iconRight={
              showPassword
                ? <EyeOff size={15} strokeWidth={1.8} />
                : <Eye size={15} strokeWidth={1.8} />
            }
            onIconRightClick={() => setShowPassword((v) => !v)}
          />

          {/* Remember me + Forgot */}
          <div className="remember-row">
            <button
              type="button"
              className="remember-label"
              id="remember-me-toggle"
              onClick={() => setRememberMe((v) => !v)}
              aria-pressed={rememberMe}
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
              onClick={(e) => { e.preventDefault(); }}
              aria-label="Forgot password"
            >
              Forgot password?
            </a>
          </div>

          {/* Status message */}
          {status && (
            <div className={`status-message ${status.type}`} role="alert">
              {status.msg}
            </div>
          )}

          {/* Sign In Button */}
          <button
            type="submit"
            id="sign-in-btn"
            className={`signin-btn${loading ? ' loading' : ''}`}
            disabled={loading}
            aria-label="Sign in to SOC CoPilot"
          >
            {loading ? (
              <>
                <span className="spinner" />
                <span>Signing In...</span>
              </>
            ) : (
              <>
                <span>Sign In</span>
                <ArrowRight size={16} strokeWidth={2.2} />
              </>
            )}
          </button>
        </form>

        {/* Divider */}
        <div className="divider" style={{ margin: '10px 0' }}>
          <div className="divider-line" />
          <span className="divider-text">— &nbsp;Super Admin / Admin Only&nbsp; —</span>
          <div className="divider-line" />
        </div>

        {/* OTP Info Box */}
        <div className="otp-box">
          <span className="otp-icon">
            <Mail size={15} strokeWidth={1.8} />
          </span>
          <p className="otp-text">
            After signing in, a <span className="otp-highlight">6-digit OTP</span> will be sent
            to your registered email address.
          </p>
        </div>

        {/* Terms Footer */}
        <p className="terms-footer" style={{ marginTop: '10px' }}>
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
