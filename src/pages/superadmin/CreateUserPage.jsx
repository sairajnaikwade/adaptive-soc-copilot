/**
 * CreateUserPage.jsx
 * Route: /super-admin/users/new
 *
 * Dedicated page to create ADMIN or ANALYST accounts.
 * Super Admin accounts are managed separately under the "Super Admins" tab.
 */
import React, { useState, useEffect } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { UserPlus, ArrowLeft, Save, Info, Building2, Shield, AlertTriangle } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { createUser, fetchClients } from '../../services/superAdminApi';

export default function CreateUserPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const isSuperAdminMode = searchParams.get('role') === 'SUPER_ADMIN';

  const [clients, setClients] = useState([]);
  const [form, setForm] = useState({
    name: '',
    email: '',
    role: isSuperAdminMode ? 'SUPER_ADMIN' : 'ADMIN',
    clientId: '',
    status: 'ACTIVE',
    password: '',
  });
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState(null);

  useEffect(() => {
    async function loadClientsList() {
      try {
        const { ok, data } = await fetchClients();
        if (ok && data.success) {
          setClients(data.clients || []);
        }
      } catch {
        // Silently catch client fetch error for standalone form
      }
    }
    if (!isSuperAdminMode) {
      loadClientsList();
    }
  }, [isSuperAdminMode]);

  function handleChange(e) {
    const { name, value } = e.target;
    setForm((prev) => ({ ...prev, [name]: value }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    const cleanName = form.name.trim();
    const cleanEmail = form.email.trim();

    if (!cleanName) {
      setStatus({ type: 'error', msg: 'Full name is required.' });
      return;
    }
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      setStatus({ type: 'error', msg: 'A valid email address is required.' });
      return;
    }

    if (isSuperAdminMode && (!form.password || form.password.trim().length < 8)) {
      setStatus({ type: 'error', msg: 'Password must be at least 8 characters long for Super Admin accounts.' });
      return;
    }

    setLoading(true);
    setStatus(null);
    try {
      const payload = {
        name: cleanName,
        email: cleanEmail,
        role: isSuperAdminMode ? 'SUPER_ADMIN' : form.role,
        clientId: isSuperAdminMode ? null : (form.clientId || null),
        status: form.status,
        password: form.password ? form.password.trim() : undefined,
      };

      const { ok, data } = await createUser(payload);
      if (ok && data.success) {
        setStatus({
          type: 'success',
          msg: `${isSuperAdminMode ? 'Super Admin' : form.role} account created successfully.`,
        });
        setTimeout(() => {
          navigate(isSuperAdminMode ? '/super-admin/users?tab=super-admins' : '/super-admin/users');
        }, 1200);
      } else {
        setStatus({ type: 'error', msg: data.error || 'Failed to create user account. Please try again.' });
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please try again.' });
    } finally {
      setLoading(false);
    }
  }

  return (
    <SuperAdminLayout pageTitle={isSuperAdminMode ? 'Add Super Admin' : 'Create User'}>
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <Link
              to={isSuperAdminMode ? '/super-admin/users?tab=super-admins' : '/super-admin/users'}
              className="sa-back-link"
            >
              <ArrowLeft size={13} strokeWidth={2} /> Back to Users
            </Link>
            <h1 className="sa-page-h1">
              {isSuperAdminMode ? 'Add Super Admin' : 'Create User Account'}
            </h1>
            <p className="sa-page-sub">
              {isSuperAdminMode
                ? 'Provision a new user with platform-level administrative privileges.'
                : 'Add a new Admin or Analyst to the SOC CoPilot platform.'}
            </p>
          </div>
        </div>

        {/* Exclusion Notice if in standard Admin/Analyst Mode */}
        {!isSuperAdminMode && (
          <div className="sa-info-banner" role="note">
            <Info size={14} strokeWidth={2} style={{ color: '#00ff66', flexShrink: 0 }} />
            <span>
              <strong>Super Admin</strong> account creation is managed separately and is not available through this form.
              Only <strong>ADMIN</strong> and <strong>ANALYST</strong> accounts can be created here. To create a Super Admin, use the{' '}
              <Link to="/super-admin/users?tab=super-admins" style={{ color: 'var(--sa-green-bright)', textDecoration: 'underline' }}>
                Super Admins section
              </Link>.
            </span>
          </div>
        )}

        <div className="sa-card sa-form-card">
          <div className="sa-form-header">
            <div
              className="sa-form-icon"
              style={{
                background: isSuperAdminMode ? 'rgba(0, 255, 136, 0.12)' : 'rgba(0, 230, 118, 0.12)',
                border: isSuperAdminMode ? '1px solid rgba(0, 255, 136, 0.3)' : '1px solid rgba(0, 230, 118, 0.3)',
              }}
            >
              {isSuperAdminMode ? (
                <Shield size={20} strokeWidth={1.8} style={{ color: '#00FF88' }} />
              ) : (
                <UserPlus size={20} strokeWidth={1.8} style={{ color: 'var(--sa-green)' }} />
              )}
            </div>
            <div>
              <h2 className="sa-form-title">
                {isSuperAdminMode ? 'Super Admin Credentials' : 'User Account Details'}
              </h2>
              <p className="sa-form-sub">
                {isSuperAdminMode
                  ? 'Super Admins hold global control across all organizations and platform components.'
                  : 'Specify the user role, client organization, and access parameters.'}
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} noValidate className="sa-form">
            <div className="sa-form-grid">
              <div className="sa-field">
                <label htmlFor="user-name" className="sa-label">
                  Full Name <span className="sa-required">*</span>
                </label>
                <input
                  id="user-name"
                  name="name"
                  type="text"
                  className="sa-input"
                  placeholder="e.g. Jane Smith"
                  value={form.name}
                  onChange={handleChange}
                  required
                  autoComplete="name"
                />
              </div>

              <div className="sa-field">
                <label htmlFor="user-email" className="sa-label">
                  Email Address <span className="sa-required">*</span>
                </label>
                <input
                  id="user-email"
                  name="email"
                  type="email"
                  className="sa-input"
                  placeholder="user@organization.com"
                  value={form.email}
                  onChange={handleChange}
                  required
                  autoComplete="email"
                />
              </div>

              {/* Role Selector: Exactly ADMIN and ANALYST in standard mode, fixed SUPER_ADMIN in SA mode */}
              <div className="sa-field">
                <label htmlFor="user-role" className="sa-label">
                  Role / Position <span className="sa-required">*</span>
                </label>
                {isSuperAdminMode ? (
                  <div
                    style={{
                      height: 40,
                      padding: '0 12px',
                      display: 'flex',
                      alignItems: 'center',
                      background: 'rgba(0, 230, 118, 0.08)',
                      border: '1px solid rgba(0, 230, 118, 0.3)',
                      borderRadius: 'var(--sa-r-input)',
                      gap: 8,
                    }}
                  >
                    <Shield size={14} style={{ color: '#00FF88' }} />
                    <span style={{ fontSize: 13, fontWeight: 700, color: '#00FF88' }}>
                      SUPER_ADMIN
                    </span>
                    <span style={{ fontSize: 10.5, color: 'var(--sa-text-muted)', marginLeft: 'auto' }}>
                      Platform Owner
                    </span>
                  </div>
                ) : (
                  <select
                    id="user-role"
                    name="role"
                    className="sa-input sa-select"
                    value={form.role}
                    onChange={handleChange}
                    required
                  >
                    <option value="ADMIN">ADMIN</option>
                    <option value="ANALYST">ANALYST</option>
                  </select>
                )}
              </div>

              <div className="sa-field">
                <label htmlFor="user-status" className="sa-label">Status</label>
                <select
                  id="user-status"
                  name="status"
                  className="sa-input sa-select"
                  value={form.status}
                  onChange={handleChange}
                >
                  <option value="ACTIVE">ACTIVE</option>
                  <option value="INACTIVE">INACTIVE</option>
                </select>
              </div>

              {!isSuperAdminMode && (
                <div className="sa-field" style={{ gridColumn: '1 / -1' }}>
                  <label htmlFor="user-client" className="sa-label">
                    Client Organization
                  </label>
                  <select
                    id="user-client"
                    name="clientId"
                    className="sa-input sa-select"
                    value={form.clientId}
                    onChange={handleChange}
                  >
                    <option value="">-- Select Client Organization (Optional) --</option>
                    {clients.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                  <span className="sa-field-hint">
                    Assign this user to an active client tenant.
                  </span>
                </div>
              )}

              <div className="sa-field" style={{ gridColumn: '1 / -1' }}>
                <label htmlFor="user-password" className="sa-label">
                  {isSuperAdminMode ? (
                    <>Password <span className="sa-required">*</span></>
                  ) : (
                    <>Initial Password <span style={{ color: 'var(--sa-text-muted)', fontWeight: 400 }}>(Optional)</span></>
                  )}
                </label>
                <input
                  id="user-password"
                  name="password"
                  type="password"
                  className="sa-input"
                  placeholder={
                    isSuperAdminMode
                      ? 'Minimum 8 characters'
                      : 'Leave blank to generate secure initial credential'
                  }
                  value={form.password}
                  onChange={handleChange}
                  autoComplete="new-password"
                />
              </div>
            </div>

            {status && (
              <div
                className={`sa-form-alert ${status.type === 'error' ? 'error' : ''}`}
                style={{
                  background: status.type === 'success' ? 'rgba(0, 230, 118, 0.12)' : undefined,
                  border: status.type === 'success' ? '1px solid rgba(0, 230, 118, 0.35)' : undefined,
                  color: status.type === 'success' ? 'var(--sa-green-bright)' : undefined,
                }}
                role="alert"
              >
                {status.type === 'error' ? <AlertTriangle size={15} /> : <Save size={15} />}
                <span>{status.msg}</span>
              </div>
            )}

            <div className="sa-form-actions">
              <Link
                to={isSuperAdminMode ? '/super-admin/users?tab=super-admins' : '/super-admin/users'}
                className="sa-btn sa-btn-ghost"
              >
                Cancel
              </Link>
              <button type="submit" className="sa-btn sa-btn-primary" disabled={loading}>
                {loading ? (
                  <><span className="sa-spinner" /> Saving…</>
                ) : (
                  <><Save size={14} strokeWidth={2} /> {isSuperAdminMode ? 'Create Super Admin' : 'Create User'}</>
                )}
              </button>
            </div>
          </form>
        </div>
      </div>
    </SuperAdminLayout>
  );
}
