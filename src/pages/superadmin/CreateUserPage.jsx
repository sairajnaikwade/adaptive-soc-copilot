/**
 * CreateUserPage.jsx
 * Route: /super-admin/users/new
 *
 * Create ADMIN or ANALYST accounts only.
 * SUPER_ADMIN creation is intentionally excluded from this UI.
 */
import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { UserPlus, ArrowLeft, Save, Info } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { createUser } from '../../services/superAdminApi';

export default function CreateUserPage() {
  const navigate = useNavigate();
  const [form, setForm] = useState({
    name:     '',
    email:    '',
    role:     'ADMIN',
    clientId: '',
    status:   'ACTIVE',
  });
  const [loading, setLoading] = useState(false);
  const [status, setStatus]   = useState(null);

  function handleChange(e) {
    const { name, value } = e.target;
    setForm((prev) => ({ ...prev, [name]: value }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (!form.name.trim())  { setStatus({ type: 'error', msg: 'Full name is required.' }); return; }
    if (!form.email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email.trim())) {
      setStatus({ type: 'error', msg: 'A valid email address is required.' }); return;
    }

    setLoading(true); setStatus(null);
    try {
      const { ok, data } = await createUser(form);
      if (ok && data.success) {
        setStatus({ type: 'success', msg: 'User account created successfully. A verification email will be sent.' });
        setTimeout(() => navigate('/super-admin/users'), 1800);
      } else {
        setStatus({ type: 'error', msg: data.error || 'Failed to create user. Please try again.' });
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please try again.' });
    } finally {
      setLoading(false);
    }
  }

  return (
    <SuperAdminLayout pageTitle="Create User">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <Link to="/super-admin/users" className="sa-back-link">
              <ArrowLeft size={13} strokeWidth={2} /> Back to Users
            </Link>
            <h1 className="sa-page-h1">Create User Account</h1>
            <p className="sa-page-sub">Add a new Admin or Analyst to the SOC CoPilot platform.</p>
          </div>
        </div>

        {/* SUPER_ADMIN exclusion notice */}
        <div className="sa-info-banner" role="note">
          <Info size={14} strokeWidth={2} style={{ color: '#00ff66', flexShrink: 0 }} />
          <span>
            <strong>Super Admin</strong> account creation is managed separately and is not available through this form.
            Only <strong>ADMIN</strong> and <strong>ANALYST</strong> accounts can be created here.
          </span>
        </div>

        <div className="sa-card sa-form-card">
          <div className="sa-form-header">
            <div className="sa-form-icon" style={{ background: '#8b5cf614', border: '1px solid #8b5cf628' }}>
              <UserPlus size={20} strokeWidth={1.8} style={{ color: '#8b5cf6' }} />
            </div>
            <div>
              <h2 className="sa-form-title">User Details</h2>
              <p className="sa-form-sub">The user will receive a verification email upon account creation.</p>
            </div>
          </div>

          <form onSubmit={handleSubmit} noValidate className="sa-form">
            <div className="sa-form-grid">
              <div className="sa-field">
                <label htmlFor="user-name" className="sa-label">Full Name <span className="sa-required">*</span></label>
                <input id="user-name" name="name" type="text" className="sa-input"
                  placeholder="e.g. Jane Smith"
                  value={form.name} onChange={handleChange} required autoComplete="name" />
              </div>

              <div className="sa-field">
                <label htmlFor="user-email" className="sa-label">Email Address <span className="sa-required">*</span></label>
                <input id="user-email" name="email" type="email" className="sa-input"
                  placeholder="user@organization.com"
                  value={form.email} onChange={handleChange} required autoComplete="email" />
              </div>

              <div className="sa-field">
                <label htmlFor="user-role" className="sa-label">Role <span className="sa-required">*</span></label>
                <select id="user-role" name="role" className="sa-input sa-select"
                  value={form.role} onChange={handleChange}>
                  {/* SUPER_ADMIN is intentionally excluded */}
                  <option value="ADMIN">ADMIN</option>
                  <option value="ANALYST">ANALYST</option>
                </select>
              </div>

              <div className="sa-field">
                <label htmlFor="user-client" className="sa-label">Client Organization</label>
                <input id="user-client" name="clientId" type="text" className="sa-input"
                  placeholder="Client ID (coming soon — client selector)"
                  value={form.clientId} onChange={handleChange} />
                <span className="sa-field-hint">Client selection will be available once client management is connected.</span>
              </div>

              <div className="sa-field">
                <label htmlFor="user-status" className="sa-label">Status</label>
                <select id="user-status" name="status" className="sa-input sa-select"
                  value={form.status} onChange={handleChange}>
                  <option value="ACTIVE">ACTIVE</option>
                  <option value="INACTIVE">INACTIVE</option>
                </select>
              </div>
            </div>

            {status && (
              <div className={`sa-form-status ${status.type}`} role="alert">{status.msg}</div>
            )}

            <div className="sa-form-actions">
              <Link to="/super-admin/users" className="sa-btn sa-btn-ghost">Cancel</Link>
              <button type="submit" className="sa-btn sa-btn-primary" disabled={loading}>
                {loading ? <><span className="sa-spinner" /> Creating…</> : <><Save size={14} strokeWidth={2} /> Create User</>}
              </button>
            </div>
          </form>
        </div>
      </div>
    </SuperAdminLayout>
  );
}
