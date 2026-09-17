/**
 * RegisterWebsitePage.jsx
 * Route: /super-admin/websites/new
 */
import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Globe, ArrowLeft, Save } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { createWebsite } from '../../services/superAdminApi';

export default function RegisterWebsitePage() {
  const navigate = useNavigate();
  const [form, setForm] = useState({
    name:     '',
    url:      '',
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
    if (!form.name.trim()) { setStatus({ type: 'error', msg: 'Website name is required.' }); return; }
    if (!form.url.trim())  { setStatus({ type: 'error', msg: 'Website URL is required.' });  return; }

    setLoading(true); setStatus(null);
    try {
      const { ok, data } = await createWebsite(form);
      if (ok && data.success) {
        setStatus({ type: 'success', msg: 'Website registered successfully.' });
        setTimeout(() => navigate('/super-admin/websites'), 1500);
      } else {
        setStatus({ type: 'error', msg: data.error || 'Failed to register website.' });
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please try again.' });
    } finally {
      setLoading(false);
    }
  }

  return (
    <SuperAdminLayout pageTitle="Register Website">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <Link to="/super-admin/websites" className="sa-back-link">
              <ArrowLeft size={13} strokeWidth={2} /> Back to Websites
            </Link>
            <h1 className="sa-page-h1">Register Website</h1>
            <p className="sa-page-sub">Add a website for SOC CoPilot security monitoring.</p>
          </div>
        </div>

        <div className="sa-card sa-form-card">
          <div className="sa-form-header">
            <div className="sa-form-icon" style={{ background: '#06b6d414', border: '1px solid #06b6d428' }}>
              <Globe size={20} strokeWidth={1.8} style={{ color: '#06b6d4' }} />
            </div>
            <div>
              <h2 className="sa-form-title">Website Details</h2>
              <p className="sa-form-sub">Provide information about the website to monitor.</p>
            </div>
          </div>

          <form onSubmit={handleSubmit} noValidate className="sa-form">
            <div className="sa-form-grid">
              <div className="sa-field">
                <label htmlFor="website-name" className="sa-label">Website Name <span className="sa-required">*</span></label>
                <input id="website-name" name="name" type="text" className="sa-input"
                  placeholder="e.g. Acme Customer Portal"
                  value={form.name} onChange={handleChange} required />
              </div>

              <div className="sa-field">
                <label htmlFor="website-url" className="sa-label">Website URL <span className="sa-required">*</span></label>
                <input id="website-url" name="url" type="url" className="sa-input"
                  placeholder="https://example.com"
                  value={form.url} onChange={handleChange} required />
              </div>

              <div className="sa-field">
                <label htmlFor="website-client" className="sa-label">Client Organization</label>
                <input id="website-client" name="clientId" type="text" className="sa-input"
                  placeholder="Client ID or select from list (coming soon)"
                  value={form.clientId} onChange={handleChange} />
                <span className="sa-field-hint">Client selection will be available once client management is connected.</span>
              </div>

              <div className="sa-field">
                <label htmlFor="website-status" className="sa-label">Status</label>
                <select id="website-status" name="status" className="sa-input sa-select"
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
              <Link to="/super-admin/websites" className="sa-btn sa-btn-ghost">Cancel</Link>
              <button type="submit" className="sa-btn sa-btn-primary" disabled={loading}>
                {loading ? <><span className="sa-spinner" /> Registering…</> : <><Save size={14} strokeWidth={2} /> Register Website</>}
              </button>
            </div>
          </form>
        </div>
      </div>
    </SuperAdminLayout>
  );
}
