/**
 * AddClientPage.jsx
 * Route: /super-admin/clients/new
 *
 * Form to create a new client organization.
 * Does NOT submit to a backend yet — shows success/error state architecture.
 */
import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Building2, ArrowLeft, Save } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { createClient } from '../../services/superAdminApi';

const STATUS_OPTIONS = ['ACTIVE', 'INACTIVE'];

export default function AddClientPage() {
  const navigate = useNavigate();

  const [form, setForm] = useState({
    name:          '',
    email:         '',
    contactPerson: '',
    contactEmail:  '',
    status:        'ACTIVE',
  });
  const [loading, setLoading] = useState(false);
  const [status, setStatus]   = useState(null); // { type: 'success'|'error', msg }

  function handleChange(e) {
    const { name, value } = e.target;
    setForm((prev) => ({ ...prev, [name]: value }));
  }

  async function handleSubmit(e) {
    e.preventDefault();

    // Basic client-side validation
    if (!form.name.trim()) {
      setStatus({ type: 'error', msg: 'Organization name is required.' });
      return;
    }
    if (!form.email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email.trim())) {
      setStatus({ type: 'error', msg: 'A valid organization email is required.' });
      return;
    }

    setLoading(true);
    setStatus(null);

    try {
      const { ok, data } = await createClient(form);
      if (ok && data.success) {
        setStatus({ type: 'success', msg: 'Client organization created successfully.' });
        setTimeout(() => navigate('/super-admin/clients'), 1500);
      } else {
        setStatus({ type: 'error', msg: data.error || 'Failed to create client. Please try again.' });
      }
    } catch {
      setStatus({ type: 'error', msg: 'Network error. Please check your connection and try again.' });
    } finally {
      setLoading(false);
    }
  }

  return (
    <SuperAdminLayout pageTitle="Add Client">
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <Link to="/super-admin/clients" className="sa-back-link">
              <ArrowLeft size={13} strokeWidth={2} /> Back to Clients
            </Link>
            <h1 className="sa-page-h1">Add Client Organization</h1>
            <p className="sa-page-sub">Register a new organization on the SOC CoPilot platform.</p>
          </div>
        </div>

        <div className="sa-card sa-form-card">
          <div className="sa-form-header">
            <div className="sa-form-icon" style={{ background: '#3b82f614', border: '1px solid #3b82f628' }}>
              <Building2 size={20} strokeWidth={1.8} style={{ color: '#3b82f6' }} />
            </div>
            <div>
              <h2 className="sa-form-title">Organization Details</h2>
              <p className="sa-form-sub">Fill in the organization information below.</p>
            </div>
          </div>

          <form onSubmit={handleSubmit} noValidate className="sa-form">
            <div className="sa-form-grid">
              <div className="sa-field">
                <label htmlFor="client-name" className="sa-label">Organization Name <span className="sa-required">*</span></label>
                <input
                  id="client-name"
                  name="name"
                  type="text"
                  className="sa-input"
                  placeholder="e.g. Acme Corporation"
                  value={form.name}
                  onChange={handleChange}
                  required
                  autoComplete="organization"
                />
              </div>

              <div className="sa-field">
                <label htmlFor="client-email" className="sa-label">Organization Email <span className="sa-required">*</span></label>
                <input
                  id="client-email"
                  name="email"
                  type="email"
                  className="sa-input"
                  placeholder="e.g. security@acme.com"
                  value={form.email}
                  onChange={handleChange}
                  required
                  autoComplete="email"
                />
              </div>

              <div className="sa-field">
                <label htmlFor="client-contact" className="sa-label">Contact Person</label>
                <input
                  id="client-contact"
                  name="contactPerson"
                  type="text"
                  className="sa-input"
                  placeholder="Full name of primary contact"
                  value={form.contactPerson}
                  onChange={handleChange}
                  autoComplete="name"
                />
              </div>

              <div className="sa-field">
                <label htmlFor="client-contact-email" className="sa-label">Contact Email</label>
                <input
                  id="client-contact-email"
                  name="contactEmail"
                  type="email"
                  className="sa-input"
                  placeholder="Contact person's email"
                  value={form.contactEmail}
                  onChange={handleChange}
                  autoComplete="email"
                />
              </div>

              <div className="sa-field">
                <label htmlFor="client-status" className="sa-label">Status</label>
                <select
                  id="client-status"
                  name="status"
                  className="sa-input sa-select"
                  value={form.status}
                  onChange={handleChange}
                >
                  {STATUS_OPTIONS.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>
            </div>

            {status && (
              <div className={`sa-form-status ${status.type}`} role="alert">
                {status.msg}
              </div>
            )}

            <div className="sa-form-actions">
              <Link to="/super-admin/clients" className="sa-btn sa-btn-ghost">
                Cancel
              </Link>
              <button type="submit" className="sa-btn sa-btn-primary" disabled={loading}>
                {loading ? (
                  <><span className="sa-spinner" /> Creating…</>
                ) : (
                  <><Save size={14} strokeWidth={2} /> Create Client</>
                )}
              </button>
            </div>
          </form>
        </div>
      </div>
    </SuperAdminLayout>
  );
}
