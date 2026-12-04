/**
 * AddClientPage.jsx
 * Route: /super-admin/clients/new
 *
 * Form to create a new client organization on SOC CoPilot.
 * Follows the Client -> Website -> Website Management relationship hierarchy.
 */

import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Building2,
  ArrowLeft,
  Save,
  CheckCircle2,
  PlusCircle,
  Globe,
  Users,
  Shield,
  ArrowRight,
  AlertTriangle,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { createClient } from '../../services/superAdminApi';

const STATUS_OPTIONS = ['ACTIVE', 'INACTIVE'];

export default function AddClientPage() {
  const navigate = useNavigate();

  const [form, setForm] = useState({
    name: '',
    email: '',
    phone: '',
    description: '',
    status: 'ACTIVE',
  });
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState(null); // { type: 'success'|'error', msg }
  const [createdClient, setCreatedClient] = useState(null);

  function handleChange(e) {
    const { name, value } = e.target;
    setForm((prev) => ({ ...prev, [name]: value }));
  }

  async function handleSubmit(e) {
    e.preventDefault();

    // Client-side validation
    if (!form.name.trim()) {
      setStatus({ type: 'error', msg: 'Client Organization name is required.' });
      return;
    }
    if (!form.email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email.trim())) {
      setStatus({ type: 'error', msg: 'A valid organization email is required.' });
      return;
    }

    setLoading(true);
    setStatus(null);

    try {
      const payload = {
        name: form.name.trim(),
        email: form.email.trim(),
        phone: form.phone.trim(),
        description: form.description.trim(),
        status: form.status,
      };

      const { ok, data } = await createClient(payload);
      if (ok && data.success && data.client) {
        setCreatedClient(data.client);
        setStatus({
          type: 'success',
          msg: `Client organization "${data.client.name}" created successfully.`,
        });
      } else {
        setStatus({
          type: 'error',
          msg: data?.error || 'Failed to create client organization. Please try again.',
        });
      }
    } catch {
      setStatus({
        type: 'error',
        msg: 'Network error. Please check your connection and try again.',
      });
    } finally {
      setLoading(false);
    }
  }

  return (
    <SuperAdminLayout pageTitle="Add Client">
      <div className="sa-page">
        {/* ── Page Heading ── */}
        <div className="sa-page-heading">
          <div>
            <Link
              to="/super-admin/clients"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                color: 'var(--sa-text-sub)',
                textDecoration: 'none',
                fontSize: '0.82rem',
                fontWeight: 600,
                marginBottom: 6,
              }}
            >
              <ArrowLeft size={13} strokeWidth={2.2} />
              <span>Back to Clients</span>
            </Link>
            <h1 className="sa-page-h1">Add Client Organization</h1>
            <p className="sa-page-sub">
              Register a new organization on the SOC CoPilot platform before provisioning websites.
            </p>
          </div>
        </div>

        {/* ── Success Celebration Screen ── */}
        {createdClient ? (
          <div className="sa-card" style={{ maxWidth: 680, margin: '0 auto', textAlign: 'center', padding: '36px 32px' }}>
            <div
              style={{
                width: 54,
                height: 54,
                borderRadius: '50%',
                background: 'rgba(0, 230, 118, 0.15)',
                border: '1px solid rgba(0, 230, 118, 0.4)',
                color: 'var(--sa-green-bright)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                margin: '0 auto 16px',
                boxShadow: '0 0 20px rgba(0, 230, 118, 0.25)',
              }}
            >
              <CheckCircle2 size={30} />
            </div>

            <h2 style={{ fontSize: '1.4rem', fontWeight: 800, color: 'var(--sa-text)', margin: '0 0 6px' }}>
              Client Created Successfully
            </h2>
            <p style={{ color: 'var(--sa-text-sub)', fontSize: '0.9rem', marginBottom: 24 }}>
              The client organization is now ready. You can register websites under this client.
            </p>

            {/* Client Metadata Summary Card */}
            <div
              style={{
                background: 'rgba(1, 7, 4, 0.95)',
                border: '1px solid var(--sa-border)',
                borderRadius: 12,
                padding: '20px 24px',
                textAlign: 'left',
                marginBottom: 28,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
                <div>
                  <div style={{ fontSize: '1.1rem', fontWeight: 700, color: 'var(--sa-text)' }}>
                    {createdClient.name}
                  </div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: 2 }}>
                    {createdClient.email || form.email}
                  </div>
                </div>
                <span className="sa-badge sa-badge-active">
                  {createdClient.status || form.status}
                </span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12, borderTop: '1px solid var(--sa-border-sub)', paddingTop: 14 }}>
                <div>
                  <div style={{ fontSize: '0.7rem', fontWeight: 700, color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Client ID</div>
                  <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.9rem', fontWeight: 700, color: 'var(--sa-green-bright)', marginTop: 2 }}>
                    {createdClient.client_code || 'CLI-001'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.7rem', fontWeight: 700, color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Websites</div>
                  <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.9rem', fontWeight: 700, color: 'var(--sa-text)', marginTop: 2 }}>
                    0
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: '0.7rem', fontWeight: 700, color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>Assigned Users</div>
                  <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.9rem', fontWeight: 700, color: 'var(--sa-text)', marginTop: 2 }}>
                    0
                  </div>
                </div>
              </div>
            </div>

            {/* Next Actions */}
            <div style={{ display: 'flex', gap: 12, justifyContent: 'center' }}>
              <Link
                to={`/super-admin/websites?register=true&client=${createdClient.id}`}
                className="sa-btn sa-btn-primary"
                style={{ padding: '10px 20px', fontSize: '0.88rem' }}
              >
                <PlusCircle size={15} />
                <span>Register Website for this Client</span>
                <ArrowRight size={13} />
              </Link>
              <Link
                to="/super-admin/clients"
                className="sa-btn sa-btn-secondary"
                style={{ padding: '10px 20px', fontSize: '0.88rem' }}
              >
                <span>View All Clients</span>
              </Link>
            </div>
          </div>
        ) : (
          /* ── Client Creation Form ── */
          <div className="sa-card" style={{ maxWidth: 740, margin: '0 auto', padding: '26px 30px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 20, paddingBottom: 14, borderBottom: '1px solid var(--sa-border-sub)' }}>
              <div
                style={{
                  width: 38,
                  height: 38,
                  borderRadius: 10,
                  background: 'rgba(22, 184, 255, 0.12)',
                  border: '1px solid rgba(22, 184, 255, 0.28)',
                  color: '#16B8FF',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                }}
              >
                <Building2 size={20} strokeWidth={2} />
              </div>
              <div>
                <h2 style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--sa-text)', margin: 0 }}>
                  Organization Profile
                </h2>
                <p style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', margin: '2px 0 0' }}>
                  Define organization name and security ownership details.
                </p>
              </div>
            </div>

            <form onSubmit={handleSubmit} noValidate>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                {/* Organization Name */}
                <div>
                  <label style={{ display: 'block', fontSize: '0.78rem', fontWeight: 700, color: 'var(--sa-text-sub)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 6 }}>
                    Organization Name <span style={{ color: 'var(--sa-red)' }}>*</span>
                  </label>
                  <input
                    name="name"
                    type="text"
                    className="sa-input"
                    placeholder="e.g. Sanjivani Education Society or Demo Corp"
                    value={form.name}
                    onChange={handleChange}
                    required
                    style={{ width: '100%', height: 42, padding: '0 14px', fontSize: '0.9rem' }}
                  />
                </div>

                {/* Organization Email & Phone */}
                <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: 14 }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.78rem', fontWeight: 700, color: 'var(--sa-text-sub)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 6 }}>
                      Organization Email <span style={{ color: 'var(--sa-red)' }}>*</span>
                    </label>
                    <input
                      name="email"
                      type="email"
                      className="sa-input"
                      placeholder="e.g. security@organization.edu"
                      value={form.email}
                      onChange={handleChange}
                      required
                      style={{ width: '100%', height: 42, padding: '0 14px', fontSize: '0.9rem' }}
                    />
                  </div>

                  <div>
                    <label style={{ display: 'block', fontSize: '0.78rem', fontWeight: 700, color: 'var(--sa-text-sub)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 6 }}>
                      Phone (Optional)
                    </label>
                    <input
                      name="phone"
                      type="tel"
                      className="sa-input"
                      placeholder="+91 98765 43210"
                      value={form.phone}
                      onChange={handleChange}
                      style={{ width: '100%', height: 42, padding: '0 14px', fontSize: '0.9rem' }}
                    />
                  </div>
                </div>

                {/* Description */}
                <div>
                  <label style={{ display: 'block', fontSize: '0.78rem', fontWeight: 700, color: 'var(--sa-text-sub)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 6 }}>
                    Description / Notes (Optional)
                  </label>
                  <textarea
                    name="description"
                    rows={3}
                    className="sa-input"
                    placeholder="Brief description of the organization and monitored applications..."
                    value={form.description}
                    onChange={handleChange}
                    style={{ width: '100%', padding: '10px 14px', fontSize: '0.88rem', resize: 'vertical' }}
                  />
                </div>

                {/* Status */}
                <div>
                  <label style={{ display: 'block', fontSize: '0.78rem', fontWeight: 700, color: 'var(--sa-text-sub)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: 6 }}>
                    Initial Status
                  </label>
                  <select
                    name="status"
                    className="sa-input sa-select"
                    value={form.status}
                    onChange={handleChange}
                    style={{ width: '100%', height: 42, padding: '0 14px', fontSize: '0.9rem' }}
                  >
                    {STATUS_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s === 'ACTIVE' ? 'Active (Ready for Website Registration)' : 'Inactive'}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Error Banner */}
                {status && status.type === 'error' && (
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      padding: '10px 14px',
                      background: 'rgba(255, 61, 79, 0.1)',
                      border: '1px solid rgba(255, 61, 79, 0.3)',
                      borderRadius: 8,
                      color: '#ff6b7a',
                      fontSize: '0.84rem',
                    }}
                  >
                    <AlertTriangle size={15} />
                    <span>{status.msg}</span>
                  </div>
                )}

                {/* Actions */}
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 10, paddingTop: 16, borderTop: '1px solid var(--sa-border-sub)' }}>
                  <Link to="/super-admin/clients" className="sa-btn sa-btn-secondary">
                    Cancel
                  </Link>
                  <button type="submit" className="sa-btn sa-btn-primary" disabled={loading}>
                    {loading ? (
                      <span>Creating…</span>
                    ) : (
                      <>
                        <Save size={14} />
                        <span>Create Client Organization</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            </form>
          </div>
        )}
      </div>
    </SuperAdminLayout>
  );
}
