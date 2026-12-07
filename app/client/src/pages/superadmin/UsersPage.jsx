/**
 * UsersPage.jsx
 * Route: /super-admin/users
 *
 * SOC CoPilot Platform User Management
 *
 * UX Architecture:
 * - TAB 1: "Admins & Analysts" — Combines Client Admins and Security Analysts with role indicators and "+ Add User"
 * - TAB 2: "Super Admins" — Dedicated Platform Super Admin management with "+ Add Super Admin" and safety enforcement
 */
import React, { useEffect, useState, useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Users,
  Shield,
  UserPlus,
  ShieldAlert,
  Search,
  X,
  CheckCircle2,
  AlertTriangle,
  Lock,
  Building2,
  Trash2,
  ShieldCheck,
  ShieldOff,
  Eye,
  Info,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import {
  fetchUsers,
  fetchClients,
  createUser,
  enableUser,
  disableUser,
  deleteUser,
} from '../../services/superAdminApi';
import { getSessionUser } from '../../services/authApi';

/* ─────────────────────────────────────────────────────────
   Confirm Modal Component
   ───────────────────────────────────────────────────────── */
function ConfirmModal({ title, message, confirmText, confirmStyle = 'primary', onConfirm, onCancel }) {
  return (
    <div className="sa-modal-overlay" role="dialog" aria-modal="true" onClick={onCancel}>
      <div className="sa-modal sa-confirm-dialog" onClick={(e) => e.stopPropagation()}>
        <div className="sa-modal-header" style={{ padding: '16px 20px', borderBottom: '1px solid var(--sa-border-sub)' }}>
          <h3 className="sa-modal-title" style={{ fontSize: '15px' }}>{title}</h3>
          <button className="sa-modal-close" onClick={onCancel} aria-label="Close modal"><X size={16} /></button>
        </div>
        <div className="sa-modal-body" style={{ padding: '20px' }}>
          <p style={{ color: 'var(--sa-text-sub)', fontSize: '13px', lineHeight: '1.5', margin: 0 }}>
            {message}
          </p>
        </div>
        <div className="sa-modal-footer" style={{ padding: '14px 20px', gap: 10 }}>
          <button type="button" className="sa-btn sa-btn-ghost sa-btn-sm" onClick={onCancel}>Cancel</button>
          <button
            type="button"
            className={`sa-btn ${confirmStyle === 'danger' ? 'sa-btn-danger' : 'sa-btn-primary'} sa-btn-sm`}
            onClick={onConfirm}
          >
            {confirmText || 'Confirm'}
          </button>
        </div>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   Add User Modal (Admins & Analysts)
   ───────────────────────────────────────────────────────── */
function AddUserModal({ clients, isOpen, onClose, onSuccess }) {
  const [form, setForm] = useState({
    name: '',
    email: '',
    role: 'ADMIN',
    clientId: '',
    status: 'ACTIVE',
    password: '',
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  if (!isOpen) return null;

  function handleChange(e) {
    const { name, value } = e.target;
    setForm((prev) => ({ ...prev, [name]: value }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);

    const cleanName = form.name.trim();
    const cleanEmail = form.email.trim();

    if (!cleanName) {
      setError('Full name is required.');
      return;
    }
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      setError('A valid email address is required.');
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        name: cleanName,
        email: cleanEmail,
        role: form.role, // strictly 'ADMIN' or 'ANALYST'
        clientId: form.clientId || null,
        status: form.status,
        password: form.password ? form.password.trim() : undefined,
      };

      const { ok, data } = await createUser(payload);
      if (ok && data.success) {
        onSuccess(data.message || `User account created successfully.`);
        onClose();
      } else {
        setError(data.error || 'Failed to create user account.');
      }
    } catch {
      setError('Network error. Please try again.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="sa-modal-overlay" role="dialog" aria-modal="true" onClick={onClose}>
      <div className="sa-modal" style={{ maxWidth: 540 }} onClick={(e) => e.stopPropagation()}>
        <div className="sa-modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div
              style={{
                width: 36,
                height: 36,
                borderRadius: 9,
                background: 'rgba(0, 230, 118, 0.12)',
                border: '1px solid rgba(0, 230, 118, 0.28)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--sa-green)',
              }}
            >
              <UserPlus size={18} strokeWidth={2} />
            </div>
            <div>
              <h2 className="sa-modal-title">Create User Account</h2>
              <p className="sa-modal-sub">Add a new Admin or Analyst to a client organization.</p>
            </div>
          </div>
          <button className="sa-modal-close" onClick={onClose} aria-label="Close dialog">
            <X size={16} />
          </button>
        </div>

        <form onSubmit={handleSubmit} noValidate>
          <div className="sa-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {error && (
              <div className="sa-form-alert error" role="alert">
                <AlertTriangle size={15} style={{ flexShrink: 0 }} />
                <span>{error}</span>
              </div>
            )}

            <div className="sa-field">
              <label htmlFor="modal-user-name" className="sa-label">
                Full Name <span className="sa-required">*</span>
              </label>
              <input
                id="modal-user-name"
                name="name"
                type="text"
                className="sa-input"
                placeholder="e.g. John Doe"
                value={form.name}
                onChange={handleChange}
                required
                autoFocus
              />
            </div>

            <div className="sa-field">
              <label htmlFor="modal-user-email" className="sa-label">
                Email Address <span className="sa-required">*</span>
              </label>
              <input
                id="modal-user-email"
                name="email"
                type="email"
                className="sa-input"
                placeholder="e.g. analyst@organization.com"
                value={form.email}
                onChange={handleChange}
                required
              />
            </div>

            <div className="sa-form-grid">
              <div className="sa-field">
                <label htmlFor="modal-user-role" className="sa-label">
                  Role / Position <span className="sa-required">*</span>
                </label>
                <select
                  id="modal-user-role"
                  name="role"
                  className="sa-input sa-select"
                  value={form.role}
                  onChange={handleChange}
                  required
                >
                  <option value="ADMIN">ADMIN</option>
                  <option value="ANALYST">ANALYST</option>
                </select>
                <span className="sa-field-hint">Defines permissions for organization monitoring and management.</span>
              </div>

              <div className="sa-field">
                <label htmlFor="modal-user-status" className="sa-label">Status</label>
                <select
                  id="modal-user-status"
                  name="status"
                  className="sa-input sa-select"
                  value={form.status}
                  onChange={handleChange}
                >
                  <option value="ACTIVE">ACTIVE</option>
                  <option value="INACTIVE">INACTIVE</option>
                </select>
              </div>
            </div>

            <div className="sa-field">
              <label htmlFor="modal-user-client" className="sa-label">
                Client Organization
              </label>
              <select
                id="modal-user-client"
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
              <span className="sa-field-hint">Assign this user to a monitored client organization.</span>
            </div>

            <div className="sa-field">
              <label htmlFor="modal-user-password" className="sa-label">
                Initial Password <span style={{ color: 'var(--sa-text-muted)', fontWeight: 400 }}>(Optional)</span>
              </label>
              <input
                id="modal-user-password"
                name="password"
                type="password"
                className="sa-input"
                placeholder="Leave blank to generate temporary login credential"
                value={form.password}
                onChange={handleChange}
                autoComplete="new-password"
              />
            </div>
          </div>

          <div className="sa-modal-footer">
            <button type="button" className="sa-btn sa-btn-ghost" onClick={onClose} disabled={submitting}>
              Cancel
            </button>
            <button type="submit" className="sa-btn sa-btn-primary" disabled={submitting}>
              {submitting ? (
                <><span className="sa-spinner" /> Creating…</>
              ) : (
                <><UserPlus size={14} strokeWidth={2} /> Create User</>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   Add Super Admin Modal (Dedicated Platform Super Admin)
   ───────────────────────────────────────────────────────── */
function AddSuperAdminModal({ isOpen, onClose, onSuccess }) {
  const [form, setForm] = useState({
    name: '',
    email: '',
    password: '',
    status: 'ACTIVE',
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  if (!isOpen) return null;

  function handleChange(e) {
    const { name, value } = e.target;
    setForm((prev) => ({ ...prev, [name]: value }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);

    const cleanName = form.name.trim();
    const cleanEmail = form.email.trim();
    const cleanPassword = form.password.trim();

    if (!cleanName) {
      setError('Full name is required.');
      return;
    }
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      setError('A valid email address is required.');
      return;
    }
    if (!cleanPassword || cleanPassword.length < 8) {
      setError('Password must be at least 8 characters long for Super Admin accounts.');
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        name: cleanName,
        email: cleanEmail,
        role: 'SUPER_ADMIN', // fixed automatically
        status: form.status,
        password: cleanPassword,
        client_id: null,
      };

      const { ok, data } = await createUser(payload);
      if (ok && data.success) {
        onSuccess(data.message || 'Super Admin account provisioned successfully.');
        onClose();
      } else {
        setError(data.error || 'Failed to create Super Admin account.');
      }
    } catch {
      setError('Network error. Please try again.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="sa-modal-overlay" role="dialog" aria-modal="true" onClick={onClose}>
      <div className="sa-modal" style={{ maxWidth: 540 }} onClick={(e) => e.stopPropagation()}>
        <div className="sa-modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div
              style={{
                width: 36,
                height: 36,
                borderRadius: 9,
                background: 'rgba(0, 255, 136, 0.12)',
                border: '1px solid rgba(0, 255, 136, 0.32)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#00FF88',
              }}
            >
              <Shield size={18} strokeWidth={2} />
            </div>
            <div>
              <h2 className="sa-modal-title">Add Super Admin</h2>
              <p className="sa-modal-sub">Provision a user with platform-level administrative access.</p>
            </div>
          </div>
          <button className="sa-modal-close" onClick={onClose} aria-label="Close dialog">
            <X size={16} />
          </button>
        </div>

        <form onSubmit={handleSubmit} noValidate>
          <div className="sa-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {/* Super Admin Privileges Callout */}
            <div className="sa-super-admin-banner">
              <ShieldAlert size={18} style={{ color: '#00FF88', flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>Root Administrator Account:</strong> Super Admins possess unrestricted access across all client organizations, website integrations, API keys, platform configuration, and system logs.
              </div>
            </div>

            {error && (
              <div className="sa-form-alert error" role="alert">
                <AlertTriangle size={15} style={{ flexShrink: 0 }} />
                <span>{error}</span>
              </div>
            )}

            <div className="sa-field">
              <label htmlFor="modal-sa-name" className="sa-label">
                Full Name <span className="sa-required">*</span>
              </label>
              <input
                id="modal-sa-name"
                name="name"
                type="text"
                className="sa-input"
                placeholder="e.g. Alex Mercer"
                value={form.name}
                onChange={handleChange}
                required
                autoFocus
              />
            </div>

            <div className="sa-field">
              <label htmlFor="modal-sa-email" className="sa-label">
                Email Address <span className="sa-required">*</span>
              </label>
              <input
                id="modal-sa-email"
                name="email"
                type="email"
                className="sa-input"
                placeholder="e.g. superadmin@platform.com"
                value={form.email}
                onChange={handleChange}
                required
              />
            </div>

            <div className="sa-form-grid">
              <div className="sa-field">
                <label className="sa-label">Role / Position</label>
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
                  <span style={{ fontSize: 12.5, fontWeight: 700, color: '#00FF88', letterSpacing: '0.04em' }}>
                    SUPER_ADMIN
                  </span>
                  <span style={{ fontSize: 10, color: 'var(--sa-text-muted)', marginLeft: 'auto' }}>
                    Fixed Role
                  </span>
                </div>
              </div>

              <div className="sa-field">
                <label htmlFor="modal-sa-status" className="sa-label">Status</label>
                <select
                  id="modal-sa-status"
                  name="status"
                  className="sa-input sa-select"
                  value={form.status}
                  onChange={handleChange}
                >
                  <option value="ACTIVE">ACTIVE</option>
                  <option value="INACTIVE">INACTIVE</option>
                </select>
              </div>
            </div>

            <div className="sa-field">
              <label htmlFor="modal-sa-password" className="sa-label">
                Password <span className="sa-required">*</span>
              </label>
              <input
                id="modal-sa-password"
                name="password"
                type="password"
                className="sa-input"
                placeholder="Minimum 8 characters"
                value={form.password}
                onChange={handleChange}
                required
                autoComplete="new-password"
              />
              <span className="sa-field-hint">Super Admin password will be securely hashed with bcrypt (12 salt rounds).</span>
            </div>
          </div>

          <div className="sa-modal-footer">
            <button type="button" className="sa-btn sa-btn-ghost" onClick={onClose} disabled={submitting}>
              Cancel
            </button>
            <button type="submit" className="sa-btn sa-btn-primary" disabled={submitting}>
              {submitting ? (
                <><span className="sa-spinner" /> Provisioning…</>
              ) : (
                <><Shield size={14} strokeWidth={2} /> Create Super Admin</>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   User Detail Drawer Component
   ───────────────────────────────────────────────────────── */
function UserDetailDrawer({ user, onClose, onToggleStatus, onDelete }) {
  if (!user) return null;

  return (
    <div className="sa-drawer-overlay" role="dialog" aria-modal="true" onClick={onClose}>
      <div className="sa-drawer" onClick={(e) => e.stopPropagation()}>
        <div className="sa-drawer-header">
          <div>
            <h2 className="sa-drawer-title">{user.name}</h2>
            <p className="sa-drawer-sub">
              {user.role === 'SUPER_ADMIN' ? 'Platform Administrator' : (user.client_name || 'Client Organization')} &middot;{' '}
              <span className={`sa-badge ${user.role === 'SUPER_ADMIN' ? 'green' : user.role === 'ADMIN' ? 'amber' : 'cyan'}`}>
                {user.role}
              </span>
            </p>
          </div>
          <button className="sa-icon-btn" onClick={onClose} aria-label="Close drawer"><X size={16} /></button>
        </div>

        <div className="sa-drawer-body">
          <div className="sa-drawer-detail-grid">
            <div className="sa-drawer-detail-item">
              <span className="sa-drawer-meta-label">Email Address</span>
              <span className="sa-mono" style={{ fontSize: 12 }}>{user.email}</span>
            </div>
            <div className="sa-drawer-detail-item">
              <span className="sa-drawer-meta-label">Role</span>
              <span className={`sa-badge ${user.role === 'SUPER_ADMIN' ? 'green' : user.role === 'ADMIN' ? 'amber' : 'cyan'}`}>
                {user.role}
              </span>
            </div>
            <div className="sa-drawer-detail-item">
              <span className="sa-drawer-meta-label">Organization</span>
              <span>{user.role === 'SUPER_ADMIN' ? 'Global Platform (All Tenants)' : (user.client_name || 'Unassigned')}</span>
            </div>
            <div className="sa-drawer-detail-item">
              <span className="sa-drawer-meta-label">Status</span>
              <span className={`sa-badge ${user.is_active ? 'green' : 'red'}`}>
                {user.is_active ? 'ACTIVE' : 'INACTIVE'}
              </span>
            </div>
            <div className="sa-drawer-detail-item">
              <span className="sa-drawer-meta-label">Account Created</span>
              <span style={{ fontSize: 12 }}>{user.created_at ? new Date(user.created_at).toLocaleString() : '--'}</span>
            </div>
            <div className="sa-drawer-detail-item">
              <span className="sa-drawer-meta-label">Last Login</span>
              <span style={{ fontSize: 12 }}>{user.last_login_at ? new Date(user.last_login_at).toLocaleString() : 'Never'}</span>
            </div>
            <div className="sa-drawer-detail-item">
              <span className="sa-drawer-meta-label">Password Security</span>
              <span className="sa-security-note"><Lock size={11} /> bcrypt-hashed (12 rounds) &middot; Never displayed</span>
            </div>
          </div>

          <div className="sa-drawer-section" style={{ marginTop: 24 }}>
            <h3 className="sa-drawer-section-title">Account Controls</h3>
            <div className="sa-drawer-action-grid">
              {user.is_active ? (
                <button
                  type="button"
                  className="sa-action-tile sa-action-tile--danger"
                  onClick={() => onToggleStatus(user, false)}
                >
                  <ShieldOff size={16} />
                  <span>Disable Account</span>
                </button>
              ) : (
                <button
                  type="button"
                  className="sa-action-tile"
                  onClick={() => onToggleStatus(user, true)}
                >
                  <ShieldCheck size={16} style={{ color: 'var(--sa-green)' }} />
                  <span>Enable Account</span>
                </button>
              )}

              <button
                type="button"
                className="sa-action-tile sa-action-tile--danger"
                onClick={() => onDelete(user)}
              >
                <Trash2 size={16} />
                <span>Delete Account</span>
              </button>
            </div>
          </div>

          <div className="sa-drawer-actions" style={{ marginTop: 16 }}>
            <button type="button" className="sa-btn sa-btn-ghost sa-btn-sm" onClick={onClose}>Close</button>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ─────────────────────────────────────────────────────────
   Main Users Page
   ───────────────────────────────────────────────────────── */
export default function UsersPage({ filter: defaultRoleFilter }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const sessionUser = getSessionUser();

  // Tab state: 'admins-analysts' (default) or 'super-admins'
  const initialTab = searchParams.get('tab') === 'super-admins' ? 'super-admins' : 'admins-analysts';
  const [activeTab, setActiveTab] = useState(initialTab);

  const [users, setUsers] = useState([]);
  const [clients, setClients] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Modals & Drawers
  const [isAddUserOpen, setIsAddUserOpen] = useState(false);
  const [isAddSuperAdminOpen, setIsAddSuperAdminOpen] = useState(false);
  const [selectedUser, setSelectedUser] = useState(null);
  const [confirmDialog, setConfirmDialog] = useState(null);
  const [toast, setToast] = useState(null);

  // Filters inside Tab 1 (Admins & Analysts)
  const [searchAdmins, setSearchAdmins] = useState('');
  const [roleFilter, setRoleFilter] = useState('All'); // 'All', 'ADMIN', 'ANALYST'
  const [statusFilterAdmins, setStatusFilterAdmins] = useState('All'); // 'All', 'ACTIVE', 'INACTIVE'

  // Filters inside Tab 2 (Super Admins)
  const [searchSuper, setSearchSuper] = useState('');
  const [statusFilterSuper, setStatusFilterSuper] = useState('All'); // 'All', 'ACTIVE', 'INACTIVE'

  function showToast(msg, type = 'success') {
    setToast({ msg, type });
    setTimeout(() => setToast(null), 3500);
  }

  async function loadData() {
    setLoading(true);
    setError(null);
    try {
      const [usersRes, clientsRes] = await Promise.all([
        fetchUsers(),
        fetchClients(),
      ]);

      if (usersRes.ok && usersRes.data.success) {
        setUsers(usersRes.data.users || []);
      } else {
        setError(usersRes.data.error || 'Failed to load user accounts.');
      }

      if (clientsRes.ok && clientsRes.data.success) {
        setClients(clientsRes.data.clients || []);
      }
    } catch {
      setError('Network error. Please check server connection.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, []);

  function handleTabChange(tab) {
    setActiveTab(tab);
    setSearchParams(tab === 'super-admins' ? { tab: 'super-admins' } : {});
  }

  /* Status Toggle */
  function promptToggleStatus(targetUser, enable) {
    const actionName = enable ? 'Enable' : 'Disable';
    setConfirmDialog({
      title: `${actionName} User Account`,
      message: `Are you sure you want to ${actionName.toLowerCase()} the account for ${targetUser.name} (${targetUser.email})?`,
      confirmText: `${actionName} Account`,
      confirmStyle: enable ? 'primary' : 'danger',
      onConfirm: async () => {
        setConfirmDialog(null);
        try {
          const res = enable ? await enableUser(targetUser.id) : await disableUser(targetUser.id);
          if (res.ok && res.data.success) {
            showToast(res.data.message || `Account successfully ${enable ? 'enabled' : 'disabled'}.`);
            await loadData();
            if (selectedUser && selectedUser.id === targetUser.id) {
              setSelectedUser((prev) => ({ ...prev, is_active: enable }));
            }
          } else {
            showToast(res.data.error || `Failed to ${actionName.toLowerCase()} account.`, 'error');
          }
        } catch {
          showToast('Network error while updating account.', 'error');
        }
      },
    });
  }

  /* Delete User */
  function promptDeleteUser(targetUser) {
    setConfirmDialog({
      title: 'Delete User Account',
      message: `Are you sure you want to permanently delete ${targetUser.name} (${targetUser.email})? This action cannot be undone.`,
      confirmText: 'Delete User',
      confirmStyle: 'danger',
      onConfirm: async () => {
        setConfirmDialog(null);
        try {
          const res = await deleteUser(targetUser.id);
          if (res.ok && res.data.success) {
            showToast(res.data.message || `User account permanently deleted.`);
            if (selectedUser && selectedUser.id === targetUser.id) {
              setSelectedUser(null);
            }
            await loadData();
          } else {
            showToast(res.data.error || 'Failed to delete account.', 'error');
          }
        } catch {
          showToast('Network error while deleting account.', 'error');
        }
      },
    });
  }

  // Filtered lists
  const adminAnalystUsers = useMemo(() => {
    return users.filter((u) => u.role === 'ADMIN' || u.role === 'ANALYST');
  }, [users]);

  const superAdminUsers = useMemo(() => {
    return users.filter((u) => u.role === 'SUPER_ADMIN');
  }, [users]);

  const filteredAdminsAnalysts = useMemo(() => {
    return adminAnalystUsers.filter((u) => {
      const q = searchAdmins.trim().toLowerCase();
      const matchSearch =
        !q ||
        (u.name && u.name.toLowerCase().includes(q)) ||
        (u.email && u.email.toLowerCase().includes(q)) ||
        (u.client_name && u.client_name.toLowerCase().includes(q));

      const matchRole = roleFilter === 'All' || u.role === roleFilter;
      const matchStatus =
        statusFilterAdmins === 'All' ||
        (statusFilterAdmins === 'ACTIVE' && u.is_active) ||
        (statusFilterAdmins === 'INACTIVE' && !u.is_active);

      return matchSearch && matchRole && matchStatus;
    });
  }, [adminAnalystUsers, searchAdmins, roleFilter, statusFilterAdmins]);

  const filteredSuperAdmins = useMemo(() => {
    return superAdminUsers.filter((u) => {
      const q = searchSuper.trim().toLowerCase();
      const matchSearch =
        !q ||
        (u.name && u.name.toLowerCase().includes(q)) ||
        (u.email && u.email.toLowerCase().includes(q));

      const matchStatus =
        statusFilterSuper === 'All' ||
        (statusFilterSuper === 'ACTIVE' && u.is_active) ||
        (statusFilterSuper === 'INACTIVE' && !u.is_active);

      return matchSearch && matchStatus;
    });
  }, [superAdminUsers, searchSuper, statusFilterSuper]);

  return (
    <SuperAdminLayout pageTitle="User Management">
      <div className="sa-page">
        {/* Page Top Heading */}
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">User Management</h1>
            <p className="sa-page-sub">
              Manage organization administrators, security analysts, and platform super administrators.
            </p>
          </div>
        </div>

        {/* ── TWO MAIN TABS ─────────────────────────────────── */}
        <div className="sa-tabs-container">
          <div className="sa-tab-nav" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'admins-analysts'}
              className={`sa-tab-btn ${activeTab === 'admins-analysts' ? 'active' : ''}`}
              onClick={() => handleTabChange('admins-analysts')}
            >
              <Users size={15} strokeWidth={2} />
              <span>Admins &amp; Analysts</span>
              <span className="sa-tab-count">{adminAnalystUsers.length}</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'super-admins'}
              className={`sa-tab-btn ${activeTab === 'super-admins' ? 'active--super' : ''}`}
              onClick={() => handleTabChange('super-admins')}
            >
              <Shield size={15} strokeWidth={2} />
              <span>Super Admins</span>
              <span className="sa-tab-count">{superAdminUsers.length}</span>
            </button>
          </div>

          {/* Primary Action Button (Scoped to active tab) */}
          {activeTab === 'admins-analysts' ? (
            <button
              type="button"
              className="sa-btn sa-btn-primary"
              onClick={() => setIsAddUserOpen(true)}
            >
              <UserPlus size={14} strokeWidth={2} />
              <span>+ Add User</span>
            </button>
          ) : (
            <button
              type="button"
              className="sa-btn sa-btn-primary"
              onClick={() => setIsAddSuperAdminOpen(true)}
            >
              <Shield size={14} strokeWidth={2} />
              <span>+ Add Super Admin</span>
            </button>
          )}
        </div>

        {/* ════════════════════════════════════════════════════════
            TAB 1: ADMINS & ANALYSTS
            ════════════════════════════════════════════════════════ */}
        {activeTab === 'admins-analysts' && (
          <div className="sa-tab-content">
            {/* Quick KPI Bar for Admins & Analysts */}
            <div className="sa-metrics-grid">
              <div className="sa-metric-card" style={{ '--card-accent': '#00E676' }}>
                <div className="sa-metric-icon" style={{ background: '#00E67618', border: '1px solid #00E67630' }}>
                  <Users size={19} strokeWidth={1.8} style={{ color: '#00E676' }} />
                </div>
                <div className="sa-metric-body">
                  <div className="sa-metric-label">Total Users</div>
                  <div className="sa-metric-value" style={{ color: '#00E676' }}>
                    {adminAnalystUsers.length}
                  </div>
                </div>
              </div>

              <div className="sa-metric-card" style={{ '--card-accent': '#FFB020' }}>
                <div className="sa-metric-icon" style={{ background: '#FFB02018', border: '1px solid #FFB02030' }}>
                  <Building2 size={19} strokeWidth={1.8} style={{ color: '#FFB020' }} />
                </div>
                <div className="sa-metric-body">
                  <div className="sa-metric-label">Client Admins</div>
                  <div className="sa-metric-value" style={{ color: '#FFB020' }}>
                    {adminAnalystUsers.filter((u) => u.role === 'ADMIN').length}
                  </div>
                </div>
              </div>

              <div className="sa-metric-card" style={{ '--card-accent': '#16B8FF' }}>
                <div className="sa-metric-icon" style={{ background: '#16B8FF18', border: '1px solid #16B8FF30' }}>
                  <ShieldCheck size={19} strokeWidth={1.8} style={{ color: '#16B8FF' }} />
                </div>
                <div className="sa-metric-body">
                  <div className="sa-metric-label">Security Analysts</div>
                  <div className="sa-metric-value" style={{ color: '#16B8FF' }}>
                    {adminAnalystUsers.filter((u) => u.role === 'ANALYST').length}
                  </div>
                </div>
              </div>

              <div className="sa-metric-card" style={{ '--card-accent': '#9B5CFF' }}>
                <div className="sa-metric-icon" style={{ background: '#9B5CFF18', border: '1px solid #9B5CFF30' }}>
                  <CheckCircle2 size={19} strokeWidth={1.8} style={{ color: '#9B5CFF' }} />
                </div>
                <div className="sa-metric-body">
                  <div className="sa-metric-label">Active Accounts</div>
                  <div className="sa-metric-value" style={{ color: '#9B5CFF' }}>
                    {adminAnalystUsers.filter((u) => u.is_active).length}
                  </div>
                </div>
              </div>
            </div>

            {/* Filters Row */}
            <div className="sa-card sa-filters-row" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
              <div className="sa-search-wrap" style={{ flex: 1, minWidth: 260 }}>
                <Search size={14} strokeWidth={2} className="sa-search-icon" />
                <input
                  type="text"
                  className="sa-search-input"
                  placeholder="Search by name, email, or client organization…"
                  value={searchAdmins}
                  onChange={(e) => setSearchAdmins(e.target.value)}
                  aria-label="Search admins and analysts"
                />
                {searchAdmins && (
                  <button className="sa-clear-search" onClick={() => setSearchAdmins('')} aria-label="Clear search">
                    <X size={13} />
                  </button>
                )}
              </div>

              <div className="sa-filter-selects" style={{ display: 'flex', gap: 10 }}>
                <select
                  className="sa-input sa-select sa-filter-select"
                  value={roleFilter}
                  onChange={(e) => setRoleFilter(e.target.value)}
                  aria-label="Filter by role"
                >
                  <option value="All">All Roles (Admin &amp; Analyst)</option>
                  <option value="ADMIN">ADMIN</option>
                  <option value="ANALYST">ANALYST</option>
                </select>

                <select
                  className="sa-input sa-select sa-filter-select"
                  value={statusFilterAdmins}
                  onChange={(e) => setStatusFilterAdmins(e.target.value)}
                  aria-label="Filter by status"
                >
                  <option value="All">All Statuses</option>
                  <option value="ACTIVE">Active</option>
                  <option value="INACTIVE">Inactive</option>
                </select>
              </div>
            </div>

            {/* Admins & Analysts Table Card */}
            <div className="sa-card" style={{ padding: 0 }}>
              {loading && <div className="sa-loading-row">Loading user accounts…</div>}
              {error && <div className="sa-error-row">{error}</div>}

              {!loading && !error && filteredAdminsAnalysts.length === 0 && (
                <div className="sa-empty-state">
                  <Users size={32} strokeWidth={1.2} className="sa-empty-icon" />
                  <p>No Admin or Analyst accounts found.</p>
                  <button
                    type="button"
                    className="sa-btn sa-btn-primary"
                    style={{ marginTop: 12 }}
                    onClick={() => setIsAddUserOpen(true)}
                  >
                    <UserPlus size={14} strokeWidth={2} /> Create First User
                  </button>
                </div>
              )}

              {!loading && !error && filteredAdminsAnalysts.length > 0 && (
                <div className="sa-table-wrap" style={{ borderRadius: 'var(--sa-r-card)' }}>
                  <table className="sa-table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Email</th>
                        <th>Role</th>
                        <th>Client Organization</th>
                        <th>Status</th>
                        <th>Created</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAdminsAnalysts.map((u) => (
                        <tr key={u.id}>
                          <td>
                            <div className="sa-table-primary">{u.name}</div>
                          </td>
                          <td>
                            <span className="sa-mono" style={{ fontSize: 12 }}>{u.email}</span>
                          </td>
                          <td>
                            <span className={`sa-badge ${u.role === 'ADMIN' ? 'amber' : 'cyan'}`}>
                              {u.role}
                            </span>
                          </td>
                          <td>
                            {u.client_name ? (
                              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                                <Building2 size={12} style={{ color: 'var(--sa-text-muted)' }} />
                                {u.client_name}
                              </span>
                            ) : (
                              <span style={{ color: 'var(--sa-text-muted)' }}>--</span>
                            )}
                          </td>
                          <td>
                            <span className={`sa-badge ${u.is_active ? 'green' : 'gray'}`}>
                              {u.is_active ? 'ACTIVE' : 'INACTIVE'}
                            </span>
                          </td>
                          <td style={{ fontSize: 11.5, color: 'var(--sa-text-muted)', whiteSpace: 'nowrap' }}>
                            {u.created_at ? new Date(u.created_at).toLocaleDateString() : '--'}
                          </td>
                          <td>
                            <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                              <button
                                type="button"
                                className="sa-table-icon-btn"
                                onClick={() => setSelectedUser(u)}
                                title="View details"
                                aria-label="View user details"
                              >
                                <Eye size={13} />
                              </button>

                              {u.is_active ? (
                                <button
                                  type="button"
                                  className="sa-table-icon-btn"
                                  onClick={() => promptToggleStatus(u, false)}
                                  title="Disable account"
                                  aria-label="Disable account"
                                >
                                  <ShieldOff size={13} style={{ color: 'var(--sa-red)' }} />
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="sa-table-icon-btn"
                                  onClick={() => promptToggleStatus(u, true)}
                                  title="Enable account"
                                  aria-label="Enable account"
                                >
                                  <ShieldCheck size={13} style={{ color: 'var(--sa-green)' }} />
                                </button>
                              )}

                              <button
                                type="button"
                                className="sa-table-icon-btn"
                                onClick={() => promptDeleteUser(u)}
                                title="Delete account"
                                aria-label="Delete user"
                              >
                                <Trash2 size={13} style={{ color: 'var(--sa-text-muted)' }} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ════════════════════════════════════════════════════════
            TAB 2: SUPER ADMINS
            ════════════════════════════════════════════════════════ */}
        {activeTab === 'super-admins' && (
          <div className="sa-tab-content">
            {/* Super Admin Explanation Banner */}
            <div className="sa-super-admin-banner">
              <Info size={18} style={{ color: '#00FF88', flexShrink: 0, marginTop: 1 }} />
              <div>
                <strong style={{ color: '#00FF88' }}>Super Admins</strong> hold cross-tenant platform ownership and administrative authority.
                They manage client registrations, websites, cryptographic API credentials, system configurations, and platform health.
                Super Admin management is strictly separated from tenant-level operations.
              </div>
            </div>

            {/* Quick KPI Bar for Super Admins */}
            <div className="sa-metrics-grid" style={{ gridTemplateColumns: 'repeat(3, 1fr)' }}>
              <div className="sa-metric-card" style={{ '--card-accent': '#00FF88' }}>
                <div className="sa-metric-icon" style={{ background: '#00FF8818', border: '1px solid #00FF8835' }}>
                  <Shield size={20} strokeWidth={1.8} style={{ color: '#00FF88' }} />
                </div>
                <div className="sa-metric-body">
                  <div className="sa-metric-label">Super Admins</div>
                  <div className="sa-metric-value" style={{ color: '#00FF88' }}>
                    {superAdminUsers.length}
                  </div>
                </div>
              </div>

              <div className="sa-metric-card" style={{ '--card-accent': '#00E676' }}>
                <div className="sa-metric-icon" style={{ background: '#00E67618', border: '1px solid #00E67630' }}>
                  <CheckCircle2 size={20} strokeWidth={1.8} style={{ color: '#00E676' }} />
                </div>
                <div className="sa-metric-body">
                  <div className="sa-metric-label">Active Administrators</div>
                  <div className="sa-metric-value" style={{ color: '#00E676' }}>
                    {superAdminUsers.filter((u) => u.is_active).length}
                  </div>
                </div>
              </div>

              <div className="sa-metric-card" style={{ '--card-accent': '#FF3D4F' }}>
                <div className="sa-metric-icon" style={{ background: '#FF3D4F18', border: '1px solid #FF3D4F30' }}>
                  <ShieldOff size={20} strokeWidth={1.8} style={{ color: '#FF3D4F' }} />
                </div>
                <div className="sa-metric-body">
                  <div className="sa-metric-label">Inactive Accounts</div>
                  <div className="sa-metric-value" style={{ color: '#FF3D4F' }}>
                    {superAdminUsers.filter((u) => !u.is_active).length}
                  </div>
                </div>
              </div>
            </div>

            {/* Search & Filter Bar */}
            <div className="sa-card sa-filters-row" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
              <div className="sa-search-wrap" style={{ flex: 1, minWidth: 260 }}>
                <Search size={14} strokeWidth={2} className="sa-search-icon" />
                <input
                  type="text"
                  className="sa-search-input"
                  placeholder="Search by name or email…"
                  value={searchSuper}
                  onChange={(e) => setSearchSuper(e.target.value)}
                  aria-label="Search super admins"
                />
                {searchSuper && (
                  <button className="sa-clear-search" onClick={() => setSearchSuper('')} aria-label="Clear search">
                    <X size={13} />
                  </button>
                )}
              </div>

              <div className="sa-filter-selects">
                <select
                  className="sa-input sa-select sa-filter-select"
                  value={statusFilterSuper}
                  onChange={(e) => setStatusFilterSuper(e.target.value)}
                  aria-label="Filter by status"
                >
                  <option value="All">All Statuses</option>
                  <option value="ACTIVE">Active</option>
                  <option value="INACTIVE">Inactive</option>
                </select>
              </div>
            </div>

            {/* Super Admin Table Card */}
            <div className="sa-card" style={{ padding: 0 }}>
              {loading && <div className="sa-loading-row">Loading Super Admin accounts…</div>}
              {error && <div className="sa-error-row">{error}</div>}

              {!loading && !error && filteredSuperAdmins.length === 0 && (
                <div className="sa-empty-state">
                  <Shield size={32} strokeWidth={1.2} className="sa-empty-icon" />
                  <p>No Super Admin accounts found.</p>
                  <button
                    type="button"
                    className="sa-btn sa-btn-primary"
                    style={{ marginTop: 12 }}
                    onClick={() => setIsAddSuperAdminOpen(true)}
                  >
                    <Shield size={14} strokeWidth={2} /> Provision Super Admin
                  </button>
                </div>
              )}

              {!loading && !error && filteredSuperAdmins.length > 0 && (
                <div className="sa-table-wrap" style={{ borderRadius: 'var(--sa-r-card)' }}>
                  <table className="sa-table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Email</th>
                        <th>Role</th>
                        <th>Status</th>
                        <th>Created</th>
                        <th>Last Login</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredSuperAdmins.map((u) => {
                        const isSelf = sessionUser && (sessionUser.id === u.id || sessionUser.email === u.email);
                        return (
                          <tr key={u.id}>
                            <td>
                              <div className="sa-table-primary" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                                {u.name}
                                {isSelf && (
                                  <span className="sa-badge gray" style={{ fontSize: 9.5, padding: '1px 5px' }}>
                                    You
                                  </span>
                                )}
                              </div>
                            </td>
                            <td>
                              <span className="sa-mono" style={{ fontSize: 12 }}>{u.email}</span>
                            </td>
                            <td>
                              <span
                                className="sa-badge green"
                                style={{
                                  background: 'rgba(0, 255, 136, 0.12)',
                                  borderColor: 'rgba(0, 255, 136, 0.35)',
                                  color: '#00FF88',
                                  fontWeight: 700,
                                }}
                              >
                                SUPER_ADMIN
                              </span>
                            </td>
                            <td>
                              <span className={`sa-badge ${u.is_active ? 'green' : 'red'}`}>
                                {u.is_active ? 'ACTIVE' : 'INACTIVE'}
                              </span>
                            </td>
                            <td style={{ fontSize: 11.5, color: 'var(--sa-text-muted)', whiteSpace: 'nowrap' }}>
                              {u.created_at ? new Date(u.created_at).toLocaleDateString() : '--'}
                            </td>
                            <td style={{ fontSize: 11.5, color: 'var(--sa-text-muted)', whiteSpace: 'nowrap' }}>
                              {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}
                            </td>
                            <td>
                              <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                                <button
                                  type="button"
                                  className="sa-table-icon-btn"
                                  onClick={() => setSelectedUser(u)}
                                  title="View details"
                                  aria-label="View super admin details"
                                >
                                  <Eye size={13} />
                                </button>

                                {u.is_active ? (
                                  <button
                                    type="button"
                                    className="sa-table-icon-btn"
                                    onClick={() => promptToggleStatus(u, false)}
                                    title="Disable account"
                                    aria-label="Disable super admin account"
                                  >
                                    <ShieldOff size={13} style={{ color: 'var(--sa-red)' }} />
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    className="sa-table-icon-btn"
                                    onClick={() => promptToggleStatus(u, true)}
                                    title="Enable account"
                                    aria-label="Enable super admin account"
                                  >
                                    <ShieldCheck size={13} style={{ color: 'var(--sa-green)' }} />
                                  </button>
                                )}

                                <button
                                  type="button"
                                  className="sa-table-icon-btn"
                                  onClick={() => promptDeleteUser(u)}
                                  title="Delete account"
                                  aria-label="Delete super admin account"
                                >
                                  <Trash2 size={13} style={{ color: 'var(--sa-text-muted)' }} />
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* ── MODALS & DRAWERS ── */}
      <AddUserModal
        clients={clients}
        isOpen={isAddUserOpen}
        onClose={() => setIsAddUserOpen(false)}
        onSuccess={(msg) => {
          showToast(msg);
          loadData();
        }}
      />

      <AddSuperAdminModal
        isOpen={isAddSuperAdminOpen}
        onClose={() => setIsAddSuperAdminOpen(false)}
        onSuccess={(msg) => {
          showToast(msg);
          loadData();
        }}
      />

      {selectedUser && (
        <UserDetailDrawer
          user={selectedUser}
          onClose={() => setSelectedUser(null)}
          onToggleStatus={(u, enable) => {
            setSelectedUser(null);
            promptToggleStatus(u, enable);
          }}
          onDelete={(u) => {
            setSelectedUser(null);
            promptDeleteUser(u);
          }}
        />
      )}

      {confirmDialog && (
        <ConfirmModal
          title={confirmDialog.title}
          message={confirmDialog.message}
          confirmText={confirmDialog.confirmText}
          confirmStyle={confirmDialog.confirmStyle}
          onConfirm={confirmDialog.onConfirm}
          onCancel={() => setConfirmDialog(null)}
        />
      )}

      {toast && (
        <div className={`sa-toast ${toast.type === 'error' ? 'sa-toast--warn' : ''}`}>
          {toast.msg}
        </div>
      )}
    </SuperAdminLayout>
  );
}
