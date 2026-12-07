/**
 * SuperAdminsPage.jsx
 *
 * Route: /super-admin/super-admins
 * Super Admin Management Page.
 *
 * Allows platform owners to provision, enable/disable, and manage platform Super Administrators.
 * Enforces safety constraint: Never allow the last active Super Admin to be disabled or deleted.
 */

import React, { useEffect, useState, useCallback } from 'react';
import {
  Shield,
  PlusCircle,
  Search,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  UserCheck,
  Lock,
  Trash2,
  X,
  Clock,
  Key,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';

const TABLE_SORT_ACCESSORS = {};
import {
  fetchUsers,
  createUser,
  enableUser,
  disableUser,
  deleteUser,
} from '../../services/superAdminApi';
import { getSessionUser } from '../../services/authApi';

function formatDate(dateStr) {
  if (!dateStr) return '--';
  const d = new Date(dateStr);
  return isNaN(d.getTime()) ? '--' : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

export default function SuperAdminsPage() {
  const currentUser = getSessionUser();

  const [superAdmins, setSuperAdmins] = useState([]);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState(null);

  // Add Super Admin Modal
  const [showAddModal, setShowAddModal] = useState(false);
  const [newName, setNewName] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const loadSuperAdmins = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { ok, data } = await fetchUsers('SUPER_ADMIN');
      if (ok && data.success) {
        setSuperAdmins(data.users || []);
      } else {
        setError(data?.error || 'Failed to load Super Administrators.');
      }
    } catch {
      setError('Network error loading Super Admins.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSuperAdmins();
  }, [loadSuperAdmins]);

  // Handle Add Super Admin
  async function handleAddSuperAdmin(e) {
    e.preventDefault();
    setActionLoading(true);
    setError(null);

    try {
      const payload = {
        name: newName.trim(),
        email: newEmail.trim(),
        role: 'SUPER_ADMIN',
        password: newPassword,
        client_id: null,
      };

      const { ok, data } = await createUser(payload);
      if (ok && data.success) {
        setShowAddModal(false);
        setNewName('');
        setNewEmail('');
        setNewPassword('');
        setSuccessMsg('New Super Administrator account created successfully.');
        loadSuperAdmins();
      } else {
        setError(data?.error || 'Failed to create Super Administrator.');
      }
    } catch {
      setError('Network error creating Super Admin.');
    } finally {
      setActionLoading(false);
    }
  }

  // Handle Toggle Active Status with Safety Check
  async function handleToggleStatus(user) {
    // Safety check: Don't allow disabling if this is the only active super admin
    const activeCount = superAdmins.filter((u) => u.is_active).length;
    if (user.is_active && activeCount <= 1) {
      setError('Cannot disable the last active Super Administrator account. At least one active Super Admin is required to manage the platform.');
      return;
    }

    setActionLoading(true);
    setError(null);
    try {
      const action = user.is_active ? disableUser : enableUser;
      const { ok, data } = await action(user.id);
      if (ok && data.success) {
        setSuperAdmins((prev) =>
          prev.map((item) => (item.id === user.id ? { ...item, is_active: !user.is_active } : item))
        );
        setSuccessMsg(`Super Admin ${user.name} is now ${user.is_active ? 'DISABLED' : 'ACTIVE'}.`);
      } else {
        setError(data?.error || 'Failed to update user status.');
      }
    } finally {
      setActionLoading(false);
    }
  }

  // Handle Delete with Safety Check
  async function handleDelete(user) {
    const activeCount = superAdmins.filter((u) => u.is_active).length;
    if (activeCount <= 1) {
      setError('Cannot delete the last active Super Administrator account.');
      return;
    }

    if (!window.confirm(`Are you sure you want to permanently delete Super Admin account for ${user.name}?`)) {
      return;
    }

    setActionLoading(true);
    setError(null);
    try {
      const { ok, data } = await deleteUser(user.id);
      if (ok && data.success) {
        setSuperAdmins((prev) => prev.filter((item) => item.id !== user.id));
        setSuccessMsg(`Super Admin account for ${user.name} deleted.`);
      } else {
        setError(data?.error || 'Failed to delete Super Admin.');
      }
    } finally {
      setActionLoading(false);
    }
  }

  const filteredAdmins = superAdmins.filter((u) => {
    const q = search.toLowerCase().trim();
    return !q || u.name?.toLowerCase().includes(q) || u.email?.toLowerCase().includes(q);
  });

  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(filteredAdmins, TABLE_SORT_ACCESSORS);

  return (
    <SuperAdminLayout pageTitle="Super Administrators">
      {/* ── Header ── */}
      <div className="sa-dash-header" style={{ marginBottom: 20 }}>
        <div>
          <h1 className="sa-dash-title" style={{ fontSize: '1.5rem', fontWeight: 800, color: 'var(--sa-text)' }}>
            Super Administrators
          </h1>
          <p className="sa-dash-subtitle" style={{ color: 'var(--sa-text-muted)', fontSize: '0.85rem', marginTop: 4 }}>
            Manage platform owners and root administrative access.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button
            className="sa-btn sa-btn-primary"
            onClick={() => setShowAddModal(true)}
          >
            <PlusCircle size={15} />
            <span>Add Super Admin</span>
          </button>
        </div>
      </div>

      {/* Notifications */}
      {successMsg && (
        <div className="sa-alert sa-alert-success" style={{ marginBottom: 16 }}>
          <CheckCircle2 size={15} />
          <span>{successMsg}</span>
        </div>
      )}
      {error && (
        <div className="sa-alert sa-alert-error" style={{ marginBottom: 16 }}>
          <AlertTriangle size={15} />
          <span>{error}</span>
        </div>
      )}

      {/* ── Table Card ── */}
      <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', overflow: 'hidden' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '16px 20px', borderBottom: '1px solid var(--sa-border-sub)', background: 'rgba(0, 255, 140, 0.02)', flexWrap: 'wrap', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Shield size={18} style={{ color: '#FACC15' }} />
            <h2 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--sa-text)', margin: 0 }}>
              Platform Root Administrators
            </h2>
            <span className="sa-badge sa-badge-default" style={{ fontSize: '0.72rem' }}>
              {filteredAdmins.length} accounts
            </span>
          </div>

          <div style={{ width: 260 }}>
            <input
              type="text"
              placeholder="Search Super Admins..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ width: '100%', padding: '7px 12px', fontSize: '0.8rem' }}
            />
          </div>
        </div>

        <div style={{ width: '100%', overflowX: 'auto' }}>
          <table className="sa-table" style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
            <thead>
              <tr style={{ background: 'rgba(2, 8, 7, 0.8)', borderBottom: '1px solid var(--sa-border-sub)' }}>
                <SortableTh label="Administrator" sortKey="name" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                <SortableTh label="Email" sortKey="email" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                <SortableTh label="Role Scope" sortKey="role" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                <SortableTh label="Status" sortKey="is_active" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                <SortableTh label="Created" sortKey="created_at" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                <SortableTh label="Last Login" sortKey="last_login_at" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                <th style={{ padding: '12px 16px', textAlign: 'right', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: '36px 20px', color: 'var(--sa-text-muted)' }}>
                    <RefreshCw size={22} className="sa-spin" style={{ display: 'inline-block', marginBottom: 8 }} />
                    <div>Loading Super Administrators…</div>
                  </td>
                </tr>
              ) : filteredAdmins.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: '36px 20px', color: 'var(--sa-text-muted)' }}>
                    No Super Administrators found.
                  </td>
                </tr>
              ) : (
                sortedRows.map((u) => {
                  const isCurrent = currentUser?.id === u.id;
                  return (
                    <tr key={u.id} style={{ borderBottom: '1px solid rgba(255, 255, 255, 0.04)' }}>
                      <td style={{ padding: '12px 16px' }}>
                        <div style={{ fontWeight: 600, color: 'var(--sa-text)' }}>
                          {u.name} {isCurrent && <span style={{ fontSize: '0.7rem', color: 'var(--sa-green-bright)' }}>(You)</span>}
                        </div>
                      </td>
                      <td style={{ padding: '12px 16px', fontFamily: 'var(--sa-font-mono)', color: 'var(--sa-text-sub)' }}>
                        {u.email}
                      </td>
                      <td style={{ padding: '12px 16px' }}>
                        <span className="sa-badge" style={{ background: 'rgba(250, 204, 21, 0.15)', color: '#FACC15', border: '1px solid rgba(250, 204, 21, 0.3)' }}>
                          Platform Owner
                        </span>
                      </td>
                      <td style={{ padding: '12px 16px' }}>
                        <span className={`sa-badge ${u.is_active ? 'sa-badge-active' : 'sa-badge-disabled'}`}>
                          {u.is_active ? 'ACTIVE' : 'INACTIVE'}
                        </span>
                      </td>
                      <td style={{ padding: '12px 16px', color: 'var(--sa-text-muted)' }}>
                        {formatDate(u.created_at)}
                      </td>
                      <td style={{ padding: '12px 16px', color: 'var(--sa-text-muted)' }}>
                        {formatDate(u.last_login_at)}
                      </td>
                      <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                        <div style={{ display: 'inline-flex', gap: 6 }}>
                          <button
                            className="sa-btn sa-btn-subtle"
                            style={{ padding: '4px 10px', fontSize: '0.74rem' }}
                            onClick={() => handleToggleStatus(u)}
                            disabled={actionLoading}
                          >
                            {u.is_active ? 'Disable' : 'Enable'}
                          </button>
                          <button
                            className="sa-btn"
                            style={{ padding: '4px 8px', fontSize: '0.74rem', background: 'rgba(255, 61, 79, 0.1)', color: '#FF3D4F', border: '1px solid rgba(255, 61, 79, 0.25)' }}
                            onClick={() => handleDelete(u)}
                            disabled={actionLoading}
                            title="Delete Super Admin"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* ── Add Super Admin Modal ── */}
      {showAddModal && (
        <div className="sec-modal-backdrop" onClick={() => setShowAddModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <h3 className="sec-modal-title">Add Super Administrator</h3>
              <button className="sec-drawer-close" onClick={() => setShowAddModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleAddSuperAdmin}>
              <div className="sec-modal-body">
                <p style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', margin: 0 }}>
                  Provision a new platform owner with full cross-tenant root management access.
                </p>

                <div>
                  <label style={{ display: 'block', fontSize: '0.72rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 4, textTransform: 'uppercase' }}>
                    Full Name *
                  </label>
                  <input
                    type="text"
                    style={{ width: '100%', padding: '8px 12px' }}
                    placeholder="e.g. Lead Administrator"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    required
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.72rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 4, textTransform: 'uppercase' }}>
                    Email Address *
                  </label>
                  <input
                    type="email"
                    style={{ width: '100%', padding: '8px 12px' }}
                    placeholder="e.g. superadmin@example.com"
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                    required
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.72rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 4, textTransform: 'uppercase' }}>
                    Initial Password
                  </label>
                  <input
                    type="password"
                    required
                    minLength={8}
                    autoComplete="new-password"
                    style={{ width: '100%', padding: '8px 12px', fontFamily: 'var(--sa-font-mono)' }}
                    placeholder="Minimum 8 characters"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                  />
                </div>
              </div>
              <div className="sec-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-subtle"
                  onClick={() => setShowAddModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="sa-btn sa-btn-primary"
                  disabled={actionLoading}
                >
                  <span>Create Super Admin</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </SuperAdminLayout>
  );
}
