/**
 * WebsiteDetailPage.jsx
 *
 * Route: /super-admin/websites/:id
 * Website-Centric Management Panel for Super Admin.
 *
 * Tabs:
 *   1. Overview
 *   2. Admins & Analysts
 *   3. Credentials
 *   4. Integration
 *   5. Settings
 *   6. Activity
 */

import React, { useEffect, useState, useCallback } from 'react';
import { useParams, useNavigate, useSearchParams, Link } from 'react-router-dom';
import {
  Globe,
  ArrowLeft,
  Building2,
  Users,
  Key,
  Plug,
  Settings,
  History,
  CheckCircle2,
  AlertTriangle,
  Radio,
  Clock,
  ExternalLink,
  Copy,
  Check,
  RefreshCw,
  PlusCircle,
  Shield,
  ShieldAlert,
  Trash2,
  Lock,
  Eye,
  EyeOff,
  UserCheck,
  Edit3,
  X,
  Code,
  Terminal,
  Power,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';

const TABLE_SORT_ACCESSORS = {};
import {
  getWebsite,
  updateWebsite,
  regenerateCredentials,
  revokeCredentials,
  enableWebsite,
  disableWebsite,
  fetchUsers,
  createUser,
  enableUser,
  disableUser,
  deleteUser,
  deleteWebsiteUser,
  fetchAuditLogs,
} from '../../services/superAdminApi';

const DEFAULT_INGESTION_ENDPOINT = '/api/ingestion/events';

function formatRelativeTime(dateStr) {
  if (!dateStr) return 'Never';
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return 'Never';
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);

  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 604800) return `${Math.floor(diffSec / 86400)}d ago`;
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

function formatDate(dateStr) {
  if (!dateStr) return '--';
  const d = new Date(dateStr);
  return isNaN(d.getTime()) ? '--' : d.toLocaleString();
}

export default function WebsiteDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const activeTab = searchParams.get('tab') || 'overview';

  // Data states
  const [website, setWebsite] = useState(null);
  const [ingestionEndpoint, setIngestionEndpoint] = useState(DEFAULT_INGESTION_ENDPOINT);
  const [websiteUsers, setWebsiteUsers] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState(null);
  const [successMsg, setSuccessMsg] = useState(null);

  // One-time Reveal Credentials Modal
  const [oneTimeCredentials, setOneTimeCredentials] = useState(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Modals
  const [showAddUserModal, setShowAddUserModal] = useState(false);
  const [showRegenConfirm, setShowRegenConfirm] = useState(false);
  const [showRevokeConfirm, setShowRevokeConfirm] = useState(false);
  const [showStatusConfirm, setShowStatusConfirm] = useState(false);
  const [showInstructionsModal, setShowInstructionsModal] = useState(false);
  const [userToDelete, setUserToDelete] = useState(null);
  const [isDeletingUser, setIsDeletingUser] = useState(false);
  const [deleteUserError, setDeleteUserError] = useState(null);

  // Add User Form State
  const [newUserName, setNewUserName] = useState('');
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserRole, setNewUserRole] = useState('ADMIN');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [addUserError, setAddUserError] = useState(null);

  // Settings Edit State
  const [editName, setEditName] = useState('');
  const [editUrl, setEditUrl] = useState('');
  const [editType, setEditType] = useState('Web Application');
  const [editEnv, setEditEnv] = useState('Production');
  const [editDesc, setEditDesc] = useState('');

  // Column sorting for the users table (declared before any early return)
  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(websiteUsers, TABLE_SORT_ACCESSORS);

  // Load Website Data
  const loadWebsiteData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { ok, data } = await getWebsite(id);
      if (ok && data.success && data.website) {
        const w = data.website;
        setWebsite(w);
        if (data.ingestion_endpoint) setIngestionEndpoint(data.ingestion_endpoint);

        // Populate settings form
        setEditName(w.name || '');
        setEditUrl(w.website_url || '');
        setEditType(w.website_type || 'Web Application');
        setEditEnv(w.environment || 'Production');
        setEditDesc(w.description || '');

        // Fetch users for this client organization
        const usersRes = await fetchUsers();
        if (usersRes.ok && usersRes.data.success) {
          const filtered = (usersRes.data.users || []).filter(
            (u) => u.client_id === w.client_id && u.role !== 'SUPER_ADMIN'
          );
          setWebsiteUsers(filtered);
        }

        // Fetch audit logs filtered for this website
        const logsRes = await fetchAuditLogs({ limit: 50 });
        if (logsRes.ok && logsRes.data.success) {
          const allLogs = logsRes.data.auditLogs || logsRes.data.logs || [];
          const siteLogs = allLogs.filter((l) => {
            const meta = l.metadata || {};
            return (
              meta.website_id === w.website_id ||
              meta.websiteId === w.website_id ||
              meta.name === w.name
            );
          });
          setAuditLogs(siteLogs);
        }
      } else {
        setError(data?.error || 'Website not found.');
      }
    } catch {
      setError('Network error loading website details.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadWebsiteData();
  }, [loadWebsiteData]);

  function switchTab(tabKey) {
    setSearchParams({ tab: tabKey });
    setSuccessMsg(null);
    setError(null);
  }

  // Handle Save Settings
  async function handleSaveSettings(e) {
    e.preventDefault();
    setActionLoading(true);
    setError(null);
    setSuccessMsg(null);

    try {
      const payload = {
        name: editName,
        website_url: editUrl,
        website_type: editType,
        environment: editEnv,
        description: editDesc,
      };
      const { ok, data } = await updateWebsite(website.id, payload);
      if (ok && data.success) {
        setWebsite((prev) => ({ ...prev, ...payload }));
        setSuccessMsg('Website settings updated successfully.');
      } else {
        setError(data?.error || 'Failed to update website settings.');
      }
    } catch {
      setError('Network error while updating settings.');
    } finally {
      setActionLoading(false);
    }
  }

  // Handle Regenerate Credentials
  async function handleRegenerateCredentials() {
    setActionLoading(true);
    setError(null);
    try {
      const { ok, data } = await regenerateCredentials(website.id);
      if (ok && data.success && data.credentials) {
        setOneTimeCredentials(data.credentials);
        if (data.ingestion_endpoint) setIngestionEndpoint(data.ingestion_endpoint);
        setShowRegenConfirm(false);
        setWebsite((prev) => ({
          ...prev,
          api_key_masked: data.website?.api_key_prefix || `${data.credentials.api_key.slice(0, 16)}••••••••`,
          credentials_created_at: new Date().toISOString(),
          integration_status: 'PENDING',
        }));
        setSuccessMsg('Credentials regenerated. Save the Secret Key now — it will not be shown again.');
      } else {
        setError(data?.error || 'Failed to regenerate credentials.');
      }
    } catch {
      setError('Network error regenerating credentials.');
    } finally {
      setActionLoading(false);
    }
  }

  // Handle Revoke Credentials
  async function handleRevokeCredentials() {
    setActionLoading(true);
    setError(null);
    try {
      const { ok, data } = await revokeCredentials(website.id);
      if (ok && data.success) {
        setWebsite((prev) => ({
          ...prev,
          integration_status: 'REVOKED',
          credentials_revoked_at: new Date().toISOString(),
        }));
        setShowRevokeConfirm(false);
        setSuccessMsg('Website integration credentials revoked.');
      } else {
        setError(data?.error || 'Failed to revoke credentials.');
      }
    } catch {
      setError('Network error revoking credentials.');
    } finally {
      setActionLoading(false);
    }
  }

  // Handle Enable / Disable Website
  async function handleToggleStatus() {
    setActionLoading(true);
    setError(null);
    try {
      const isCurrentlyActive = website.status === 'ACTIVE';
      const action = isCurrentlyActive ? disableWebsite : enableWebsite;
      const { ok, data } = await action(website.id);
      if (ok && data.success) {
        setWebsite((prev) => ({
          ...prev,
          status: isCurrentlyActive ? 'DISABLED' : 'ACTIVE',
        }));
        setSuccessMsg(`Website is now ${isCurrentlyActive ? 'DISABLED' : 'ACTIVE'}.`);
        setShowStatusConfirm(false);
      } else {
        setError(data?.error || 'Failed to change website status.');
      }
    } catch {
      setError('Network error while updating website status.');
    } finally {
      setActionLoading(false);
    }
  }

  // Handle Add User
  async function handleAddUser(e) {
    e.preventDefault();
    setActionLoading(true);
    setAddUserError(null);
    setError(null);

    try {
      const payload = {
        name: newUserName.trim(),
        email: newUserEmail.trim(),
        role: newUserRole, // 'ADMIN' or 'ANALYST' only
        password: newUserPassword,
        client_id: website.client_id,
      };

      const { ok, data } = await createUser(payload);
      if (ok && data.success) {
        setShowAddUserModal(false);
        setNewUserName('');
        setNewUserEmail('');
        setNewUserPassword('');
        setAddUserError(null);
        setSuccessMsg(`${newUserRole === 'ADMIN' ? 'Client Admin' : 'SOC Analyst'} created and assigned to ${website.name}.`);
        // Refresh users list
        const usersRes = await fetchUsers();
        if (usersRes.ok && usersRes.data.success) {
          const filtered = (usersRes.data.users || []).filter(
            (u) => u.client_id === website.client_id && u.role !== 'SUPER_ADMIN'
          );
          setWebsiteUsers(filtered);
        }
      } else {
        const errorMsg = data?.error || 'Failed to create user account.';
        setAddUserError(errorMsg);
        setError(errorMsg);
      }
    } catch {
      const errorMsg = 'Network error creating user.';
      setAddUserError(errorMsg);
      setError(errorMsg);
    } finally {
      setActionLoading(false);
    }
  }

  // Handle User Status Toggle
  async function handleToggleUserStatus(u) {
    setActionLoading(true);
    try {
      const action = u.is_active ? disableUser : enableUser;
      const { ok, data } = await action(u.id);
      if (ok && data.success) {
        setWebsiteUsers((prev) =>
          prev.map((item) => (item.id === u.id ? { ...item, is_active: !u.is_active } : item))
        );
      }
    } finally {
      setActionLoading(false);
    }
  }

  // Handle Delete Organization User
  async function handleConfirmDeleteUser() {
    if (!userToDelete || isDeletingUser) return;

    setIsDeletingUser(true);
    setDeleteUserError(null);

    try {
      const { ok, data } = await deleteWebsiteUser(website.id, userToDelete.id);
      if (ok && data.success) {
        const deletedUserName = userToDelete.name;
        setUserToDelete(null);
        setSuccessMsg(data.message || `User "${deletedUserName}" has been permanently deleted.`);

        // Refresh user list after confirmed backend deletion
        const usersRes = await fetchUsers();
        if (usersRes.ok && usersRes.data.success) {
          const filtered = (usersRes.data.users || []).filter(
            (u) => u.client_id === website.client_id && u.role !== 'SUPER_ADMIN'
          );
          setWebsiteUsers(filtered);
        }
      } else {
        const errMsg = data?.error || 'Failed to delete user account.';
        setDeleteUserError(errMsg);
      }
    } catch {
      const errMsg = 'Network error while attempting to delete user account.';
      setDeleteUserError(errMsg);
    } finally {
      setIsDeletingUser(false);
    }
  }

  if (loading && !website) {
    return (
      <SuperAdminLayout pageTitle="Website Details">
        <div style={{ textAlign: 'center', padding: '60px 20px', color: 'var(--sa-text-muted)' }}>
          <RefreshCw size={28} className="sa-spin" style={{ display: 'inline-block', marginBottom: 12 }} />
          <div>Loading website management panel…</div>
        </div>
      </SuperAdminLayout>
    );
  }

  if (!website) {
    return (
      <SuperAdminLayout pageTitle="Website Not Found">
        <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', padding: 30, textAlign: 'center' }}>
          <AlertTriangle size={36} style={{ color: '#FFB020', marginBottom: 12 }} />
          <h2 style={{ color: 'var(--sa-text)' }}>Website Not Found</h2>
          <p style={{ color: 'var(--sa-text-muted)', marginBottom: 20 }}>
            The requested website ID does not exist or was deleted.
          </p>
          <Link to="/super-admin/websites" className="sa-btn sa-btn-primary">
            <ArrowLeft size={14} />
            <span>Back to Websites</span>
          </Link>
        </div>
      </SuperAdminLayout>
    );
  }

  const admins = websiteUsers.filter((u) => u.role === 'ADMIN');
  const analysts = websiteUsers.filter((u) => u.role === 'ANALYST');

  return (
    <SuperAdminLayout pageTitle={`Manage • ${website.name}`}>
      {/* ── Breadcrumb & Back button ── */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16 }}>
        <Link
          to="/super-admin/websites"
          style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--sa-text-sub)', textDecoration: 'none', fontSize: '0.82rem', fontWeight: 600 }}
        >
          <ArrowLeft size={14} />
          <span>Back to Websites & Applications</span>
        </Link>
        <span style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)', fontFamily: 'var(--sa-font-mono)' }}>
          Client ID: {website.client_id}
        </span>
      </div>

      {/* ── Main Website Header Banner ── */}
      <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', padding: '20px 24px', marginBottom: 20 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 16 }}>
          <div style={{ display: 'flex', gap: 16, alignItems: 'center' }}>
            <div style={{ width: 48, height: 48, borderRadius: 12, background: 'rgba(0, 230, 118, 0.12)', color: '#00FF88', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              <Globe size={26} />
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <h1 style={{ fontSize: '1.4rem', fontWeight: 800, color: 'var(--sa-text)', margin: 0 }}>
                  {website.name}
                </h1>
                <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.82rem', fontWeight: 800, color: 'var(--sa-green-bright)', padding: '2px 8px', borderRadius: 4, background: 'rgba(0, 255, 140, 0.1)' }}>
                  {website.website_id}
                </span>
                <span className={`sa-badge ${website.status === 'ACTIVE' ? 'sa-badge-active' : 'sa-badge-disabled'}`}>
                  {website.status}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 14, fontSize: '0.8rem', color: 'var(--sa-text-sub)', marginTop: 4 }}>
                <span style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                  <Building2 size={13} style={{ color: 'var(--sa-text-muted)' }} />
                  {website.client_name || 'Demo Client Org'}
                </span>
                <span>•</span>
                <span style={{ fontFamily: 'var(--sa-font-mono)', color: 'var(--sa-text-muted)' }}>
                  {website.website_url}
                </span>
                <span>•</span>
                <span className="sa-badge sa-badge-default" style={{ fontSize: '0.68rem' }}>
                  {website.environment || 'Production'}
                </span>
              </div>
            </div>
          </div>

          {/* Integration Status Badge */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span className={`sa-badge ${
              website.integration_status === 'CONNECTED' ? 'sa-badge-active' :
              website.integration_status === 'REVOKED' ? 'sa-badge-revoked' : 'sa-badge-pending'
            }`} style={{ padding: '6px 12px', fontSize: '0.78rem' }}>
              ● {website.integration_status}
            </span>
          </div>
        </div>

        {/* ── Sub-Navigation Tabs ── */}
        <div role="tablist" aria-label="Website sections" style={{ display: 'flex', gap: 8, borderTop: '1px solid var(--sa-border-sub)', marginTop: 18, paddingTop: 14, overflowX: 'auto' }}>
          {[
            { id: 'overview',     label: 'Overview',            icon: Globe },
            { id: 'users',        label: 'Admins & Analysts',   icon: Users, count: websiteUsers.length },
            { id: 'credentials',  label: 'Credentials',         icon: Key },
            { id: 'integration',  label: 'Integration',         icon: Plug },
            { id: 'settings',     label: 'Settings',            icon: Settings },
            { id: 'activity',     label: 'Activity',            icon: History, count: auditLogs.length },
          ].map((tab) => {
            const Icon = tab.icon;
            const isTabActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => switchTab(tab.id)}
                role="tab"
                aria-selected={isTabActive}
                className={`sa-btn ${isTabActive ? 'sa-btn-primary' : 'sa-btn-subtle'}`}
                style={{
                  padding: '7px 14px',
                  fontSize: '0.8rem',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  borderRadius: 8,
                }}
              >
                <Icon size={14} />
                <span>{tab.label}</span>
                {tab.count !== undefined && (
                  <span style={{
                    fontSize: '0.68rem',
                    padding: '1px 5px',
                    borderRadius: 10,
                    background: isTabActive ? 'rgba(0,0,0,0.3)' : 'rgba(255,255,255,0.1)',
                  }}>
                    {tab.count}
                  </span>
                )}
              </button>
            );
          })}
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

      {/* ─────────────────────────────────────────────────────────
          TAB 1: OVERVIEW
          ───────────────────────────────────────────────────────── */}
      {activeTab === 'overview' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 20 }}>
          {/* Information Card */}
          <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', padding: '20px 24px' }}>
            <h3 style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--sa-text)', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
              <Globe size={16} style={{ color: 'var(--sa-green-bright)' }} />
              Website Information
            </h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: '0.82rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Website Name</span>
                <span style={{ fontWeight: 600, color: 'var(--sa-text)' }}>{website.name}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Website ID</span>
                <span style={{ fontFamily: 'var(--sa-font-mono)', color: 'var(--sa-green-bright)', fontWeight: 700 }}>{website.website_id}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Client Organization</span>
                <span style={{ color: 'var(--sa-text)' }}>{website.client_name}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Website URL</span>
                <a href={website.website_url} target="_blank" rel="noreferrer" style={{ color: '#16B8FF', textDecoration: 'none', display: 'flex', alignItems: 'center', gap: 4 }}>
                  <span>{website.website_url}</span>
                  <ExternalLink size={12} />
                </a>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Type</span>
                <span style={{ color: 'var(--sa-text)' }}>{website.website_type}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Environment</span>
                <span className="sa-badge sa-badge-default">{website.environment}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Operational Status</span>
                <span className={`sa-badge ${website.status === 'ACTIVE' ? 'sa-badge-active' : 'sa-badge-disabled'}`}>
                  {website.status}
                </span>
              </div>
            </div>
          </div>

          {/* Integration Status Card */}
          <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', padding: '20px 24px' }}>
            <h3 style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--sa-text)', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
              <Plug size={16} style={{ color: '#16B8FF' }} />
              Integration & Telemetry Status
            </h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: '0.82rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Connection Status</span>
                <span className={`sa-badge ${
                  website.integration_status === 'CONNECTED' ? 'sa-badge-active' :
                  website.integration_status === 'REVOKED' ? 'sa-badge-revoked' : 'sa-badge-pending'
                }`}>
                  {website.integration_status}
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Last Event Received</span>
                <span style={{ color: 'var(--sa-text)', fontWeight: 600 }}>{formatRelativeTime(website.last_event_at)}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Ingestion Protocol</span>
                <span style={{ color: 'var(--sa-text-sub)' }}>HTTPS + HMAC-SHA256</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--sa-border-sub)', paddingBottom: 8 }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Credentials Generated</span>
                <span style={{ color: 'var(--sa-text-sub)' }}>{formatDate(website.credentials_created_at)}</span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span style={{ color: 'var(--sa-text-muted)' }}>Assigned Team</span>
                <span style={{ color: 'var(--sa-text)' }}>
                  {admins.length} Admin, {analysts.length} Analyst{analysts.length !== 1 ? 's' : ''}
                </span>
              </div>
            </div>

            <div style={{ marginTop: 20, paddingTop: 14, borderTop: '1px solid var(--sa-border-sub)', display: 'flex', gap: 8 }}>
              <button
                className="sa-btn sa-btn-subtle"
                style={{ fontSize: '0.76rem', flex: 1 }}
                onClick={() => switchTab('integration')}
              >
                <Plug size={13} />
                <span>Manage Integration</span>
              </button>
              <button
                className="sa-btn sa-btn-subtle"
                style={{ fontSize: '0.76rem', flex: 1 }}
                onClick={() => switchTab('credentials')}
              >
                <Key size={13} />
                <span>View Credentials</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ─────────────────────────────────────────────────────────
          TAB 2: ADMINS & ANALYSTS
          ───────────────────────────────────────────────────────── */}
      {activeTab === 'users' && (
        <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', overflow: 'hidden' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '16px 20px', borderBottom: '1px solid var(--sa-border-sub)', background: 'rgba(0, 255, 140, 0.02)' }}>
            <div>
              <h2 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--sa-text)', margin: 0 }}>
                Assigned Admins & Analysts
              </h2>
              <p style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', margin: '2px 0 0' }}>
                Manage Client Administrators and SOC Analysts for {website.name}.
              </p>
            </div>
            <button
              className="sa-btn sa-btn-primary"
              onClick={() => {
                setAddUserError(null);
                setShowAddUserModal(true);
              }}
            >
              <PlusCircle size={14} />
              <span>Add User</span>
            </button>
          </div>

          <div style={{ width: '100%', overflowX: 'auto' }}>
            <table className="sa-table" style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
              <thead>
                <tr style={{ background: 'rgba(2, 8, 7, 0.8)', borderBottom: '1px solid var(--sa-border-sub)' }}>
                  <SortableTh label="User" sortKey="name" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                  <SortableTh label="Email" sortKey="email" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                  <SortableTh label="Role" sortKey="role" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                  <SortableTh label="Status" sortKey="is_active" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                  <SortableTh label="Created" sortKey="created_at" sort={tableSort} onSort={toggleTableSort} style={{ padding: '12px 16px', textAlign: 'left', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }} />
                  <th style={{ padding: '12px 16px', textAlign: 'right', color: 'var(--sa-text-muted)', fontWeight: 700, fontSize: '0.72rem', textTransform: 'uppercase' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {websiteUsers.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ textAlign: 'center', padding: '36px 20px', color: 'var(--sa-text-muted)' }}>
                      No users assigned to this organization yet. Click "Add User" to provision an Admin or Analyst.
                    </td>
                  </tr>
                ) : (
                  sortedRows.map((u) => (
                    <tr key={u.id} style={{ borderBottom: '1px solid rgba(255, 255, 255, 0.04)' }}>
                      <td style={{ padding: '12px 16px' }}>
                        <div style={{ fontWeight: 600, color: 'var(--sa-text)' }}>{u.name}</div>
                      </td>
                      <td style={{ padding: '12px 16px', fontFamily: 'var(--sa-font-mono)', color: 'var(--sa-text-sub)' }}>
                        {u.email}
                      </td>
                      <td style={{ padding: '12px 16px' }}>
                        <span className={`sa-badge ${u.role === 'ADMIN' ? 'sa-badge-admin' : 'sa-badge-analyst'}`} style={{
                          background: u.role === 'ADMIN' ? 'rgba(255, 176, 32, 0.15)' : 'rgba(22, 184, 255, 0.15)',
                          color: u.role === 'ADMIN' ? '#FFB020' : '#16B8FF',
                          border: `1px solid ${u.role === 'ADMIN' ? 'rgba(255, 176, 32, 0.3)' : 'rgba(22, 184, 255, 0.3)'}`,
                        }}>
                          {u.role === 'ADMIN' ? 'Client Admin' : 'SOC Analyst'}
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
                      <td style={{ padding: '12px 16px', textAlign: 'right' }}>
                        <div style={{ display: 'inline-flex', alignItems: 'center', justifyContent: 'flex-end', gap: 8 }}>
                          <button
                            className="sa-btn sa-btn-subtle"
                            style={{ padding: '4px 10px', fontSize: '0.74rem' }}
                            onClick={() => handleToggleUserStatus(u)}
                            disabled={actionLoading || isDeletingUser}
                          >
                            {u.is_active ? 'Disable' : 'Enable'}
                          </button>
                          <button
                            className="sa-btn"
                            style={{
                              padding: '4px 10px',
                              fontSize: '0.74rem',
                              background: 'transparent',
                              border: '1px solid rgba(255, 61, 79, 0.45)',
                              color: '#FF3D4F',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 5,
                              cursor: (actionLoading || isDeletingUser) ? 'not-allowed' : 'pointer',
                              transition: 'all 0.15s ease',
                            }}
                            onMouseEnter={(e) => {
                              if (!actionLoading && !isDeletingUser) {
                                e.currentTarget.style.background = 'rgba(255, 61, 79, 0.12)';
                                e.currentTarget.style.borderColor = '#FF3D4F';
                              }
                            }}
                            onMouseLeave={(e) => {
                              e.currentTarget.style.background = 'transparent';
                              e.currentTarget.style.borderColor = 'rgba(255, 61, 79, 0.45)';
                            }}
                            onClick={() => {
                              setDeleteUserError(null);
                              setUserToDelete(u);
                            }}
                            disabled={actionLoading || isDeletingUser}
                            title={`Delete ${u.role === 'ADMIN' ? 'Client Admin' : 'SOC Analyst'} ${u.name}`}
                          >
                            <Trash2 size={12} />
                            <span>Delete</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ─────────────────────────────────────────────────────────
          TAB 3: CREDENTIALS
          ───────────────────────────────────────────────────────── */}
      {activeTab === 'credentials' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', padding: '20px 24px' }}>
            <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--sa-text)', marginBottom: 8, display: 'flex', alignItems: 'center', gap: 8 }}>
              <Key size={18} style={{ color: 'var(--sa-green-bright)' }} />
              API Key & Cryptographic Secret
            </h3>
            <p style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginBottom: 20 }}>
              The API Key and Secret Key authenticate incoming telemetry from {website.name}. The Secret Key is stored exclusively as a SHA-256 hash.
            </p>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {/* API Key */}
              <div style={{ background: 'rgba(1, 6, 4, 0.9)', border: '1px solid var(--sa-border-sub)', borderRadius: 8, padding: '14px 16px' }}>
                <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                  X-SOC-API-Key (Identification)
                </div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: 4 }}>
                  <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.9rem', color: 'var(--sa-text)', fontWeight: 600 }}>
                    {website.api_key_masked || '••••••••••••••••'}
                  </span>
                  <span className="sa-badge sa-badge-default" style={{ fontSize: '0.68rem' }}>
                    SHA-256 Hashed
                  </span>
                </div>
              </div>

              {/* Secret Key Status */}
              <div style={{ background: 'rgba(1, 6, 4, 0.9)', border: '1px solid var(--sa-border-sub)', borderRadius: 8, padding: '14px 16px' }}>
                <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                  X-SOC-Signature Secret (HMAC Signing Key)
                </div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: 4 }}>
                  <span style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.85rem', color: 'var(--sa-text-muted)' }}>
                    •••••••••••••••••••••••••••••••••••••••••••••••• (Hidden for security)
                  </span>
                  <span className="sa-badge sa-badge-default" style={{ fontSize: '0.68rem' }}>
                    One-Time Revealed
                  </span>
                </div>
              </div>

              {/* Timestamps */}
              <div style={{ display: 'flex', gap: 20, fontSize: '0.78rem', color: 'var(--sa-text-muted)', marginTop: 6 }}>
                <span>Created: <strong style={{ color: 'var(--sa-text-sub)' }}>{formatDate(website.credentials_created_at)}</strong></span>
                {website.credentials_revoked_at && (
                  <span style={{ color: '#FF3D4F' }}>Revoked: <strong>{formatDate(website.credentials_revoked_at)}</strong></span>
                )}
              </div>
            </div>

            {/* Actions */}
            <div style={{ marginTop: 24, paddingTop: 16, borderTop: '1px solid var(--sa-border-sub)', display: 'flex', gap: 10 }}>
              <button
                className="sa-btn sa-btn-primary"
                onClick={() => setShowRegenConfirm(true)}
                disabled={actionLoading}
              >
                <RefreshCw size={14} />
                <span>Regenerate Credentials</span>
              </button>
              {website.integration_status !== 'REVOKED' && (
                <button
                  className="sa-btn"
                  style={{ background: 'rgba(255, 61, 79, 0.15)', color: '#FF3D4F', border: '1px solid rgba(255, 61, 79, 0.3)' }}
                  onClick={() => setShowRevokeConfirm(true)}
                  disabled={actionLoading}
                >
                  <Lock size={14} />
                  <span>Revoke Credentials</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ─────────────────────────────────────────────────────────
          TAB 4: INTEGRATION
          ───────────────────────────────────────────────────────── */}
      {activeTab === 'integration' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', padding: '20px 24px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 16 }}>
              <div>
                <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--sa-text)', margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Plug size={18} style={{ color: '#16B8FF' }} />
                  Integration Configuration
                </h3>
                <p style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', margin: '4px 0 0' }}>
                  Target ingestion endpoint and configuration parameters for {website.name}.
                </p>
              </div>
              <button
                className="sa-btn sa-btn-subtle"
                onClick={() => setShowInstructionsModal(true)}
              >
                <Code size={14} />
                <span>Integration Guide</span>
              </button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: '0.84rem' }}>
              <div style={{ background: 'rgba(1, 6, 4, 0.9)', border: '1px solid var(--sa-border-sub)', borderRadius: 8, padding: '12px 16px' }}>
                <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                  SOC Telemetry Ingestion Endpoint
                </div>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: 4 }}>
                  <span style={{ fontFamily: 'var(--sa-font-mono)', color: 'var(--sa-green-bright)', fontSize: '0.85rem' }}>
                    {ingestionEndpoint}
                  </span>
                  <button
                    className="sa-btn sa-btn-subtle"
                    style={{ padding: '2px 8px', fontSize: '0.72rem' }}
                    onClick={() => navigator.clipboard.writeText(ingestionEndpoint)}
                  >
                    <Copy size={12} />
                    <span>Copy URL</span>
                  </button>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12, marginTop: 4 }}>
                <div style={{ background: 'rgba(1, 6, 4, 0.9)', border: '1px solid var(--sa-border-sub)', borderRadius: 8, padding: '12px 16px' }}>
                  <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                    Website Identifier
                  </div>
                  <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '1rem', color: 'var(--sa-text)', fontWeight: 700, marginTop: 4 }}>
                    {website.website_id}
                  </div>
                </div>

                <div style={{ background: 'rgba(1, 6, 4, 0.9)', border: '1px solid var(--sa-border-sub)', borderRadius: 8, padding: '12px 16px' }}>
                  <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                    Integration Status
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <span className={`sa-badge ${
                      website.integration_status === 'CONNECTED' ? 'sa-badge-active' :
                      website.integration_status === 'REVOKED' ? 'sa-badge-revoked' : 'sa-badge-pending'
                    }`}>
                      {website.integration_status}
                    </span>
                  </div>
                </div>

                <div style={{ background: 'rgba(1, 6, 4, 0.9)', border: '1px solid var(--sa-border-sub)', borderRadius: 8, padding: '12px 16px' }}>
                  <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                    Last Telemetry Ingest
                  </div>
                  <div style={{ fontSize: '0.85rem', color: 'var(--sa-text)', fontWeight: 600, marginTop: 4 }}>
                    {formatRelativeTime(website.last_event_at)}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ─────────────────────────────────────────────────────────
          TAB 5: SETTINGS
          ───────────────────────────────────────────────────────── */}
      {activeTab === 'settings' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          <form onSubmit={handleSaveSettings} className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', padding: '20px 24px' }}>
            <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--sa-text)', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
              <Settings size={18} style={{ color: 'var(--sa-green-bright)' }} />
              Website Configuration & Metadata
            </h3>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 16, marginBottom: 16 }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 6, textTransform: 'uppercase' }}>
                  Website / Application Name *
                </label>
                <input
                  type="text"
                  style={{ width: '100%', padding: '9px 12px' }}
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  required
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 6, textTransform: 'uppercase' }}>
                  Target Website URL *
                </label>
                <input
                  type="url"
                  style={{ width: '100%', padding: '9px 12px' }}
                  value={editUrl}
                  onChange={(e) => setEditUrl(e.target.value)}
                  required
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 6, textTransform: 'uppercase' }}>
                  Website Type
                </label>
                <select
                  style={{ width: '100%', padding: '9px 12px' }}
                  value={editType}
                  onChange={(e) => setEditType(e.target.value)}
                >
                  <option value="Web Application">Web Application</option>
                  <option value="College ERP">College ERP</option>
                  <option value="E-Commerce">E-Commerce</option>
                  <option value="Banking Application">Banking Application</option>
                  <option value="SaaS Application">SaaS Application</option>
                  <option value="Other">Other</option>
                </select>
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 6, textTransform: 'uppercase' }}>
                  Environment
                </label>
                <select
                  style={{ width: '100%', padding: '9px 12px' }}
                  value={editEnv}
                  onChange={(e) => setEditEnv(e.target.value)}
                >
                  <option value="Production">Production</option>
                  <option value="Staging">Staging</option>
                  <option value="Development">Development</option>
                </select>
              </div>
            </div>

            <div style={{ marginBottom: 20 }}>
              <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 6, textTransform: 'uppercase' }}>
                Description
              </label>
              <textarea
                style={{ width: '100%', padding: '9px 12px', minHeight: 80 }}
                value={editDesc}
                onChange={(e) => setEditDesc(e.target.value)}
                placeholder="Optional notes or system description..."
              />
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10 }}>
              <button
                type="submit"
                className="sa-btn sa-btn-primary"
                disabled={actionLoading}
              >
                <span>Save Changes</span>
              </button>
            </div>
          </form>

          {/* Website Lifecycle & Status Management */}
          <div className="sa-card" style={{ background: 'rgba(2, 12, 8, 0.95)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', padding: '20px 24px' }}>
            <h4 style={{ color: 'var(--sa-text)', fontSize: '0.92rem', fontWeight: 700, marginBottom: 6, display: 'flex', alignItems: 'center', gap: 8 }}>
              <Power size={16} style={{ color: website.status === 'ACTIVE' ? '#00E676' : '#FFB020' }} />
              Website Lifecycle & Operational Status
            </h4>
            <p style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginBottom: 16 }}>
              {website.status === 'ACTIVE'
                ? 'This website integration is currently ACTIVE. Disabling will pause telemetry event ingestion and access while preserving all credentials, settings, and historical logs.'
                : 'This website integration is currently DISABLED. Enabling will restore active operational access and allow authenticated telemetry events.'}
            </p>
            <div style={{ display: 'flex', gap: 10 }}>
              {website.status === 'ACTIVE' ? (
                <button
                  type="button"
                  className="sa-btn"
                  style={{ background: 'rgba(255, 176, 32, 0.12)', color: '#FFB020', border: '1px solid rgba(255, 176, 32, 0.35)', padding: '8px 16px', fontSize: '0.84rem' }}
                  onClick={() => setShowStatusConfirm(true)}
                  disabled={actionLoading}
                >
                  <Power size={14} />
                  <span>Disable Website</span>
                </button>
              ) : (
                <button
                  type="button"
                  className="sa-btn sa-btn-primary"
                  style={{ padding: '8px 16px', fontSize: '0.84rem' }}
                  onClick={() => setShowStatusConfirm(true)}
                  disabled={actionLoading}
                >
                  <CheckCircle2 size={14} />
                  <span>Enable Website</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ─────────────────────────────────────────────────────────
          TAB 6: ACTIVITY
          ───────────────────────────────────────────────────────── */}
      {activeTab === 'activity' && (
        <div className="sa-card" style={{ background: 'var(--sa-card)', border: '1px solid var(--sa-border)', borderRadius: 'var(--sa-r-card)', padding: '20px 24px' }}>
          <h3 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--sa-text)', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
            <History size={18} style={{ color: 'var(--sa-green-bright)' }} />
            Management Activity Audit Log
          </h3>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {auditLogs.length === 0 ? (
              <div style={{ textAlign: 'center', padding: '36px 0', color: 'var(--sa-text-muted)', fontSize: '0.85rem' }}>
                No recorded administrative changes for {website.name} yet.
              </div>
            ) : (
              auditLogs.map((item, idx) => (
                <div
                  key={item.id || idx}
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 12,
                    borderBottom: '1px solid rgba(255, 255, 255, 0.04)',
                    paddingBottom: 10,
                  }}
                >
                  <div style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--sa-green-bright)', marginTop: 6, flexShrink: 0 }} />
                  <div style={{ flex: 1 }}>
                    <div style={{ fontWeight: 600, color: 'var(--sa-text)', fontSize: '0.84rem' }}>
                      {item.event_type || 'ADMIN_ACTIVITY'}
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-muted)', marginTop: 2 }}>
                      {formatDate(item.created_at)} • Source IP: {item.ip_address || 'Internal'}
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* ── 1-Time Credential Reveal Modal ── */}
      {oneTimeCredentials && (
        <div className="sec-modal-backdrop">
          <div className="sec-modal-card" style={{ maxWidth: 560 }}>
            <div className="sec-modal-header" style={{ borderColor: 'rgba(0, 230, 118, 0.3)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <CheckCircle2 size={18} style={{ color: 'var(--sa-green-bright)' }} />
                <h3 className="sec-modal-title" style={{ color: 'var(--sa-green-bright)' }}>
                  Credentials Regenerated Successfully
                </h3>
              </div>
            </div>
            <div className="sec-modal-body">
              <div className="sa-alert sa-alert-error" style={{ marginBottom: 12 }}>
                <AlertTriangle size={15} />
                <span>
                  <strong>IMPORTANT:</strong> The Secret Key is shown ONCE. It cannot be retrieved later. Copy and securely save it now.
                </span>
              </div>

              {/* API Key */}
              <div style={{ marginBottom: 12 }}>
                <label style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                  API Key
                </label>
                <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
                  <input
                    type="text"
                    readOnly
                    value={oneTimeCredentials.api_key}
                    style={{ flex: 1, fontFamily: 'var(--sa-font-mono)', fontSize: '0.8rem', padding: '8px 10px' }}
                  />
                  <button
                    className="sa-btn sa-btn-subtle"
                    onClick={() => {
                      navigator.clipboard.writeText(oneTimeCredentials.api_key);
                      setCopiedKey(true);
                      setTimeout(() => setCopiedKey(false), 2000);
                    }}
                  >
                    {copiedKey ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              {/* Secret Key */}
              <div>
                <label style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700 }}>
                  Secret Key (HMAC Key)
                </label>
                <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
                  <input
                    type="text"
                    readOnly
                    value={oneTimeCredentials.secret_key}
                    style={{ flex: 1, fontFamily: 'var(--sa-font-mono)', fontSize: '0.8rem', padding: '8px 10px', color: '#00FF88' }}
                  />
                  <button
                    className="sa-btn sa-btn-subtle"
                    onClick={() => {
                      navigator.clipboard.writeText(oneTimeCredentials.secret_key);
                      setCopiedSecret(true);
                      setTimeout(() => setCopiedSecret(false), 2000);
                    }}
                  >
                    {copiedSecret ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
              </div>
            </div>
            <div className="sec-modal-footer">
              <button
                className="sa-btn sa-btn-primary"
                onClick={() => setOneTimeCredentials(null)}
              >
                <span>I have saved the Secret Key</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── Add User Modal ── */}
      {showAddUserModal && (
        <div className="sec-modal-backdrop" onClick={() => setShowAddUserModal(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <h3 className="sec-modal-title">Add Organization User</h3>
              <button className="sec-drawer-close" onClick={() => setShowAddUserModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleAddUser}>
              <div className="sec-modal-body">
                <p style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', margin: 0 }}>
                  Assign a Client Administrator or SOC Analyst to <strong>{website.client_name}</strong>.
                </p>

                {addUserError && (
                  <div className="sa-alert sa-alert-error" style={{ margin: '8px 0 0' }}>
                    <AlertTriangle size={15} style={{ flexShrink: 0 }} />
                    <span style={{ fontSize: '0.8rem' }}>{addUserError}</span>
                  </div>
                )}

                <div>
                  <label style={{ display: 'block', fontSize: '0.72rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 4, textTransform: 'uppercase' }}>
                    Full Name *
                  </label>
                  <input
                    type="text"
                    style={{ width: '100%', padding: '8px 12px' }}
                    placeholder="e.g. Alex Hunter"
                    value={newUserName}
                    onChange={(e) => setNewUserName(e.target.value)}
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
                    placeholder="e.g. alex.hunter@example.com"
                    value={newUserEmail}
                    onChange={(e) => setNewUserEmail(e.target.value)}
                    required
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '0.72rem', fontWeight: 700, color: 'var(--sa-text-muted)', marginBottom: 4, textTransform: 'uppercase' }}>
                    Assigned Role *
                  </label>
                  <select
                    style={{ width: '100%', padding: '8px 12px' }}
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value)}
                  >
                    <option value="ADMIN">Client Admin (Security Owner)</option>
                    <option value="ANALYST">SOC Analyst (Investigator)</option>
                  </select>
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
                    value={newUserPassword}
                    onChange={(e) => setNewUserPassword(e.target.value)}
                  />
                </div>
              </div>
              <div className="sec-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-subtle"
                  onClick={() => setShowAddUserModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="sa-btn sa-btn-primary"
                  disabled={actionLoading}
                >
                  <span>Create User</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ── Regenerate Confirmation Modal ── */}
      {showRegenConfirm && (
        <div className="sec-modal-backdrop" onClick={() => setShowRegenConfirm(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <h3 className="sec-modal-title">Confirm Credential Rotation</h3>
              <button className="sec-drawer-close" onClick={() => setShowRegenConfirm(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              <p style={{ fontSize: '0.85rem', color: 'var(--sa-text-sub)', margin: 0 }}>
                Are you sure you want to regenerate credentials for <strong>{website.name} ({website.website_id})</strong>?
              </p>
              <div className="sa-alert sa-alert-error" style={{ marginTop: 12 }}>
                <AlertTriangle size={15} />
                <span>The old API key and secret will immediately stop working. The new secret will be displayed once.</span>
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowRegenConfirm(false)}>
                Cancel
              </button>
              <button className="sa-btn sa-btn-primary" onClick={handleRegenerateCredentials} disabled={actionLoading}>
                <span>Confirm & Regenerate</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── Revoke Confirmation Modal ── */}
      {showRevokeConfirm && (
        <div className="sec-modal-backdrop" onClick={() => setShowRevokeConfirm(false)}>
          <div className="sec-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <h3 className="sec-modal-title">Revoke Credentials</h3>
              <button className="sec-drawer-close" onClick={() => setShowRevokeConfirm(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              <p style={{ fontSize: '0.85rem', color: 'var(--sa-text-sub)', margin: 0 }}>
                Are you sure you want to revoke credentials for <strong>{website.name}</strong>?
              </p>
              <div className="sa-alert sa-alert-error" style={{ marginTop: 12 }}>
                <AlertTriangle size={15} />
                <span>All telemetry requests from this application will be rejected with HTTP 403.</span>
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowRevokeConfirm(false)}>
                Cancel
              </button>
              <button className="sa-btn" style={{ background: '#FF3D4F', color: '#fff' }} onClick={handleRevokeCredentials} disabled={actionLoading}>
                <span>Revoke Now</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ── Lifecycle Confirmation Modal (Enable / Disable) ── */}
      {showStatusConfirm && (
        <div className="sec-modal-backdrop" onClick={() => setShowStatusConfirm(false)}>
          <div className="sec-modal-card" style={{ maxWidth: 480 }} onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Power size={18} style={{ color: website.status === 'ACTIVE' ? '#FFB020' : '#00E676' }} />
                <h3 className="sec-modal-title">
                  {website.status === 'ACTIVE' ? 'Disable Website Integration?' : 'Enable Website Integration?'}
                </h3>
              </div>
              <button className="sec-drawer-close" onClick={() => setShowStatusConfirm(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body">
              {website.status === 'ACTIVE' ? (
                <div style={{ fontSize: '0.85rem', color: 'var(--sa-text-sub)', lineHeight: 1.5 }}>
                  <p style={{ margin: '0 0 10px' }}>
                    Are you sure you want to disable <strong>{website.name} ({website.website_id})</strong>?
                  </p>
                  <p style={{ margin: 0, color: 'var(--sa-text-muted)' }}>
                    Disabling this website integration will pause active telemetry event ingestion. The website record, credentials, and all historical data will be <strong>safely preserved</strong>.
                  </p>
                </div>
              ) : (
                <div style={{ fontSize: '0.85rem', color: 'var(--sa-text-sub)', lineHeight: 1.5 }}>
                  <p style={{ margin: '0 0 10px' }}>
                    Enable <strong>{website.name} ({website.website_id})</strong> and restore its active platform access?
                  </p>
                  <p style={{ margin: 0, color: 'var(--sa-text-muted)' }}>
                    Active telemetry event ingestion will resume immediately for authenticated requests.
                  </p>
                </div>
              )}
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-subtle" onClick={() => setShowStatusConfirm(false)}>
                Cancel
              </button>
              {website.status === 'ACTIVE' ? (
                <button
                  className="sa-btn"
                  style={{ background: 'rgba(255, 176, 32, 0.2)', color: '#FFB020', border: '1px solid rgba(255, 176, 32, 0.4)' }}
                  onClick={handleToggleStatus}
                  disabled={actionLoading}
                >
                  <span>{actionLoading ? 'Disabling…' : 'Disable Website'}</span>
                </button>
              ) : (
                <button
                  className="sa-btn sa-btn-primary"
                  onClick={handleToggleStatus}
                  disabled={actionLoading}
                >
                  <span>{actionLoading ? 'Enabling…' : 'Enable Website'}</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ── Integration Instructions Modal ── */}
      {showInstructionsModal && (
        <div className="sec-modal-backdrop" onClick={() => setShowInstructionsModal(false)}>
          <div className="sec-modal-card" style={{ maxWidth: 640 }} onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <h3 className="sec-modal-title">Telemetry Integration Guide</h3>
              <button className="sec-drawer-close" onClick={() => setShowInstructionsModal(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="sec-modal-body" style={{ maxHeight: '70vh', overflowY: 'auto' }}>
              <p style={{ fontSize: '0.8rem', color: 'var(--sa-text-sub)', margin: '0 0 12px' }}>
                Integrate {website.name} by sending telemetry to the SOC CoPilot Ingestion API:
              </p>

              <div style={{ background: '#010504', border: '1px solid var(--sa-border-sub)', borderRadius: 8, padding: 12, marginBottom: 12 }}>
                <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700, marginBottom: 4 }}>
                  Required Request Headers
                </div>
                <div style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.78rem', color: 'var(--sa-text)' }}>
                  <div><strong>POST</strong> {ingestionEndpoint}</div>
                  <div style={{ color: 'var(--sa-green-bright)', marginTop: 4 }}>X-SOC-API-Key: {website.api_key_masked}</div>
                  <div style={{ color: '#16B8FF' }}>X-SOC-Timestamp: &lt;Unix timestamp in ms&gt;</div>
                  <div style={{ color: '#FFB020' }}>X-SOC-Signature: HMAC-SHA256(timestamp + "." + body, secretKey)</div>
                  <div>Content-Type: application/json</div>
                </div>
              </div>

              <div style={{ background: '#010504', border: '1px solid var(--sa-border-sub)', borderRadius: 8, padding: 12 }}>
                <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 700, marginBottom: 4 }}>
                  Sample JSON Payload
                </div>
                <pre style={{ fontFamily: 'var(--sa-font-mono)', fontSize: '0.74rem', color: '#A0B5AA', margin: 0, whiteSpace: 'pre-wrap' }}>
{`{
  "event_id": "evt_sample_001",
  "website_id": "${website.website_id}",
  "event_type": "LOGIN_FAILURE",
  "user_id": "student.alex",
  "role": "STUDENT",
  "endpoint": "/api/auth/login",
  "method": "POST",
  "result": "FAILURE",
  "reason": "INVALID_PASSWORD",
  "timestamp": "${new Date().toISOString()}"
}`}
                </pre>
              </div>
            </div>
            <div className="sec-modal-footer">
              <button className="sa-btn sa-btn-primary" onClick={() => setShowInstructionsModal(false)}>
                <span>Done</span>
              </button>
            </div>
          </div>
        </div>
      )}
      {/* ── Delete User Confirmation Modal ── */}
      {userToDelete && (
        <div className="sec-modal-backdrop" onClick={() => !isDeletingUser && setUserToDelete(null)}>
          <div className="sec-modal-card" style={{ maxWidth: 480 }} onClick={(e) => e.stopPropagation()}>
            <div className="sec-modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Trash2 size={18} style={{ color: '#FF3D4F' }} />
                <h3 className="sec-modal-title">Delete User</h3>
              </div>
              <button
                className="sec-drawer-close"
                onClick={() => !isDeletingUser && setUserToDelete(null)}
                disabled={isDeletingUser}
              >
                <X size={16} />
              </button>
            </div>

            <div className="sec-modal-body">
              <p style={{ fontSize: '0.85rem', color: 'var(--sa-text-sub)', margin: '0 0 16px', lineHeight: 1.5 }}>
                Are you sure you want to permanently delete this user? This action cannot be undone.
              </p>

              <div
                style={{
                  background: '#010504',
                  border: '1px solid var(--sa-border-sub)',
                  borderRadius: 8,
                  padding: '14px 16px',
                  marginBottom: 16,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 600 }}>Name</span>
                  <span style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--sa-text)' }}>{userToDelete.name}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 600 }}>Email</span>
                  <span style={{ fontSize: '0.82rem', fontFamily: 'var(--sa-font-mono)', color: 'var(--sa-text-sub)' }}>{userToDelete.email}</span>
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase', fontWeight: 600 }}>Role</span>
                  <span
                    className={`sa-badge ${userToDelete.role === 'ADMIN' ? 'sa-badge-admin' : 'sa-badge-analyst'}`}
                    style={{
                      background: userToDelete.role === 'ADMIN' ? 'rgba(255, 176, 32, 0.15)' : 'rgba(22, 184, 255, 0.15)',
                      color: userToDelete.role === 'ADMIN' ? '#FFB020' : '#16B8FF',
                      border: `1px solid ${userToDelete.role === 'ADMIN' ? 'rgba(255, 176, 32, 0.3)' : 'rgba(22, 184, 255, 0.3)'}`,
                      padding: '2px 8px',
                      fontSize: '0.72rem',
                    }}
                  >
                    {userToDelete.role === 'ADMIN' ? 'Client Admin' : 'SOC Analyst'}
                  </span>
                </div>
              </div>

              {deleteUserError && (
                <div className="sa-alert sa-alert-error" style={{ marginBottom: 0 }}>
                  <AlertTriangle size={15} style={{ flexShrink: 0 }} />
                  <span style={{ fontSize: '0.8rem' }}>{deleteUserError}</span>
                </div>
              )}
            </div>

            <div className="sec-modal-footer">
              <button
                className="sa-btn sa-btn-subtle"
                onClick={() => setUserToDelete(null)}
                disabled={isDeletingUser}
              >
                Cancel
              </button>
              <button
                className="sa-btn"
                style={{
                  background: '#FF3D4F',
                  color: '#fff',
                  border: 'none',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  opacity: isDeletingUser ? 0.7 : 1,
                  cursor: isDeletingUser ? 'not-allowed' : 'pointer',
                }}
                onClick={handleConfirmDeleteUser}
                disabled={isDeletingUser}
              >
                {isDeletingUser ? (
                  <>
                    <RefreshCw size={13} className="sa-spin" />
                    <span>Deleting User…</span>
                  </>
                ) : (
                  <>
                    <Trash2 size={13} />
                    <span>Delete User</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </SuperAdminLayout>
  );
}
