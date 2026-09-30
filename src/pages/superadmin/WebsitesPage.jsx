/**
 * WebsitesPage.jsx
 *
 * Route: /super-admin/websites
 *
 * Full Website Registration and Integration Credential Management for Super Admin.
 * Features:
 * - Summary metric cards (Total, Connected, Pending, Disconnected)
 * - Search and multi-filter toolbar
 * - Table with all required columns and popover actions
 * - Register Website Modal with real client selection & validation
 * - Credential Success Modal (Shown ONCE with Copy API Key, Copy Secret Key, Copy Integration Details)
 * - Integration Details Modal/Drawer with masked secrets and configurable ingestion endpoint
 * - Regenerate Credentials confirmation & 1-time display
 * - Revoke Credentials confirmation
 * - Enable / Disable / Edit / Delete workflows
 */

import React, { useEffect, useState, useRef } from 'react';
import { useSearchParams, Link } from 'react-router-dom';
import {
  Globe,
  PlusCircle,
  Search,
  Filter,
  CheckCircle2,
  Clock,
  AlertTriangle,
  XCircle,
  MoreVertical,
  ExternalLink,
  Copy,
  Check,
  Key,
  Shield,
  ShieldAlert,
  RefreshCw,
  Trash2,
  Edit3,
  Eye,
  Building2,
  Layers,
  Sparkles,
  Lock,
  Radio,
  Server,
  X,
  AlertOctagon,
  ChevronRight,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import {
  fetchWebsites,
  fetchClients,
  registerWebsite,
  updateWebsite,
  deleteWebsite,
  regenerateCredentials,
  revokeCredentials,
  enableWebsite,
  disableWebsite,
} from '../../services/superAdminApi';

/* ─────────────────────────────────────────────────────────
   CONSTANTS
   ───────────────────────────────────────────────────────── */
const WEBSITE_TYPES = [
  'Web Application',
  'E-Commerce',
  'College ERP',
  'Banking Application',
  'SaaS Application',
  'Other',
];

const ENVIRONMENTS = ['Production', 'Staging', 'Development'];

const DEFAULT_INGESTION_ENDPOINT = 'https://abc.trycloudflare.com/api/ingestion/events';

/* ─────────────────────────────────────────────────────────
   HELPER FORMATTERS
   ───────────────────────────────────────────────────────── */
function formatRelativeTime(dateStr) {
  if (!dateStr) return 'Never';
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return 'Never';
  const now = new Date();
  const diffSec = Math.floor((now - d) / 1000);

  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} min ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 604800) return `${Math.floor(diffSec / 86400)}d ago`;
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

function formatDate(dateStr) {
  if (!dateStr) return '--';
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return '--';
  return d.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

/* ─────────────────────────────────────────────────────────
   MAIN COMPONENT
   ───────────────────────────────────────────────────────── */
export default function WebsitesPage() {
  const [searchParams, setSearchParams] = useSearchParams();

  // Data states
  const [websites, setWebsites] = useState([]);
  const [clients, setClients] = useState([]);
  const [summary, setSummary] = useState({ total: 0, connected: 0, pending: 0, disconnected: 0 });
  const [ingestionEndpoint, setIngestionEndpoint] = useState(DEFAULT_INGESTION_ENDPOINT);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Filters & Search
  const [searchTerm, setSearchTerm] = useState('');
  const [filterStatus, setFilterStatus] = useState('ALL');
  const [filterClient, setFilterClient] = useState('ALL');
  const [filterEnv, setFilterEnv] = useState('ALL');

  // Modals / Drawers
  const [showRegisterModal, setShowRegisterModal] = useState(false);
  const [showEditModal, setShowEditModal] = useState(false);
  const [showIntegrationModal, setShowIntegrationModal] = useState(false);
  const [showCredentialSuccessModal, setShowCredentialSuccessModal] = useState(false);
  const [showRegenConfirmModal, setShowRegenConfirmModal] = useState(false);
  const [showRevokeConfirmModal, setShowRevokeConfirmModal] = useState(false);
  const [showDeleteConfirmModal, setShowDeleteConfirmModal] = useState(false);

  // Active item tracking
  const [selectedWebsite, setSelectedWebsite] = useState(null);
  const [activeMenuId, setActiveMenuId] = useState(null);
  const [actionLoading, setActionLoading] = useState(false);

  // Credentials for 1-time success screen
  const [generatedCredentials, setGeneratedCredentials] = useState(null);

  // Form states
  const [formData, setFormData] = useState({
    client_id: '',
    name: '',
    website_url: '',
    website_type: 'Web Application',
    description: '',
    environment: 'Production',
  });
  const [formErrors, setFormErrors] = useState({});

  // Toast notification
  const [toast, setToast] = useState(null);
  const [copiedKey, setCopiedKey] = useState(null);

  const menuRef = useRef(null);

  // Auto trigger register modal if ?action=register in URL
  useEffect(() => {
    if (searchParams.get('action') === 'register' || searchParams.get('new') === 'true') {
      setShowRegisterModal(true);
    }
  }, [searchParams]);

  // Dismiss toast after 3.5s
  useEffect(() => {
    if (toast) {
      const timer = setTimeout(() => setToast(null), 3500);
      return () => clearTimeout(timer);
    }
  }, [toast]);

  // Close action menu on click outside
  useEffect(() => {
    function handleClickOutside(event) {
      if (menuRef.current && !menuRef.current.contains(event.target)) {
        setActiveMenuId(null);
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  // Load websites & clients
  async function loadData() {
    setLoading(true);
    setError(null);
    try {
      const [webRes, clientRes] = await Promise.all([
        fetchWebsites(),
        fetchClients(),
      ]);

      if (webRes.ok && webRes.data.success) {
        setWebsites(webRes.data.websites || []);
        if (webRes.data.summary) {
          setSummary(webRes.data.summary);
        }
        if (webRes.data.ingestion_endpoint) {
          setIngestionEndpoint(webRes.data.ingestion_endpoint);
        }
      } else {
        if (webRes.status === 401) {
          setError(webRes.data?.error || 'Session expired. Please sign in again.');
        } else if (webRes.status === 403) {
          setError(webRes.data?.error || 'Access denied. Insufficient permissions.');
        } else {
          setError(webRes.data?.error || 'Unable to load websites.');
        }
      }

      if (clientRes.ok && clientRes.data.success) {
        setClients(clientRes.data.clients || []);
      }
    } catch (err) {
      setError('Network connection failed. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, []);

  function showToastMessage(msg, type = 'success') {
    setToast({ message: msg, type });
  }

  function handleCopy(text, keyName) {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopiedKey(keyName);
    showToastMessage('Copied to clipboard!');
    setTimeout(() => setCopiedKey(null), 2000);
  }

  /* ─────────────────────────────────────────────────────────
     FORM VALIDATION & SUBMIT: REGISTER
     ───────────────────────────────────────────────────────── */
  function validateForm() {
    const errs = {};
    if (!formData.client_id) errs.client_id = 'Please select a client organization.';
    if (!formData.name || !formData.name.trim()) errs.name = 'Website Name is required.';
    if (!formData.website_url || !formData.website_url.trim()) {
      errs.website_url = 'Website URL is required.';
    } else {
      try {
        const u = new URL(formData.website_url.trim());
        if (u.protocol !== 'http:' && u.protocol !== 'https:') {
          errs.website_url = 'URL must start with http:// or https://';
        }
      } catch {
        errs.website_url = 'Please enter a valid URL (e.g. https://college.example.com).';
      }
    }
    setFormErrors(errs);
    return Object.keys(errs).length === 0;
  }

  async function handleRegisterSubmit(e) {
    e.preventDefault();
    if (!validateForm()) return;

    setActionLoading(true);
    setFormErrors({});

    try {
      const payload = {
        client_id: formData.client_id,
        name: formData.name.trim(),
        website_url: formData.website_url.trim(),
        website_type: formData.website_type,
        description: formData.description.trim(),
        environment: formData.environment,
      };

      const res = await registerWebsite(payload);

      if (res.ok && res.data.success) {
        setShowRegisterModal(false);
        setFormData({
          client_id: '',
          name: '',
          website_url: '',
          website_type: 'Web Application',
          description: '',
          environment: 'Production',
        });

        // Store credentials for 1-time view
        setGeneratedCredentials({
          website: res.data.website,
          credentials: res.data.credentials,
          ingestion_endpoint: res.data.ingestion_endpoint || ingestionEndpoint,
          isRegen: false,
        });
        setShowCredentialSuccessModal(true);

        // Refresh data
        loadData();
      } else {
        const errText = res.data?.error || res.data?.message || 'Registration failed. Please check backend configuration.';
        setFormErrors({ submit: errText });
      }
    } catch (err) {
      setFormErrors({ submit: 'Network error. Failed to connect to server.' });
    } finally {
      setActionLoading(false);
    }
  }

  /* ─────────────────────────────────────────────────────────
     EDIT WEBSITE
     ───────────────────────────────────────────────────────── */
  function openEditModal(w) {
    setSelectedWebsite(w);
    setFormData({
      client_id: w.client_id,
      name: w.name,
      website_url: w.website_url,
      website_type: w.website_type || 'Web Application',
      description: w.description || '',
      environment: w.environment || 'Production',
    });
    setFormErrors({});
    setShowEditModal(true);
    setActiveMenuId(null);
  }

  async function handleEditSubmit(e) {
    e.preventDefault();
    if (!validateForm()) return;

    setActionLoading(true);
    try {
      const res = await updateWebsite(selectedWebsite.id, {
        name: formData.name.trim(),
        website_url: formData.website_url.trim(),
        website_type: formData.website_type,
        description: formData.description.trim(),
        environment: formData.environment,
      });

      if (res.ok && res.data.success) {
        setShowEditModal(false);
        showToastMessage('Website updated successfully.');
        loadData();
      } else {
        setFormErrors({ submit: res.data?.error || 'Update failed.' });
      }
    } catch {
      setFormErrors({ submit: 'Network error. Failed to update website.' });
    } finally {
      setActionLoading(false);
    }
  }

  /* ─────────────────────────────────────────────────────────
     REGENERATE CREDENTIALS
     ───────────────────────────────────────────────────────── */
  function openRegenerateModal(w) {
    setSelectedWebsite(w);
    setShowRegenConfirmModal(true);
    setActiveMenuId(null);
  }

  async function handleConfirmRegenerate() {
    if (!selectedWebsite) return;
    setActionLoading(true);

    try {
      const res = await regenerateCredentials(selectedWebsite.id);

      if (res.ok && res.data.success) {
        setShowRegenConfirmModal(false);
        setGeneratedCredentials({
          website: {
            name: selectedWebsite.name,
            website_id: selectedWebsite.website_id,
            website_url: selectedWebsite.website_url,
          },
          credentials: res.data.credentials,
          ingestion_endpoint: res.data.ingestion_endpoint || ingestionEndpoint,
          isRegen: true,
        });
        setShowCredentialSuccessModal(true);
        loadData();
      } else {
        showToastMessage(res.data?.error || 'Failed to regenerate credentials.', 'error');
      }
    } catch {
      showToastMessage('Network error. Failed to regenerate credentials.', 'error');
    } finally {
      setActionLoading(false);
    }
  }

  /* ─────────────────────────────────────────────────────────
     REVOKE CREDENTIALS
     ───────────────────────────────────────────────────────── */
  function openRevokeModal(w) {
    setSelectedWebsite(w);
    setShowRevokeConfirmModal(true);
    setActiveMenuId(null);
  }

  async function handleConfirmRevoke() {
    if (!selectedWebsite) return;
    setActionLoading(true);

    try {
      const res = await revokeCredentials(selectedWebsite.id);

      if (res.ok && res.data.success) {
        setShowRevokeConfirmModal(false);
        showToastMessage(`Credentials revoked for ${selectedWebsite.website_id}.`, 'warn');
        loadData();
      } else {
        showToastMessage(res.data?.error || 'Failed to revoke credentials.', 'error');
      }
    } catch {
      showToastMessage('Network error. Failed to revoke credentials.', 'error');
    } finally {
      setActionLoading(false);
    }
  }

  /* ─────────────────────────────────────────────────────────
     ENABLE / DISABLE
     ───────────────────────────────────────────────────────── */
  async function handleToggleStatus(w) {
    setActionLoading(true);
    setActiveMenuId(null);
    try {
      const isCurrentlyActive = w.status === 'ACTIVE';
      const fn = isCurrentlyActive ? disableWebsite : enableWebsite;
      const res = await fn(w.id);

      if (res.ok && res.data.success) {
        showToastMessage(
          `Website ${w.website_id} ${isCurrentlyActive ? 'disabled' : 'enabled'}.`
        );
        loadData();
      } else {
        showToastMessage(res.data?.error || 'Status update failed.', 'error');
      }
    } catch {
      showToastMessage('Network error updating status.', 'error');
    } finally {
      setActionLoading(false);
    }
  }

  /* ─────────────────────────────────────────────────────────
     DELETE WEBSITE
     ───────────────────────────────────────────────────────── */
  function openDeleteModal(w) {
    setSelectedWebsite(w);
    setShowDeleteConfirmModal(true);
    setActiveMenuId(null);
  }

  async function handleConfirmDelete() {
    if (!selectedWebsite) return;
    setActionLoading(true);

    try {
      const res = await deleteWebsite(selectedWebsite.id);

      if (res.ok && res.data.success) {
        setShowDeleteConfirmModal(false);
        showToastMessage(`Website ${selectedWebsite.website_id} deleted.`);
        loadData();
      } else {
        showToastMessage(res.data?.error || 'Failed to delete website.', 'error');
      }
    } catch {
      showToastMessage('Network error deleting website.', 'error');
    } finally {
      setActionLoading(false);
    }
  }

  /* ─────────────────────────────────────────────────────────
     INTEGRATION DRAWER / MODAL
     ───────────────────────────────────────────────────────── */
  function openIntegrationModal(w) {
    setSelectedWebsite(w);
    setShowIntegrationModal(true);
    setActiveMenuId(null);
  }

  /* ─────────────────────────────────────────────────────────
     COPY INTEGRATION DETAILS FORMATTER
     ───────────────────────────────────────────────────────── */
  function buildIntegrationDetailsText(web, creds) {
    const endpoint = creds?.ingestion_endpoint || ingestionEndpoint;
    const apiKey = creds?.credentials?.api_key || '••••••••••••••••';
    const secretKey = creds?.credentials?.secret_key || '••••••••••••••••';

    return `SOC CoPilot Integration

Website: ${web.name}
Website ID: ${web.website_id}

SOC Endpoint:
${endpoint}

API Key:
${apiKey}

Secret Key:
${secretKey}

IMPORTANT:
This is for backend/server-side integration only.
Never expose the API key or secret key in frontend/client-side code.`;
  }

  /* ─────────────────────────────────────────────────────────
     FILTERED WEBSITES LIST
     ───────────────────────────────────────────────────────── */
  const filteredWebsites = websites.filter((w) => {
    // Search
    if (searchTerm.trim()) {
      const q = searchTerm.toLowerCase();
      const matchName = w.name?.toLowerCase().includes(q);
      const matchId = w.website_id?.toLowerCase().includes(q);
      const matchUrl = w.website_url?.toLowerCase().includes(q);
      const matchClient = w.client_name?.toLowerCase().includes(q);
      if (!matchName && !matchId && !matchUrl && !matchClient) return false;
    }
    // Filter status
    if (filterStatus !== 'ALL') {
      if (filterStatus === 'ACTIVE' && w.status !== 'ACTIVE') return false;
      if (filterStatus === 'DISABLED' && w.status !== 'DISABLED') return false;
      if (['CONNECTED', 'PENDING', 'DISCONNECTED', 'REVOKED'].includes(filterStatus)) {
        if (w.integration_status !== filterStatus) return false;
      }
    }
    // Filter client
    if (filterClient !== 'ALL' && w.client_id !== filterClient) return false;
    // Filter environment
    if (filterEnv !== 'ALL' && w.environment !== filterEnv) return false;

    return true;
  });

  return (
    <SuperAdminLayout pageTitle="Websites & Applications">
      <div className="sa-page">
        {/* ── Toast Notification ── */}
        {toast && (
          <div className={`sa-toast sa-toast--${toast.type}`}>
            {toast.type === 'success' && <Check size={16} strokeWidth={2.5} />}
            {toast.type === 'error' && <AlertTriangle size={16} strokeWidth={2.5} />}
            {toast.type === 'warn' && <AlertOctagon size={16} strokeWidth={2.5} />}
            <span>{toast.message}</span>
          </div>
        )}

        {/* ── Page Header ── */}
        <div className="sa-page-heading">
          <div>
            <div className="sa-hero-eyebrow" style={{ marginBottom: 6 }}>
              <span className="sa-hero-eyebrow-dot" />
              <span className="sa-hero-eyebrow-text">APPLICATION INTEGRATION MANAGEMENT</span>
            </div>
            <h1 className="sa-page-h1">Websites & Applications</h1>
            <p className="sa-page-sub">
              Manage protected applications and their SOC CoPilot integrations.
            </p>
          </div>
          <button
            className="sa-btn sa-btn-primary"
            onClick={() => {
              setFormData({
                client_id: clients[0]?.id || '',
                name: '',
                website_url: '',
                website_type: 'Web Application',
                description: '',
                environment: 'Production',
              });
              setFormErrors({});
              setShowRegisterModal(true);
            }}
            id="btn-register-website"
          >
            <PlusCircle size={15} strokeWidth={2.2} /> Register Website
          </button>
        </div>

        {/* ── Summary Metric Cards ── */}
        <div className="sa-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, 1fr)' }}>
          {/* Card 1: Total Websites */}
          <div
            className="sa-kpi-card"
            style={{ '--kpi-accent': '#16B8FF', '--kpi-accent-border': '#16B8FF55' }}
          >
            <div className="sa-kpi-header">
              <div
                className="sa-kpi-icon"
                style={{ background: '#16B8FF18', border: '1px solid #16B8FF35', color: '#16B8FF' }}
              >
                <Globe size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Total Websites</span>
            </div>
            <div className="sa-kpi-body">
              <div>
                <div className="sa-kpi-value">{summary.total || websites.length}</div>
                <div className="sa-kpi-sub sa-kpi-change-pos">Registered endpoints</div>
              </div>
            </div>
          </div>

          {/* Card 2: Connected */}
          <div
            className="sa-kpi-card"
            style={{ '--kpi-accent': '#00E676', '--kpi-accent-border': '#00E67655' }}
          >
            <div className="sa-kpi-header">
              <div
                className="sa-kpi-icon"
                style={{ background: '#00E67618', border: '1px solid #00E67635', color: '#00E676' }}
              >
                <CheckCircle2 size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Connected</span>
            </div>
            <div className="sa-kpi-body">
              <div>
                <div className="sa-kpi-value" style={{ color: '#00E676' }}>
                  {summary.connected}
                </div>
                <div className="sa-kpi-sub sa-kpi-change-pos">Actively sending events</div>
              </div>
            </div>
          </div>

          {/* Card 3: Pending */}
          <div
            className="sa-kpi-card"
            style={{ '--kpi-accent': '#FFB020', '--kpi-accent-border': '#FFB02055' }}
          >
            <div className="sa-kpi-header">
              <div
                className="sa-kpi-icon"
                style={{ background: '#FFB02018', border: '1px solid #FFB02035', color: '#FFB020' }}
              >
                <Clock size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Pending</span>
            </div>
            <div className="sa-kpi-body">
              <div>
                <div className="sa-kpi-value" style={{ color: '#FFB020' }}>
                  {summary.pending}
                </div>
                <div className="sa-kpi-sub sa-kpi-change-warn">Awaiting first event</div>
              </div>
            </div>
          </div>

          {/* Card 4: Disconnected / Revoked */}
          <div
            className="sa-kpi-card"
            style={{ '--kpi-accent': '#FF3D4F', '--kpi-accent-border': '#FF3D4F55' }}
          >
            <div className="sa-kpi-header">
              <div
                className="sa-kpi-icon"
                style={{ background: '#FF3D4F18', border: '1px solid #FF3D4F35', color: '#FF3D4F' }}
              >
                <XCircle size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Disconnected</span>
            </div>
            <div className="sa-kpi-body">
              <div>
                <div className="sa-kpi-value" style={{ color: '#FF3D4F' }}>
                  {summary.disconnected}
                </div>
                <div className="sa-kpi-sub sa-kpi-change-warn">Offline or Revoked</div>
              </div>
            </div>
          </div>
        </div>

        {/* ── Filter & Search Toolbar ── */}
        <div className="sa-card" style={{ padding: '14px 18px', marginBottom: 18 }}>
          <div className="sa-filter-row" style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
            {/* Search Input */}
            <div style={{ position: 'relative', flex: '1 1 240px', minWidth: 200 }}>
              <Search
                size={14}
                style={{
                  position: 'absolute',
                  left: 12,
                  top: '50%',
                  transform: 'translateY(-50%)',
                  color: 'var(--sa-text-muted)',
                }}
              />
              <input
                type="text"
                placeholder="Search by ID, name, URL, or client..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="sa-input"
                style={{ paddingLeft: 36, width: '100%' }}
              />
            </div>

            {/* Status Filter */}
            <div style={{ width: 170 }}>
              <select
                value={filterStatus}
                onChange={(e) => setFilterStatus(e.target.value)}
                className="sa-input sa-select sa-filter-select"
                style={{ width: '100%' }}
                aria-label="Filter by status"
              >
                <option value="ALL">All Statuses</option>
                <option value="CONNECTED">Connected</option>
                <option value="PENDING">Pending</option>
                <option value="REVOKED">Revoked</option>
                <option value="ACTIVE">Active Websites</option>
                <option value="DISABLED">Disabled Websites</option>
              </select>
            </div>

            {/* Client Filter */}
            <div style={{ width: 180 }}>
              <select
                value={filterClient}
                onChange={(e) => setFilterClient(e.target.value)}
                className="sa-input sa-select sa-filter-select"
                style={{ width: '100%' }}
                aria-label="Filter by client"
              >
                <option value="ALL">All Clients</option>
                {clients.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </div>

            {/* Environment Filter */}
            <div style={{ width: 150 }}>
              <select
                value={filterEnv}
                onChange={(e) => setFilterEnv(e.target.value)}
                className="sa-input sa-select sa-filter-select"
                style={{ width: '100%' }}
                aria-label="Filter by environment"
              >
                <option value="ALL">All Envs</option>
                <option value="Production">Production</option>
                <option value="Staging">Staging</option>
                <option value="Development">Development</option>
              </select>
            </div>

            {/* Reset Button */}
            {(searchTerm || filterStatus !== 'ALL' || filterClient !== 'ALL' || filterEnv !== 'ALL') && (
              <button
                className="sa-btn sa-btn-ghost"
                onClick={() => {
                  setSearchTerm('');
                  setFilterStatus('ALL');
                  setFilterClient('ALL');
                  setFilterEnv('ALL');
                }}
                style={{ fontSize: 12, padding: '6px 12px' }}
              >
                Reset
              </button>
            )}
          </div>
        </div>

        {/* ── Main Data Table ── */}
        <div className="sa-card">
          {loading && (
            <div className="sa-loading-row" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, padding: 36 }}>
              <RefreshCw size={16} className="sa-spin" /> Loading websites & applications...
            </div>
          )}

          {error && (
            <div className="sa-error-row" style={{ padding: 24, textAlign: 'center' }}>
              <AlertTriangle size={20} style={{ margin: '0 auto 8px', color: 'var(--sa-red)' }} />
              <p style={{ margin: 0, fontWeight: 500 }}>{error}</p>
              {error.includes('Session expired') || error.includes('sign in') ? (
                <a
                  href="/super-admin/login"
                  className="sa-btn sa-btn-primary"
                  style={{ marginTop: 12, display: 'inline-flex' }}
                >
                  Sign In Again
                </a>
              ) : (
                <button className="sa-btn sa-btn-primary" onClick={loadData} style={{ marginTop: 12 }}>
                  Try Again
                </button>
              )}
            </div>
          )}

          {!loading && !error && filteredWebsites.length === 0 && (
            <div className="sa-empty-state" style={{ padding: '48px 24px' }}>
              <Globe size={36} strokeWidth={1.2} className="sa-empty-icon" style={{ color: 'var(--sa-green)', opacity: 0.6 }} />
              <h3 style={{ fontSize: 16, fontWeight: 700, margin: '12px 0 6px' }}>No Websites Found</h3>
              <p style={{ color: 'var(--sa-text-muted)', fontSize: 13, maxWidth: 360, margin: '0 auto 16px' }}>
                {websites.length === 0
                  ? 'No protected applications registered yet. Register your first website to generate API integration credentials.'
                  : 'No websites match the selected filter criteria.'}
              </p>
              {websites.length === 0 && (
                <button
                  className="sa-btn sa-btn-primary"
                  onClick={() => setShowRegisterModal(true)}
                >
                  <PlusCircle size={14} strokeWidth={2} /> Register First Website
                </button>
              )}
            </div>
          )}

          {!loading && !error && filteredWebsites.length > 0 && (
            <div className="sa-table-wrap">
              <table className="sa-table">
                <thead>
                  <tr>
                    <th style={{ width: 100 }}>Status</th>
                    <th style={{ width: 110 }}>Website ID</th>
                    <th>Website Name</th>
                    <th>Client</th>
                    <th>Website URL</th>
                    <th>Integration</th>
                    <th>Last Event</th>
                    <th>Created</th>
                    <th style={{ textAlign: 'right', width: 80 }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredWebsites.map((w) => {
                    const isConnected = w.integration_status === 'CONNECTED';
                    const isPending = w.integration_status === 'PENDING';
                    const isRevoked = w.integration_status === 'REVOKED';
                    const isActive = w.status === 'ACTIVE';

                    return (
                      <tr key={w.id}>
                        {/* Status (Active / Disabled) */}
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span
                              style={{
                                width: 8,
                                height: 8,
                                borderRadius: '50%',
                                background: isActive ? '#00E676' : '#667D72',
                                boxShadow: isActive ? '0 0 8px rgba(0,230,118,0.7)' : 'none',
                                display: 'inline-block',
                              }}
                            />
                            <span style={{ fontSize: 12, fontWeight: 600, color: isActive ? '#F4FFF8' : 'var(--sa-text-muted)' }}>
                              {isActive ? 'Active' : 'Disabled'}
                            </span>
                          </div>
                        </td>

                        {/* Website ID */}
                        <td>
                          <span className="sa-mono" style={{ fontSize: 12, fontWeight: 700, color: 'var(--sa-green)' }}>
                            {w.website_id}
                          </span>
                        </td>

                        {/* Website Name */}
                        <td>
                          <div className="sa-table-primary" style={{ fontWeight: 600 }}>
                            {w.name}
                          </div>
                          <div className="sa-table-secondary" style={{ fontSize: 11, display: 'flex', alignItems: 'center', gap: 6, marginTop: 2 }}>
                            <span className="sa-badge gray" style={{ fontSize: 10, padding: '1px 5px' }}>
                              {w.website_type || 'Web Application'}
                            </span>
                            <span style={{ opacity: 0.6 }}>•</span>
                            <span style={{ opacity: 0.7 }}>{w.environment}</span>
                          </div>
                        </td>

                        {/* Client */}
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <Building2 size={13} style={{ color: 'var(--sa-blue)', opacity: 0.8 }} />
                            <span style={{ fontSize: 12.5, fontWeight: 500 }}>{w.client_name}</span>
                          </div>
                        </td>

                        {/* Website URL */}
                        <td>
                          <a
                            href={w.website_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="sa-table-secondary sa-mono"
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: 4,
                              textDecoration: 'none',
                              color: 'var(--sa-text-sub)',
                              fontSize: 11.5,
                              maxWidth: 200,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            title={w.website_url}
                          >
                            <span>{w.website_url}</span>
                            <ExternalLink size={11} style={{ opacity: 0.6, flexShrink: 0 }} />
                          </a>
                        </td>

                        {/* Integration Status Badge */}
                        <td>
                          {isConnected && (
                            <span className="sa-badge green" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                              <CheckCircle2 size={11} /> Connected
                            </span>
                          )}
                          {isPending && (
                            <span className="sa-badge amber" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                              <Clock size={11} /> Pending
                            </span>
                          )}
                          {isRevoked && (
                            <span className="sa-badge red" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                              <ShieldAlert size={11} /> Revoked
                            </span>
                          )}
                          {!isConnected && !isPending && !isRevoked && (
                            <span className="sa-badge gray">Disconnected</span>
                          )}
                        </td>

                        {/* Last Event */}
                        <td style={{ fontSize: 12, color: w.last_event_at ? '#F4FFF8' : 'var(--sa-text-muted)' }}>
                          {formatRelativeTime(w.last_event_at)}
                        </td>

                        {/* Created Date */}
                        <td style={{ fontSize: 12, color: 'var(--sa-text-sub)' }}>
                          {formatDate(w.created_at)}
                        </td>

                        {/* Actions Menu */}
                        <td style={{ textAlign: 'right', position: 'relative' }}>
                          <button
                            className="sa-table-icon-btn"
                            onClick={(e) => {
                              e.stopPropagation();
                              setActiveMenuId(activeMenuId === w.id ? null : w.id);
                            }}
                            aria-label="Actions menu"
                            title="Actions"
                          >
                            <MoreVertical size={14} />
                          </button>

                          {/* Popover Action Menu */}
                          {activeMenuId === w.id && (
                            <div
                              ref={menuRef}
                              className="sa-action-menu"
                              style={{
                                position: 'absolute',
                                right: 0,
                                top: '100%',
                                zIndex: 100,
                                minWidth: 200,
                                background: 'rgba(3, 13, 8, 0.98)',
                                border: '1px solid var(--sa-border-strong)',
                                borderRadius: 8,
                                boxShadow: '0 10px 30px rgba(0,0,0,0.8), 0 0 15px rgba(0,230,118,0.1)',
                                padding: '4px 0',
                                backdropFilter: 'blur(12px)',
                              }}
                            >
                              <button
                                className="sa-action-menu-item"
                                onClick={() => openIntegrationModal(w)}
                              >
                                <Key size={13} style={{ color: 'var(--sa-green)' }} />
                                <span>Integration</span>
                              </button>

                              <button
                                className="sa-action-menu-item"
                                onClick={() => openEditModal(w)}
                              >
                                <Edit3 size={13} style={{ color: 'var(--sa-blue)' }} />
                                <span>Edit Website</span>
                              </button>

                              <button
                                className="sa-action-menu-item"
                                onClick={() => openRegenerateModal(w)}
                              >
                                <RefreshCw size={13} style={{ color: 'var(--sa-amber)' }} />
                                <span>Regenerate Credentials</span>
                              </button>

                              <button
                                className="sa-action-menu-item"
                                onClick={() => openRevokeModal(w)}
                              >
                                <ShieldAlert size={13} style={{ color: 'var(--sa-red)' }} />
                                <span>Revoke Credentials</span>
                              </button>

                              <div style={{ height: 1, background: 'var(--sa-border-sub)', margin: '4px 0' }} />

                              <button
                                className="sa-action-menu-item"
                                onClick={() => handleToggleStatus(w)}
                              >
                                <Radio size={13} style={{ color: isActive ? 'var(--sa-amber)' : 'var(--sa-green)' }} />
                                <span>{isActive ? 'Disable Website' : 'Enable Website'}</span>
                              </button>

                              <button
                                className="sa-action-menu-item sa-action-menu-item--danger"
                                onClick={() => openDeleteModal(w)}
                              >
                                <Trash2 size={13} />
                                <span>Delete Website</span>
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* ============================================================
            MODAL 1: REGISTER WEBSITE
            ============================================================ */}
        {showRegisterModal && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 560 }}>
              <div className="sa-modal-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <div
                    style={{
                      width: 34,
                      height: 34,
                      borderRadius: 8,
                      background: 'rgba(0,230,118,0.15)',
                      border: '1px solid rgba(0,230,118,0.3)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: 'var(--sa-green)',
                    }}
                  >
                    <Globe size={18} />
                  </div>
                  <div>
                    <h2 className="sa-modal-title">Register Protected Website</h2>
                    <p className="sa-modal-sub">
                      Generate unique Website ID and API credentials for telemetry ingestion.
                    </p>
                  </div>
                </div>
                <button
                  className="sa-modal-close"
                  onClick={() => setShowRegisterModal(false)}
                  aria-label="Close"
                >
                  <X size={16} />
                </button>
              </div>

              <form onSubmit={handleRegisterSubmit}>
                <div className="sa-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                  {formErrors.submit && (
                    <div className="sa-form-alert error">
                      <AlertTriangle size={14} />
                      <span>{formErrors.submit}</span>
                    </div>
                  )}

                  {/* Client Select */}
                  <div className="sa-form-group">
                    <label className="sa-label">
                      Client Organization <span style={{ color: 'var(--sa-red)' }}>*</span>
                    </label>
                    <select
                      className={`sa-input sa-select ${formErrors.client_id ? 'sa-input-error' : ''}`}
                      value={formData.client_id}
                      onChange={(e) => setFormData({ ...formData, client_id: e.target.value })}
                      required
                    >
                      <option value="">-- Select Client Organization --</option>
                      {clients.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name}
                        </option>
                      ))}
                    </select>
                    {formErrors.client_id && <span className="sa-field-error">{formErrors.client_id}</span>}
                  </div>

                  {/* Website Name */}
                  <div className="sa-form-group">
                    <label className="sa-label">
                      Website Name <span style={{ color: 'var(--sa-red)' }}>*</span>
                    </label>
                    <input
                      type="text"
                      className={`sa-input ${formErrors.name ? 'sa-input-error' : ''}`}
                      placeholder="e.g. College ERP or E-Commerce Portal"
                      value={formData.name}
                      onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                      required
                    />
                    {formErrors.name && <span className="sa-field-error">{formErrors.name}</span>}
                  </div>

                  {/* Website URL */}
                  <div className="sa-form-group">
                    <label className="sa-label">
                      Website URL <span style={{ color: 'var(--sa-red)' }}>*</span>
                    </label>
                    <input
                      type="url"
                      className={`sa-input ${formErrors.website_url ? 'sa-input-error' : ''}`}
                      placeholder="https://college.example.com"
                      value={formData.website_url}
                      onChange={(e) => setFormData({ ...formData, website_url: e.target.value })}
                      required
                    />
                    {formErrors.website_url && <span className="sa-field-error">{formErrors.website_url}</span>}
                  </div>

                  {/* 2-col row: Type & Environment */}
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14 }}>
                    <div className="sa-form-group">
                      <label className="sa-label">Website Type</label>
                      <select
                        className="sa-input sa-select"
                        value={formData.website_type}
                        onChange={(e) => setFormData({ ...formData, website_type: e.target.value })}
                      >
                        {WEBSITE_TYPES.map((t) => (
                          <option key={t} value={t}>
                            {t}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="sa-form-group">
                      <label className="sa-label">Environment</label>
                      <select
                        className="sa-input sa-select"
                        value={formData.environment}
                        onChange={(e) => setFormData({ ...formData, environment: e.target.value })}
                      >
                        {ENVIRONMENTS.map((env) => (
                          <option key={env} value={env}>
                            {env}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {/* Description */}
                  <div className="sa-form-group">
                    <label className="sa-label">Description (Optional)</label>
                    <textarea
                      className="sa-input sa-textarea"
                      rows={2}
                      placeholder="Brief description of the protected application or ERP..."
                      value={formData.description}
                      onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                    />
                  </div>
                </div>

                <div className="sa-modal-footer">
                  <button
                    type="button"
                    className="sa-btn sa-btn-ghost"
                    onClick={() => setShowRegisterModal(false)}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="sa-btn sa-btn-primary"
                    disabled={actionLoading}
                  >
                    {actionLoading ? 'Registering…' : 'Register Website'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* ============================================================
            MODAL 2: CREDENTIAL SUCCESS SCREEN (Requirement 9 & 10)
            Shown ONLY ONCE after Registration or Regeneration!
            ============================================================ */}
        {showCredentialSuccessModal && generatedCredentials && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal sa-cred-modal" style={{ maxWidth: 620 }}>
              {/* Celebration Header */}
              <div className="sa-cred-header">
                <div className="sa-cred-badge-icon">
                  <CheckCircle2 size={24} strokeWidth={2.4} />
                </div>
                <div>
                  <h2 className="sa-modal-title" style={{ color: '#00FF88', fontSize: 19 }}>
                    {generatedCredentials.isRegen
                      ? '✓ Credentials Regenerated Successfully'
                      : '✓ Website Registered Successfully'}
                  </h2>
                  <p className="sa-modal-sub" style={{ fontSize: 13 }}>
                    Integration credentials for{' '}
                    <strong style={{ color: '#F4FFF8' }}>
                      {generatedCredentials.website?.name}
                    </strong>
                  </p>
                </div>
              </div>

              <div className="sa-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                {/* Security Warning Box */}
                <div className="sa-security-warning-banner">
                  <ShieldAlert size={20} style={{ color: '#FFB020', flexShrink: 0, marginTop: 2 }} />
                  <div>
                    <strong style={{ color: '#FFB020', display: 'block', fontSize: 13, marginBottom: 2 }}>
                      IMPORTANT: Save these credentials now!
                    </strong>
                    <span style={{ fontSize: 12, color: 'var(--sa-text-sub)', lineHeight: 1.4 }}>
                      The <strong>Secret Key</strong> will NOT be shown again. SOC CoPilot stores only a
                      one-way cryptographic hash and cannot recover it after closing this window.
                    </span>
                  </div>
                </div>

                {/* Website ID Field */}
                <div className="sa-cred-field-group">
                  <label className="sa-cred-field-label">Website ID</label>
                  <div className="sa-cred-input-wrap">
                    <input
                      type="text"
                      readOnly
                      value={generatedCredentials.website?.website_id || ''}
                      className="sa-cred-input sa-mono"
                    />
                    <button
                      type="button"
                      className="sa-cred-copy-btn"
                      onClick={() =>
                        handleCopy(
                          generatedCredentials.website?.website_id,
                          'website_id'
                        )
                      }
                      title="Copy Website ID"
                    >
                      {copiedKey === 'website_id' ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                {/* Ingestion Endpoint */}
                <div className="sa-cred-field-group">
                  <label className="sa-cred-field-label">SOC Ingestion Endpoint</label>
                  <div className="sa-cred-input-wrap">
                    <input
                      type="text"
                      readOnly
                      value={generatedCredentials.ingestion_endpoint}
                      className="sa-cred-input sa-mono"
                    />
                    <button
                      type="button"
                      className="sa-cred-copy-btn"
                      onClick={() =>
                        handleCopy(
                          generatedCredentials.ingestion_endpoint,
                          'endpoint'
                        )
                      }
                      title="Copy Endpoint URL"
                    >
                      {copiedKey === 'endpoint' ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                {/* API Key */}
                <div className="sa-cred-field-group">
                  <label className="sa-cred-field-label">API Key</label>
                  <div className="sa-cred-input-wrap">
                    <input
                      type="text"
                      readOnly
                      value={generatedCredentials.credentials?.api_key || ''}
                      className="sa-cred-input sa-mono"
                    />
                    <button
                      type="button"
                      className="sa-cred-copy-btn"
                      onClick={() =>
                        handleCopy(
                          generatedCredentials.credentials?.api_key,
                          'api_key'
                        )
                      }
                      title="Copy API Key"
                    >
                      {copiedKey === 'api_key' ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                {/* Secret Key */}
                <div className="sa-cred-field-group">
                  <label className="sa-cred-field-label" style={{ color: '#FFB020' }}>
                    Secret Key (Shown Once)
                  </label>
                  <div className="sa-cred-input-wrap sa-cred-input-wrap--secret">
                    <input
                      type="text"
                      readOnly
                      value={generatedCredentials.credentials?.secret_key || ''}
                      className="sa-cred-input sa-mono sa-cred-input--highlight"
                    />
                    <button
                      type="button"
                      className="sa-cred-copy-btn"
                      onClick={() =>
                        handleCopy(
                          generatedCredentials.credentials?.secret_key,
                          'secret_key'
                        )
                      }
                      title="Copy Secret Key"
                    >
                      {copiedKey === 'secret_key' ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>
              </div>

              {/* Modal Actions */}
              <div className="sa-modal-footer" style={{ justifyContent: 'space-between' }}>
                <button
                  type="button"
                  className="sa-btn sa-btn-secondary"
                  onClick={() => {
                    const text = buildIntegrationDetailsText(
                      generatedCredentials.website,
                      generatedCredentials
                    );
                    handleCopy(text, 'all_details');
                  }}
                >
                  {copiedKey === 'all_details' ? (
                    <>
                      <Check size={14} /> Details Copied!
                    </>
                  ) : (
                    <>
                      <Copy size={14} /> Copy Integration Details
                    </>
                  )}
                </button>

                <button
                  type="button"
                  className="sa-btn sa-btn-primary"
                  onClick={() => {
                    setShowCredentialSuccessModal(false);
                    setGeneratedCredentials(null);
                  }}
                >
                  Done
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ============================================================
            MODAL 3: INTEGRATION DETAILS MODAL / DRAWER (Requirement 11)
            ============================================================ */}
        {showIntegrationModal && selectedWebsite && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 640 }}>
              <div className="sa-modal-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <div
                    style={{
                      width: 36,
                      height: 36,
                      borderRadius: 8,
                      background: 'rgba(0,230,118,0.15)',
                      border: '1px solid rgba(0,230,118,0.3)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: 'var(--sa-green)',
                    }}
                  >
                    <Key size={18} />
                  </div>
                  <div>
                    <h2 className="sa-modal-title">Integration & Credentials</h2>
                    <p className="sa-modal-sub">
                      Connection parameters for {selectedWebsite.name} ({selectedWebsite.website_id})
                    </p>
                  </div>
                </div>
                <button
                  className="sa-modal-close"
                  onClick={() => setShowIntegrationModal(false)}
                >
                  <X size={16} />
                </button>
              </div>

              <div className="sa-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
                {/* Meta Details Grid */}
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(2, 1fr)',
                    gap: 12,
                    background: 'rgba(255,255,255,0.02)',
                    padding: 14,
                    borderRadius: 8,
                    border: '1px solid var(--sa-border-sub)',
                  }}
                >
                  <div>
                    <span className="sa-stat-label">Website Name</span>
                    <span className="sa-stat-value" style={{ fontSize: 13 }}>
                      {selectedWebsite.name}
                    </span>
                  </div>
                  <div>
                    <span className="sa-stat-label">Website ID</span>
                    <span className="sa-stat-value sa-mono" style={{ fontSize: 13, color: 'var(--sa-green)' }}>
                      {selectedWebsite.website_id}
                    </span>
                  </div>
                  <div>
                    <span className="sa-stat-label">Client Organization</span>
                    <span className="sa-stat-value" style={{ fontSize: 13 }}>
                      {selectedWebsite.client_name}
                    </span>
                  </div>
                  <div>
                    <span className="sa-stat-label">Environment</span>
                    <span className="sa-stat-value" style={{ fontSize: 13 }}>
                      {selectedWebsite.environment}
                    </span>
                  </div>
                  <div>
                    <span className="sa-stat-label">Website URL</span>
                    <span className="sa-stat-value sa-mono" style={{ fontSize: 12 }}>
                      {selectedWebsite.website_url}
                    </span>
                  </div>
                  <div>
                    <span className="sa-stat-label">Integration Status</span>
                    <span
                      className={`sa-badge ${
                        selectedWebsite.integration_status === 'CONNECTED'
                          ? 'green'
                          : selectedWebsite.integration_status === 'PENDING'
                          ? 'amber'
                          : 'red'
                      }`}
                      style={{ marginTop: 2, display: 'inline-block' }}
                    >
                      {selectedWebsite.integration_status}
                    </span>
                  </div>
                  <div>
                    <span className="sa-stat-label">Created At</span>
                    <span className="sa-stat-value" style={{ fontSize: 12 }}>
                      {formatDate(selectedWebsite.created_at)}
                    </span>
                  </div>
                  <div>
                    <span className="sa-stat-label">Last Event Telemetry</span>
                    <span className="sa-stat-value" style={{ fontSize: 12 }}>
                      {formatRelativeTime(selectedWebsite.last_event_at)}
                    </span>
                  </div>
                </div>

                {/* Ingestion Endpoint Box */}
                <div>
                  <label className="sa-label" style={{ marginBottom: 6, display: 'flex', justifyContent: 'space-between' }}>
                    <span>SOC CoPilot Ingestion Endpoint</span>
                    <span style={{ fontSize: 11, color: 'var(--sa-text-muted)' }}>POST /api/ingestion/events</span>
                  </label>
                  <div className="sa-cred-input-wrap">
                    <input
                      type="text"
                      readOnly
                      value={ingestionEndpoint}
                      className="sa-cred-input sa-mono"
                    />
                    <button
                      type="button"
                      className="sa-cred-copy-btn"
                      onClick={() => handleCopy(ingestionEndpoint, 'endpoint_drawer')}
                      title="Copy Endpoint"
                    >
                      {copiedKey === 'endpoint_drawer' ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                {/* Credentials Section */}
                <div style={{ borderTop: '1px solid var(--sa-border-sub)', paddingTop: 16 }}>
                  <h4 style={{ fontSize: 13, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--sa-text-sub)', marginBottom: 12 }}>
                    API Credentials
                  </h4>

                  {/* Masked API Key */}
                  <div className="sa-form-group" style={{ marginBottom: 12 }}>
                    <label className="sa-label">API Key</label>
                    <div className="sa-cred-input-wrap">
                      <input
                        type="text"
                        readOnly
                        value={selectedWebsite.api_key_masked || 'sk_live_••••••••••••••••'}
                        className="sa-cred-input sa-mono"
                        style={{ color: 'var(--sa-text-sub)' }}
                      />
                    </div>
                  </div>

                  {/* Masked Secret Key */}
                  <div className="sa-form-group" style={{ marginBottom: 12 }}>
                    <label className="sa-label">Secret Key</label>
                    <div className="sa-cred-input-wrap">
                      <input
                        type="text"
                        readOnly
                        value="••••••••••••••••••••••••••••••••"
                        className="sa-cred-input sa-mono"
                        style={{ letterSpacing: '0.15em', color: 'var(--sa-text-muted)' }}
                      />
                    </div>
                  </div>

                  {/* Security Notice */}
                  <div
                    style={{
                      background: 'rgba(255,176,32,0.06)',
                      border: '1px solid rgba(255,176,32,0.18)',
                      borderRadius: 6,
                      padding: '10px 12px',
                      fontSize: 12,
                      color: 'var(--sa-text-sub)',
                      lineHeight: 1.4,
                      display: 'flex',
                      gap: 8,
                    }}
                  >
                    <Lock size={15} style={{ color: '#FFB020', flexShrink: 0, marginTop: 1 }} />
                    <span>
                      Secret keys are cryptographically hashed and never stored or returned in plaintext.
                      If credentials are compromised or lost, regenerate them below.
                    </span>
                  </div>
                </div>

                {/* Action Buttons */}
                <div style={{ display: 'flex', gap: 10, marginTop: 4 }}>
                  <button
                    type="button"
                    className="sa-btn sa-btn-secondary"
                    onClick={() => {
                      setShowIntegrationModal(false);
                      openRegenerateModal(selectedWebsite);
                    }}
                    style={{ flex: 1 }}
                  >
                    <RefreshCw size={13} /> Regenerate Credentials
                  </button>

                  <button
                    type="button"
                    className="sa-btn sa-btn-danger"
                    onClick={() => {
                      setShowIntegrationModal(false);
                      openRevokeModal(selectedWebsite);
                    }}
                    style={{ flex: 1 }}
                  >
                    <ShieldAlert size={13} /> Revoke Credentials
                  </button>
                </div>
              </div>

              <div className="sa-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-ghost"
                  onClick={() => setShowIntegrationModal(false)}
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ============================================================
            MODAL 4: EDIT WEBSITE
            ============================================================ */}
        {showEditModal && selectedWebsite && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 540 }}>
              <div className="sa-modal-header">
                <div>
                  <h2 className="sa-modal-title">Edit Website Details</h2>
                  <p className="sa-modal-sub">
                    Update metadata for {selectedWebsite.website_id}
                  </p>
                </div>
                <button className="sa-modal-close" onClick={() => setShowEditModal(false)}>
                  <X size={16} />
                </button>
              </div>

              <form onSubmit={handleEditSubmit}>
                <div className="sa-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  {formErrors.submit && (
                    <div className="sa-form-alert error">
                      <AlertTriangle size={14} />
                      <span>{formErrors.submit}</span>
                    </div>
                  )}

                  <div className="sa-form-group">
                    <label className="sa-label">Website Name *</label>
                    <input
                      type="text"
                      className="sa-input"
                      value={formData.name}
                      onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                      required
                    />
                  </div>

                  <div className="sa-form-group">
                    <label className="sa-label">Website URL *</label>
                    <input
                      type="url"
                      className="sa-input"
                      value={formData.website_url}
                      onChange={(e) => setFormData({ ...formData, website_url: e.target.value })}
                      required
                    />
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                    <div className="sa-form-group">
                      <label className="sa-label">Website Type</label>
                      <select
                        className="sa-input sa-select"
                        value={formData.website_type}
                        onChange={(e) => setFormData({ ...formData, website_type: e.target.value })}
                      >
                        {WEBSITE_TYPES.map((t) => (
                          <option key={t} value={t}>
                            {t}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="sa-form-group">
                      <label className="sa-label">Environment</label>
                      <select
                        className="sa-input sa-select"
                        value={formData.environment}
                        onChange={(e) => setFormData({ ...formData, environment: e.target.value })}
                      >
                        {ENVIRONMENTS.map((env) => (
                          <option key={env} value={env}>
                            {env}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <div className="sa-form-group">
                    <label className="sa-label">Description</label>
                    <textarea
                      className="sa-input sa-textarea"
                      rows={2}
                      value={formData.description}
                      onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                    />
                  </div>
                </div>

                <div className="sa-modal-footer">
                  <button
                    type="button"
                    className="sa-btn sa-btn-ghost"
                    onClick={() => setShowEditModal(false)}
                  >
                    Cancel
                  </button>
                  <button type="submit" className="sa-btn sa-btn-primary" disabled={actionLoading}>
                    {actionLoading ? 'Saving…' : 'Save Changes'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* ============================================================
            MODAL 5: CONFIRM REGENERATE CREDENTIALS
            ============================================================ */}
        {showRegenConfirmModal && selectedWebsite && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 480 }}>
              <div className="sa-modal-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <div
                    style={{
                      width: 36,
                      height: 36,
                      borderRadius: 8,
                      background: 'rgba(255,176,32,0.15)',
                      border: '1px solid rgba(255,176,32,0.3)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: '#FFB020',
                    }}
                  >
                    <RefreshCw size={18} />
                  </div>
                  <div>
                    <h2 className="sa-modal-title">Regenerate Credentials?</h2>
                    <p className="sa-modal-sub">{selectedWebsite.website_id} — {selectedWebsite.name}</p>
                  </div>
                </div>
              </div>

              <div className="sa-modal-body">
                <div
                  style={{
                    background: 'rgba(255,176,32,0.07)',
                    border: '1px solid rgba(255,176,32,0.22)',
                    borderRadius: 8,
                    padding: '14px 16px',
                    fontSize: 13,
                    color: 'var(--sa-text)',
                    lineHeight: 1.5,
                  }}
                >
                  <p style={{ margin: 0 }}>
                    Regenerating credentials will <strong>invalidate the existing credentials</strong> immediately.
                    The connected website must update its integration configuration with the new keys.
                  </p>
                </div>
              </div>

              <div className="sa-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-ghost"
                  onClick={() => setShowRegenConfirmModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="sa-btn sa-btn-primary"
                  onClick={handleConfirmRegenerate}
                  disabled={actionLoading}
                  style={{ background: '#FFB020', color: '#010504', borderColor: '#FFB020' }}
                >
                  {actionLoading ? 'Regenerating…' : 'Regenerate Credentials'}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ============================================================
            MODAL 6: CONFIRM REVOKE CREDENTIALS
            ============================================================ */}
        {showRevokeConfirmModal && selectedWebsite && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 480 }}>
              <div className="sa-modal-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <div
                    style={{
                      width: 36,
                      height: 36,
                      borderRadius: 8,
                      background: 'rgba(255,61,79,0.15)',
                      border: '1px solid rgba(255,61,79,0.3)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: '#FF3D4F',
                    }}
                  >
                    <ShieldAlert size={18} />
                  </div>
                  <div>
                    <h2 className="sa-modal-title">Revoke Credentials?</h2>
                    <p className="sa-modal-sub">{selectedWebsite.website_id} — {selectedWebsite.name}</p>
                  </div>
                </div>
              </div>

              <div className="sa-modal-body">
                <div
                  style={{
                    background: 'rgba(255,61,79,0.07)',
                    border: '1px solid rgba(255,61,79,0.22)',
                    borderRadius: 8,
                    padding: '14px 16px',
                    fontSize: 13,
                    color: 'var(--sa-text)',
                    lineHeight: 1.5,
                  }}
                >
                  <p style={{ margin: 0 }}>
                    Revoking credentials will <strong>immediately stop this website from sending authenticated events</strong> to
                    SOC CoPilot. Any upcoming telemetry requests will be rejected with HTTP 403.
                  </p>
                </div>
              </div>

              <div className="sa-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-ghost"
                  onClick={() => setShowRevokeConfirmModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="sa-btn sa-btn-danger"
                  onClick={handleConfirmRevoke}
                  disabled={actionLoading}
                >
                  {actionLoading ? 'Revoking…' : 'Revoke Credentials'}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ============================================================
            MODAL 7: CONFIRM DELETE WEBSITE
            ============================================================ */}
        {showDeleteConfirmModal && selectedWebsite && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 460 }}>
              <div className="sa-modal-header">
                <div>
                  <h2 className="sa-modal-title" style={{ color: 'var(--sa-red)' }}>
                    Delete Website?
                  </h2>
                  <p className="sa-modal-sub">This action cannot be undone.</p>
                </div>
              </div>

              <div className="sa-modal-body">
                <p style={{ fontSize: 13, color: 'var(--sa-text-sub)', margin: 0 }}>
                  Are you sure you want to permanently delete{' '}
                  <strong style={{ color: '#F4FFF8' }}>{selectedWebsite.name}</strong> (
                  <span className="sa-mono" style={{ color: 'var(--sa-green)' }}>
                    {selectedWebsite.website_id}
                  </span>
                  )? All associated credentials and event configurations will be removed.
                </p>
              </div>

              <div className="sa-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-ghost"
                  onClick={() => setShowDeleteConfirmModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="sa-btn sa-btn-danger"
                  onClick={handleConfirmDelete}
                  disabled={actionLoading}
                >
                  {actionLoading ? 'Deleting…' : 'Delete Website'}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </SuperAdminLayout>
  );
}
