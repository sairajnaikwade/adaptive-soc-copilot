/**
 * WebsitesPage.jsx
 *
 * Route: /super-admin/websites
 *
 * Protected Applications & Integration Credential Management for Super Admin.
 * Features:
 * - Summary metric cards (Total, Connected, Pending, Disconnected/Revoked)
 * - Search and multi-filter toolbar
 * - Table with Website ID, Website Name, Client, Type, Environment, Integration Status, Last Event, Status, Actions
 * - ACTIVE / DISABLED Lifecycle Management with confirmation modals (No permanent delete in normal UI)
 * - Redesigned 2-Column Register Protected Website Modal with Client selection validation
 * - Credential Success Modal (Shown ONCE with Copy API Key, Copy Secret Key, Copy Integration Details)
 * - Integration Details Modal/Drawer with masked secrets and configurable ingestion endpoint
 * - Regenerate Credentials confirmation & 1-time display
 * - Revoke Credentials confirmation
 */

import React, { useEffect, useState, useRef, useMemo } from 'react';
import { useSearchParams, Link } from 'react-router-dom';
import {
  Globe,
  PlusCircle,
  Search,
  CheckCircle2,
  Clock,
  AlertTriangle,
  XCircle,
  MoreVertical,
  ExternalLink,
  Copy,
  Check,
  Key,
  ShieldAlert,
  RefreshCw,
  Edit3,
  Building2,
  Lock,
  Radio,
  X,
  AlertOctagon,
  Power,
  ShieldCheck,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';

const TABLE_SORT_ACCESSORS = {};
import {
  fetchWebsites,
  fetchClients,
  registerWebsite,
  updateWebsite,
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

const DEFAULT_INGESTION_ENDPOINT = '/api/ingestion/events';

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

  // Filters & Search (the topbar global search arrives as ?q=)
  const queryParam = searchParams.get('q') || '';
  const [searchTerm, setSearchTerm] = useState(queryParam);
  const [appliedQueryParam, setAppliedQueryParam] = useState(queryParam);
  if (queryParam !== appliedQueryParam) {
    setAppliedQueryParam(queryParam);
    setSearchTerm(queryParam);
  }
  const [filterWebsiteStatus, setFilterWebsiteStatus] = useState('ALL'); // ALL, ACTIVE, DISABLED
  const [filterIntegrationStatus, setFilterIntegrationStatus] = useState('ALL'); // ALL, CONNECTED, PENDING, DISCONNECTED, REVOKED
  const [filterClient, setFilterClient] = useState('ALL');
  const [filterEnv, setFilterEnv] = useState('ALL');

  // Modals / Drawers
  const [showRegisterModal, setShowRegisterModal] = useState(false);
  const [showEditModal, setShowEditModal] = useState(false);
  const [showIntegrationModal, setShowIntegrationModal] = useState(false);
  const [showCredentialSuccessModal, setShowCredentialSuccessModal] = useState(false);
  const [showRegenConfirmModal, setShowRegenConfirmModal] = useState(false);
  const [showRevokeConfirmModal, setShowRevokeConfirmModal] = useState(false);

  // Lifecycle Toggle Confirmation Modal (Enable / Disable)
  const [statusConfirmModal, setStatusConfirmModal] = useState({
    isOpen: false,
    website: null,
    targetStatus: 'DISABLED', // 'ACTIVE' or 'DISABLED'
  });

  // Active item tracking
  const [selectedWebsite, setSelectedWebsite] = useState(null);
  const [activeMenuId, setActiveMenuId] = useState(null);
  const [actionLoading, setActionLoading] = useState(false);

  // Credentials for 1-time success screen
  const [generatedCredentials, setGeneratedCredentials] = useState(null);

  // Form states for Register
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

  // Auto trigger register modal if ?action=register or ?register=true in URL
  useEffect(() => {
    if (
      searchParams.get('action') === 'register' ||
      searchParams.get('register') === 'true' ||
      searchParams.get('new') === 'true'
    ) {
      const targetClient = searchParams.get('client');
      if (targetClient) {
        setFormData((prev) => ({ ...prev, client_id: targetClient }));
      }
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

  // Active clients for registration dropdown
  const activeClients = useMemo(() => {
    return clients.filter((c) => c.is_active || c.status === 'ACTIVE');
  }, [clients]);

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
     REGISTER FORM VALIDATION & SUBMISSION
     ───────────────────────────────────────────────────────── */
  function validateForm() {
    const errors = {};
    if (!formData.client_id) {
      errors.client_id = 'Please select a Client Organization.';
    }
    if (!formData.name.trim()) {
      errors.name = 'Website Name is required.';
    }
    if (!formData.website_url.trim()) {
      errors.website_url = 'Website URL is required.';
    } else {
      try {
        const u = new URL(formData.website_url.trim());
        if (u.protocol !== 'http:' && u.protocol !== 'https:') {
          errors.website_url = 'URL must begin with http:// or https://';
        }
      } catch {
        errors.website_url = 'Please enter a valid URL (e.g. https://college.example.com)';
      }
    }
    setFormErrors(errors);
    return Object.keys(errors).length === 0;
  }

  async function handleRegisterSubmit(e) {
    e.preventDefault();
    if (!validateForm()) return;

    setActionLoading(true);
    try {
      const payload = {
        client_id: formData.client_id,
        name: formData.name.trim(),
        website_url: formData.website_url.trim(),
        website_type: formData.website_type,
        description: formData.description.trim(),
        environment: formData.environment,
      };

      const { ok, data } = await registerWebsite(payload);
      if (ok && data.success) {
        setShowRegisterModal(false);
        setGeneratedCredentials({
          website: data.website,
          credentials: data.credentials,
          ingestion_endpoint: data.ingestion_endpoint || ingestionEndpoint,
          isRegen: false,
        });
        setShowCredentialSuccessModal(true);

        // Reset form
        setFormData({
          client_id: activeClients[0]?.id || '',
          name: '',
          website_url: '',
          website_type: 'Web Application',
          description: '',
          environment: 'Production',
        });
        setFormErrors({});

        // Refresh data
        loadData();
      } else {
        setFormErrors({ submit: data.error || 'Failed to register website.' });
      }
    } catch {
      setFormErrors({ submit: 'Network error. Could not register website.' });
    } finally {
      setActionLoading(false);
    }
  }

  /* ─────────────────────────────────────────────────────────
     EDIT FORM SUBMISSION
     ───────────────────────────────────────────────────────── */
  async function handleEditSubmit(e) {
    e.preventDefault();
    if (!selectedWebsite) return;

    setActionLoading(true);
    try {
      const payload = {
        name: formData.name.trim(),
        website_url: formData.website_url.trim(),
        website_type: formData.website_type,
        description: formData.description.trim(),
        environment: formData.environment,
      };

      const { ok, data } = await updateWebsite(selectedWebsite.id, payload);
      if (ok && data.success) {
        showToastMessage('Website updated successfully.');
        setShowEditModal(false);
        loadData();
      } else {
        setFormErrors({ submit: data.error || 'Failed to update website.' });
      }
    } catch {
      setFormErrors({ submit: 'Network error updating website.' });
    } finally {
      setActionLoading(false);
    }
  }

  /* ─────────────────────────────────────────────────────────
     ENABLE / DISABLE LIFECYCLE HANDLERS (No deletion)
     ───────────────────────────────────────────────────────── */
  function openStatusConfirmModal(w) {
    const targetStatus = w.status === 'ACTIVE' ? 'DISABLED' : 'ACTIVE';
    setStatusConfirmModal({
      isOpen: true,
      website: w,
      targetStatus,
    });
    setActiveMenuId(null);
  }

  function closeStatusConfirmModal() {
    setStatusConfirmModal({
      isOpen: false,
      website: null,
      targetStatus: 'DISABLED',
    });
  }

  async function handleConfirmStatusChange() {
    if (!statusConfirmModal.website) return;
    const { website: w, targetStatus } = statusConfirmModal;

    setActionLoading(true);
    try {
      const actionFn = targetStatus === 'ACTIVE' ? enableWebsite : disableWebsite;
      const { ok, data } = await actionFn(w.id);

      if (ok && data.success) {
        showToastMessage(
          targetStatus === 'ACTIVE'
            ? `Website ${w.website_id} has been enabled.`
            : `Website ${w.website_id} has been disabled.`
        );
        // Update local state
        setWebsites((prev) =>
          prev.map((item) => (item.id === w.id ? { ...item, status: targetStatus } : item))
        );
        closeStatusConfirmModal();
      } else {
        showToastMessage(data?.error || `Failed to update status for ${w.website_id}.`, 'error');
      }
    } catch {
      showToastMessage('Network error updating website status.', 'error');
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
      const { ok, data } = await regenerateCredentials(selectedWebsite.id);
      if (ok && data.success) {
        setShowRegenConfirmModal(false);
        setGeneratedCredentials({
          website: selectedWebsite,
          credentials: data.credentials,
          ingestion_endpoint: data.ingestion_endpoint || ingestionEndpoint,
          isRegen: true,
        });
        setShowCredentialSuccessModal(true);
        loadData();
      } else {
        showToastMessage(data.error || 'Failed to regenerate credentials.', 'error');
      }
    } catch {
      showToastMessage('Network error regenerating credentials.', 'error');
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
      const { ok, data } = await revokeCredentials(selectedWebsite.id);
      if (ok && data.success) {
        showToastMessage(`Credentials revoked for ${selectedWebsite.website_id}.`, 'warn');
        setShowRevokeConfirmModal(false);
        loadData();
      } else {
        showToastMessage(data.error || 'Failed to revoke credentials.', 'error');
      }
    } catch {
      showToastMessage('Network error revoking credentials.', 'error');
    } finally {
      setActionLoading(false);
    }
  }

  function openEditModal(w) {
    setSelectedWebsite(w);
    setFormData({
      client_id: w.client_id,
      name: w.name,
      website_url: w.website_url,
      website_type: w.website_type,
      description: w.description || '',
      environment: w.environment,
    });
    setFormErrors({});
    setShowEditModal(true);
    setActiveMenuId(null);
  }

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
  const filteredWebsites = useMemo(() => {
    return websites.filter((w) => {
      // Search filter
      if (searchTerm.trim()) {
        const q = searchTerm.toLowerCase();
        const matchName = w.name?.toLowerCase().includes(q);
        const matchId = w.website_id?.toLowerCase().includes(q);
        const matchUrl = w.website_url?.toLowerCase().includes(q);
        const matchClient = w.client_name?.toLowerCase().includes(q);
        if (!matchName && !matchId && !matchUrl && !matchClient) return false;
      }
      // Website Status filter (ACTIVE / DISABLED)
      if (filterWebsiteStatus !== 'ALL') {
        if (filterWebsiteStatus === 'ACTIVE' && w.status !== 'ACTIVE') return false;
        if (filterWebsiteStatus === 'DISABLED' && w.status !== 'DISABLED') return false;
      }
      // Integration Status filter
      if (filterIntegrationStatus !== 'ALL') {
        if (w.integration_status !== filterIntegrationStatus) return false;
      }
      // Client filter
      if (filterClient !== 'ALL' && w.client_id !== filterClient) return false;
      // Environment filter
      if (filterEnv !== 'ALL' && w.environment !== filterEnv) return false;

      return true;
    });
  }, [websites, searchTerm, filterWebsiteStatus, filterIntegrationStatus, filterClient, filterEnv]);

  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(filteredWebsites, TABLE_SORT_ACCESSORS);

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
                client_id: activeClients[0]?.id || '',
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
            <PlusCircle size={15} strokeWidth={2.2} />
            <span>Register Website</span>
          </button>
        </div>

        {/* ── Summary Metric Cards ── */}
        <div className="sa-kpi-grid sa-kpi-grid--4">
          {/* Card 1: Total Websites */}
          <div className="sa-kpi-card" style={{ '--kpi-accent': '#16B8FF', '--kpi-accent-border': '#16B8FF55' }}>
            <div className="sa-kpi-header">
              <div className="sa-kpi-icon" style={{ background: '#16B8FF18', border: '1px solid #16B8FF35', color: '#16B8FF' }}>
                <Globe size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Total Websites</span>
            </div>
            <div className="sa-kpi-body">
              <div>
                <div className="sa-kpi-value">{summary.total || websites.length}</div>
                <div className="sa-kpi-sub">Registered endpoints</div>
              </div>
            </div>
          </div>

          {/* Card 2: Connected */}
          <div className="sa-kpi-card" style={{ '--kpi-accent': '#00E676', '--kpi-accent-border': '#00E67655' }}>
            <div className="sa-kpi-header">
              <div className="sa-kpi-icon" style={{ background: '#00E67618', border: '1px solid #00E67635', color: '#00E676' }}>
                <CheckCircle2 size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Connected</span>
            </div>
            <div className="sa-kpi-body">
              <div>
                <div className="sa-kpi-value" style={{ color: '#00E676' }}>
                  {summary.connected}
                </div>
                <div className="sa-kpi-sub">Actively sending events</div>
              </div>
            </div>
          </div>

          {/* Card 3: Pending */}
          <div className="sa-kpi-card" style={{ '--kpi-accent': '#FFB020', '--kpi-accent-border': '#FFB02055' }}>
            <div className="sa-kpi-header">
              <div className="sa-kpi-icon" style={{ background: '#FFB02018', border: '1px solid #FFB02035', color: '#FFB020' }}>
                <Clock size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Pending</span>
            </div>
            <div className="sa-kpi-body">
              <div>
                <div className="sa-kpi-value" style={{ color: '#FFB020' }}>
                  {summary.pending}
                </div>
                <div className="sa-kpi-sub">Awaiting first event</div>
              </div>
            </div>
          </div>

          {/* Card 4: Disconnected / Revoked */}
          <div className="sa-kpi-card" style={{ '--kpi-accent': '#FF3D4F', '--kpi-accent-border': '#FF3D4F55' }}>
            <div className="sa-kpi-header">
              <div className="sa-kpi-icon" style={{ background: '#FF3D4F18', border: '1px solid #FF3D4F35', color: '#FF3D4F' }}>
                <XCircle size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Disconnected</span>
            </div>
            <div className="sa-kpi-body">
              <div>
                <div className="sa-kpi-value" style={{ color: '#FF3D4F' }}>
                  {summary.disconnected}
                </div>
                <div className="sa-kpi-sub">Offline or Revoked</div>
              </div>
            </div>
          </div>
        </div>

        {/* ── Filter & Search Toolbar ── */}
        <div className="sa-card" style={{ padding: '14px 18px', marginBottom: 18 }}>
          <div className="sa-filter-row" style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
            {/* Search Input */}
            <div style={{ position: 'relative', flex: '1 1 220px', minWidth: 180 }}>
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
                style={{ paddingLeft: 36, width: '100%', height: 38, fontSize: '0.85rem' }}
              />
            </div>

            {/* Website Status Filter (ACTIVE / DISABLED) */}
            <div style={{ width: 155 }}>
              <select
                value={filterWebsiteStatus}
                onChange={(e) => setFilterWebsiteStatus(e.target.value)}
                className="sa-input sa-select sa-filter-select"
                style={{ width: '100%', height: 38, fontSize: '0.85rem' }}
                aria-label="Filter by website status"
              >
                <option value="ALL">All Lifecycle</option>
                <option value="ACTIVE">Active Websites</option>
                <option value="DISABLED">Disabled Websites</option>
              </select>
            </div>

            {/* Integration Status Filter */}
            <div style={{ width: 165 }}>
              <select
                value={filterIntegrationStatus}
                onChange={(e) => setFilterIntegrationStatus(e.target.value)}
                className="sa-input sa-select sa-filter-select"
                style={{ width: '100%', height: 38, fontSize: '0.85rem' }}
                aria-label="Filter by integration status"
              >
                <option value="ALL">All Integrations</option>
                <option value="CONNECTED">Connected</option>
                <option value="PENDING">Pending</option>
                <option value="DISCONNECTED">Disconnected</option>
                <option value="REVOKED">Revoked</option>
              </select>
            </div>

            {/* Client Filter */}
            <div style={{ width: 165 }}>
              <select
                value={filterClient}
                onChange={(e) => setFilterClient(e.target.value)}
                className="sa-input sa-select sa-filter-select"
                style={{ width: '100%', height: 38, fontSize: '0.85rem' }}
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
            <div style={{ width: 145 }}>
              <select
                value={filterEnv}
                onChange={(e) => setFilterEnv(e.target.value)}
                className="sa-input sa-select sa-filter-select"
                style={{ width: '100%', height: 38, fontSize: '0.85rem' }}
                aria-label="Filter by environment"
              >
                <option value="ALL">All Envs</option>
                <option value="Production">Production</option>
                <option value="Staging">Staging</option>
                <option value="Development">Development</option>
              </select>
            </div>

            {/* Reset Button */}
            {(searchTerm || filterWebsiteStatus !== 'ALL' || filterIntegrationStatus !== 'ALL' || filterClient !== 'ALL' || filterEnv !== 'ALL') && (
              <button
                className="sa-btn sa-btn-ghost"
                onClick={() => {
                  setSearchTerm('');
                  setFilterWebsiteStatus('ALL');
                  setFilterIntegrationStatus('ALL');
                  setFilterClient('ALL');
                  setFilterEnv('ALL');
                }}
                style={{ fontSize: 12, padding: '6px 12px', height: 38 }}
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
            <div className="sa-empty-state" style={{ padding: '48px 24px', textAlign: 'center' }}>
              <Globe size={36} strokeWidth={1.2} className="sa-empty-icon" style={{ color: 'var(--sa-green)', opacity: 0.6, margin: '0 auto 12px' }} />
              <h3 style={{ fontSize: 16, fontWeight: 700, margin: '0 0 6px' }}>No Websites Found</h3>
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
                    <SortableTh label="Website ID" sortKey="website_id" sort={tableSort} onSort={toggleTableSort} style={{ width: 100 }} />
                    <SortableTh label="Website Name" sortKey="name" sort={tableSort} onSort={toggleTableSort} />
                    <SortableTh label="Client" sortKey="client_name" sort={tableSort} onSort={toggleTableSort} />
                    <SortableTh label="Type" sortKey="website_type" sort={tableSort} onSort={toggleTableSort} />
                    <SortableTh label="Environment" sortKey="environment" sort={tableSort} onSort={toggleTableSort} />
                    <SortableTh label="Integration Status" sortKey="integration_status" sort={tableSort} onSort={toggleTableSort} />
                    <SortableTh label="Last Event" sortKey="last_event_at" sort={tableSort} onSort={toggleTableSort} />
                    <SortableTh label="Status" sortKey="status" sort={tableSort} onSort={toggleTableSort} style={{ width: 110 }} />
                    <th style={{ textAlign: 'right', width: 160 }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {sortedRows.map((w, index) => {
                    const isConnected = w.integration_status === 'CONNECTED';
                    const isPending = w.integration_status === 'PENDING';
                    const isRevoked = w.integration_status === 'REVOKED';
                    const isActive = w.status === 'ACTIVE';
                    const openUpward = index >= Math.max(1, filteredWebsites.length - 2) && filteredWebsites.length > 2;

                    return (
                      <tr key={w.id}>
                        {/* Website ID */}
                        <td>
                          <span className="sa-mono" style={{ fontSize: 12, fontWeight: 700, color: '#16B8FF' }}>
                            {w.website_id}
                          </span>
                        </td>

                        {/* Website Name */}
                        <td>
                          <div className="sa-table-primary" style={{ fontWeight: 600 }}>
                            {w.name}
                          </div>
                          <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', fontFamily: 'var(--sa-font-mono)', marginTop: 2 }}>
                            {w.website_url}
                          </div>
                        </td>

                        {/* Client */}
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <Building2 size={13} style={{ color: 'var(--sa-blue)', opacity: 0.8 }} />
                            <span style={{ fontSize: 12.5, fontWeight: 500 }}>{w.client_name}</span>
                          </div>
                        </td>

                        {/* Type */}
                        <td>
                          <span className="sa-badge gray" style={{ fontSize: '0.72rem', padding: '2px 6px' }}>
                            {w.website_type || 'Web Application'}
                          </span>
                        </td>

                        {/* Environment */}
                        <td>
                          <span style={{ fontSize: 12, color: 'var(--sa-text-sub)' }}>
                            {w.environment}
                          </span>
                        </td>

                        {/* Integration Status Badge */}
                        <td>
                          {isConnected && (
                            <span className="sa-badge green" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                              <CheckCircle2 size={11} /> CONNECTED
                            </span>
                          )}
                          {isPending && (
                            <span className="sa-badge amber" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                              <Clock size={11} /> PENDING
                            </span>
                          )}
                          {isRevoked && (
                            <span className="sa-badge red" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                              <ShieldAlert size={11} /> REVOKED
                            </span>
                          )}
                          {!isConnected && !isPending && !isRevoked && (
                            <span className="sa-badge gray">DISCONNECTED</span>
                          )}
                        </td>

                        {/* Last Event */}
                        <td style={{ fontSize: 12, color: w.last_event_at ? '#F4FFF8' : 'var(--sa-text-muted)' }}>
                          {formatRelativeTime(w.last_event_at)}
                        </td>

                        {/* Website Lifecycle Status Badge (ACTIVE / DISABLED) */}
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
                            <span
                              className={`sa-badge ${isActive ? 'green' : 'gray'}`}
                              style={{ fontSize: '0.74rem', padding: '2px 8px', letterSpacing: '0.04em' }}
                            >
                              {isActive ? 'ACTIVE' : 'DISABLED'}
                            </span>
                          </div>
                        </td>

                        {/* Actions: Manage | Disable/Enable + Overflow Menu */}
                        <td style={{ textAlign: 'right', position: 'relative' }}>
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            <Link
                              to={`/super-admin/websites/${w.id}`}
                              className="sa-btn sa-btn-subtle sa-btn-sm"
                              style={{ padding: '4px 9px', fontSize: '0.74rem', textDecoration: 'none' }}
                              title="Open Website Management Panel"
                            >
                              Manage
                            </Link>

                            {isActive ? (
                              <button
                                type="button"
                                className="sa-btn sa-btn-ghost sa-btn-sm"
                                style={{
                                  padding: '4px 8px',
                                  fontSize: '0.74rem',
                                  color: '#FFB020',
                                  borderColor: 'rgba(255, 176, 32, 0.3)',
                                }}
                                onClick={() => openStatusConfirmModal(w)}
                                title="Disable website operational state"
                              >
                                Disable
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="sa-btn sa-btn-secondary sa-btn-sm"
                                style={{
                                  padding: '4px 8px',
                                  fontSize: '0.74rem',
                                  color: '#00E676',
                                  borderColor: 'rgba(0, 230, 118, 0.35)',
                                }}
                                onClick={() => openStatusConfirmModal(w)}
                                title="Enable website operational state"
                              >
                                Enable
                              </button>
                            )}

                            <button
                              className="sa-table-icon-btn"
                              onClick={(e) => {
                                e.stopPropagation();
                                setActiveMenuId(activeMenuId === w.id ? null : w.id);
                              }}
                              aria-haspopup="true"
                              aria-expanded={activeMenuId === w.id}
                              aria-label="Actions menu"
                              title="More options"
                            >
                              <MoreVertical size={14} />
                            </button>
                          </div>

                          {/* Popover Action Menu */}
                          {activeMenuId === w.id && (
                            <div
                              ref={menuRef}
                              className={`sa-action-menu ${openUpward ? 'open-up' : 'open-down'}`}
                            >
                              <button
                                type="button"
                                className="sa-action-menu-item"
                                onClick={() => openIntegrationModal(w)}
                              >
                                <Key size={13} style={{ color: 'var(--sa-green)' }} />
                                <span>Integration Details</span>
                              </button>

                              <button
                                type="button"
                                className="sa-action-menu-item"
                                onClick={() => openEditModal(w)}
                              >
                                <Edit3 size={13} style={{ color: 'var(--sa-blue)' }} />
                                <span>Edit Metadata</span>
                              </button>

                              <button
                                type="button"
                                className="sa-action-menu-item"
                                onClick={() => openRegenerateModal(w)}
                              >
                                <RefreshCw size={13} style={{ color: 'var(--sa-amber)' }} />
                                <span>Regenerate Credentials</span>
                              </button>

                              <div className="sa-action-menu-divider" />

                              <button
                                type="button"
                                className="sa-action-menu-item sa-action-menu-item--danger"
                                onClick={() => openRevokeModal(w)}
                              >
                                <ShieldAlert size={13} style={{ color: 'var(--sa-red)' }} />
                                <span>Revoke Credentials</span>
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
            MODAL 1: REGISTER PROTECTED WEBSITE (Redesigned 2-Column Form)
            ============================================================ */}
        {showRegisterModal && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 680, width: '100%' }}>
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
                    <Globe size={18} />
                  </div>
                  <div>
                    <h2 className="sa-modal-title">REGISTER PROTECTED WEBSITE</h2>
                    <p className="sa-modal-sub" style={{ margin: 0 }}>
                      Register application endpoint and generate ingestion API credentials.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  className="sa-modal-close"
                  onClick={() => setShowRegisterModal(false)}
                  aria-label="Close"
                >
                  <X size={16} />
                </button>
              </div>

              <form onSubmit={handleRegisterSubmit}>
                <div className="sa-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 20, padding: '22px 26px' }}>
                  {formErrors.submit && (
                    <div className="sa-form-alert error" style={{ background: 'rgba(255, 61, 79, 0.1)', border: '1px solid rgba(255, 61, 79, 0.3)', padding: '10px 14px', borderRadius: 8, color: '#ff6b7a', fontSize: '0.85rem', display: 'flex', gap: 8, alignItems: 'center' }}>
                      <AlertTriangle size={15} />
                      <span>{formErrors.submit}</span>
                    </div>
                  )}

                  {/* No Active Clients Warning */}
                  {activeClients.length === 0 ? (
                    <div
                      style={{
                        padding: '24px 20px',
                        background: 'rgba(255, 176, 32, 0.08)',
                        border: '1px solid rgba(255, 176, 32, 0.3)',
                        borderRadius: 10,
                        textAlign: 'center',
                      }}
                    >
                      <Building2 size={32} style={{ color: '#FFB020', margin: '0 auto 10px', display: 'block' }} />
                      <h4 style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--sa-text)', margin: '0 0 6px' }}>
                        No Active Clients Available
                      </h4>
                      <p style={{ fontSize: '0.85rem', color: 'var(--sa-text-muted)', margin: '0 0 18px', maxWidth: 420, marginLeft: 'auto', marginRight: 'auto' }}>
                        No active clients available. Create an active client first before registering websites or applications.
                      </p>
                      <Link
                        to="/super-admin/clients/new"
                        className="sa-btn sa-btn-primary"
                        onClick={() => setShowRegisterModal(false)}
                        style={{ display: 'inline-flex' }}
                      >
                        <PlusCircle size={14} />
                        <span>Create Client</span>
                      </Link>
                    </div>
                  ) : (
                    <>
                      {/* ── SECTION: Basic Information ── */}
                      <div>
                        <div style={{ fontSize: '0.76rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.1em', color: 'var(--sa-green-bright)', marginBottom: 12, display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span>Basic Information</span>
                        </div>

                        {/* Row 1: Website Name & Client (2 equal columns) */}
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 14 }}>
                          <div className="sa-form-group">
                            <label className="sa-label" style={{ display: 'block', marginBottom: 6, fontSize: '0.82rem', fontWeight: 600 }}>
                              Website Name <span style={{ color: 'var(--sa-red)' }}>*</span>
                            </label>
                            <input
                              type="text"
                              className={`sa-input ${formErrors.name ? 'sa-input-error' : ''}`}
                              placeholder="e.g. College ERP"
                              value={formData.name}
                              onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                              style={{ width: '100%', height: 40 }}
                              required
                            />
                            {formErrors.name && <span className="sa-field-error" style={{ color: '#ff6b7a', fontSize: '0.74rem', marginTop: 3 }}>{formErrors.name}</span>}
                          </div>

                          <div className="sa-form-group">
                            <label className="sa-label" style={{ display: 'block', marginBottom: 6, fontSize: '0.82rem', fontWeight: 600 }}>
                              Client <span style={{ color: 'var(--sa-red)' }}>*</span>
                            </label>
                            <select
                              className={`sa-input sa-select ${formErrors.client_id ? 'sa-input-error' : ''}`}
                              value={formData.client_id}
                              onChange={(e) => setFormData({ ...formData, client_id: e.target.value })}
                              style={{ width: '100%', height: 40 }}
                              required
                            >
                              <option value="">Select Client ▼</option>
                              {activeClients.map((c) => (
                                <option key={c.id} value={c.id}>
                                  {c.name} {c.client_code ? `(${c.client_code})` : ''}
                                </option>
                              ))}
                            </select>
                            {formErrors.client_id && <span className="sa-field-error" style={{ color: '#ff6b7a', fontSize: '0.74rem', marginTop: 3 }}>{formErrors.client_id}</span>}
                          </div>
                        </div>

                        {/* Row 2: Website Type & Environment (2 equal columns) */}
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 14 }}>
                          <div className="sa-form-group">
                            <label className="sa-label" style={{ display: 'block', marginBottom: 6, fontSize: '0.82rem', fontWeight: 600 }}>
                              Website Type
                            </label>
                            <select
                              className="sa-input sa-select"
                              value={formData.website_type}
                              onChange={(e) => setFormData({ ...formData, website_type: e.target.value })}
                              style={{ width: '100%', height: 40 }}
                            >
                              {WEBSITE_TYPES.map((t) => (
                                <option key={t} value={t}>
                                  {t} ▼
                                </option>
                              ))}
                            </select>
                          </div>

                          <div className="sa-form-group">
                            <label className="sa-label" style={{ display: 'block', marginBottom: 6, fontSize: '0.82rem', fontWeight: 600 }}>
                              Environment
                            </label>
                            <select
                              className="sa-input sa-select"
                              value={formData.environment}
                              onChange={(e) => setFormData({ ...formData, environment: e.target.value })}
                              style={{ width: '100%', height: 40 }}
                            >
                              {ENVIRONMENTS.map((env) => (
                                <option key={env} value={env}>
                                  {env} ▼
                                </option>
                              ))}
                            </select>
                          </div>
                        </div>

                        {/* Row 3: Website URL (full width) */}
                        <div className="sa-form-group" style={{ marginBottom: 14 }}>
                          <label className="sa-label" style={{ display: 'block', marginBottom: 6, fontSize: '0.82rem', fontWeight: 600 }}>
                            Website URL <span style={{ color: 'var(--sa-red)' }}>*</span>
                          </label>
                          <input
                            type="url"
                            className={`sa-input ${formErrors.website_url ? 'sa-input-error' : ''}`}
                            placeholder="https://college.example.com"
                            value={formData.website_url}
                            onChange={(e) => setFormData({ ...formData, website_url: e.target.value })}
                            style={{ width: '100%', height: 40 }}
                            required
                          />
                          {formErrors.website_url && <span className="sa-field-error" style={{ color: '#ff6b7a', fontSize: '0.74rem', marginTop: 3 }}>{formErrors.website_url}</span>}
                        </div>

                        {/* Row 4: Description (full width) */}
                        <div className="sa-form-group">
                          <label className="sa-label" style={{ display: 'block', marginBottom: 6, fontSize: '0.82rem', fontWeight: 600 }}>
                            Description
                          </label>
                          <textarea
                            className="sa-input sa-textarea"
                            rows={2}
                            placeholder="Brief description of the protected application or ERP scope..."
                            value={formData.description}
                            onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                            style={{ width: '100%' }}
                          />
                        </div>
                      </div>

                      {/* ── SECTION: Integration Configuration ── */}
                      <div style={{ borderTop: '1px solid var(--sa-border-sub)', paddingTop: 16 }}>
                        <div style={{ fontSize: '0.76rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.1em', color: 'var(--sa-blue)', marginBottom: 12 }}>
                          Integration Configuration
                        </div>

                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
                          <div className="sa-form-group">
                            <label className="sa-label" style={{ display: 'block', marginBottom: 6, fontSize: '0.82rem', fontWeight: 600 }}>
                              Integration Status
                            </label>
                            <input
                              type="text"
                              readOnly
                              disabled
                              value="Pending / automatic"
                              className="sa-input"
                              style={{ width: '100%', height: 40, opacity: 0.7, background: 'rgba(255,255,255,0.03)', color: 'var(--sa-text-muted)' }}
                            />
                          </div>

                          <div className="sa-form-group">
                            <label className="sa-label" style={{ display: 'block', marginBottom: 6, fontSize: '0.82rem', fontWeight: 600 }}>
                              Website ID
                            </label>
                            <input
                              type="text"
                              readOnly
                              disabled
                              value="Generated automatically (e.g. WEB-001)"
                              className="sa-input"
                              style={{ width: '100%', height: 40, opacity: 0.7, background: 'rgba(255,255,255,0.03)', color: 'var(--sa-text-muted)' }}
                            />
                          </div>
                        </div>
                      </div>
                    </>
                  )}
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
                    disabled={actionLoading || activeClients.length === 0}
                  >
                    {actionLoading ? 'Registering…' : 'Register Website'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* ============================================================
            MODAL 2: CREDENTIAL SUCCESS SCREEN (Shown ONCE only)
            ============================================================ */}
        {showCredentialSuccessModal && generatedCredentials && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal sa-cred-modal" style={{ maxWidth: 620 }}>
              <div className="sa-cred-header">
                <div className="sa-cred-badge-icon">
                  <CheckCircle2 size={24} strokeWidth={2.4} />
                </div>
                <div>
                  <h2 className="sa-modal-title" style={{ color: '#00FF88', fontSize: 18 }}>
                    {generatedCredentials.isRegen
                      ? '✓ Credentials Regenerated Successfully'
                      : '✓ Website Registered Successfully'}
                  </h2>
                  <p className="sa-modal-sub" style={{ fontSize: 13, margin: 0 }}>
                    Integration credentials for{' '}
                    <strong style={{ color: '#F4FFF8' }}>
                      {generatedCredentials.website?.name}
                    </strong>
                  </p>
                </div>
              </div>

              <div className="sa-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                {/* Security Warning Box */}
                <div className="sa-security-warning-banner" style={{ background: 'rgba(255, 176, 32, 0.08)', border: '1px solid rgba(255, 176, 32, 0.25)', padding: '12px 14px', borderRadius: 8, display: 'flex', gap: 10 }}>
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
                      style={{ color: '#00FF88' }}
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
            MODAL 3: INTEGRATION DETAILS MODAL / DRAWER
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
                    <p className="sa-modal-sub" style={{ margin: 0 }}>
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
                    <span className="sa-stat-value sa-mono" style={{ fontSize: 13, color: '#16B8FF' }}>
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
                    <span className="sa-stat-label">Website Status</span>
                    <span
                      className={`sa-badge ${selectedWebsite.status === 'ACTIVE' ? 'green' : 'gray'}`}
                      style={{ marginTop: 2, display: 'inline-block' }}
                    >
                      {selectedWebsite.status}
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
            MODAL 4: EDIT WEBSITE METADATA
            ============================================================ */}
        {showEditModal && selectedWebsite && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 540 }}>
              <div className="sa-modal-header">
                <div>
                  <h2 className="sa-modal-title">Edit Website Details</h2>
                  <p className="sa-modal-sub" style={{ margin: 0 }}>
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
                    <div className="sa-form-alert error" style={{ color: '#ff6b7a', fontSize: '0.85rem' }}>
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
            MODAL 5: LIFECYCLE CONFIRMATION (Enable / Disable Website)
            ============================================================ */}
        {statusConfirmModal.isOpen && statusConfirmModal.website && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 480 }}>
              <div className="sa-modal-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <div
                    style={{
                      width: 36,
                      height: 36,
                      borderRadius: 8,
                      background:
                        statusConfirmModal.targetStatus === 'ACTIVE'
                          ? 'rgba(0, 230, 118, 0.15)'
                          : 'rgba(255, 176, 32, 0.15)',
                      border:
                        statusConfirmModal.targetStatus === 'ACTIVE'
                          ? '1px solid rgba(0, 230, 118, 0.35)'
                          : '1px solid rgba(255, 176, 32, 0.35)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: statusConfirmModal.targetStatus === 'ACTIVE' ? '#00E676' : '#FFB020',
                    }}
                  >
                    {statusConfirmModal.targetStatus === 'ACTIVE' ? (
                      <CheckCircle2 size={18} />
                    ) : (
                      <Power size={18} />
                    )}
                  </div>
                  <div>
                    <h2 className="sa-modal-title">
                      {statusConfirmModal.targetStatus === 'ACTIVE'
                        ? 'Enable this website integration?'
                        : 'Disable this website integration?'}
                    </h2>
                    <p className="sa-modal-sub" style={{ margin: 0 }}>
                      {statusConfirmModal.website.name} ({statusConfirmModal.website.website_id})
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  className="sa-modal-close"
                  onClick={closeStatusConfirmModal}
                >
                  <X size={16} />
                </button>
              </div>

              <div className="sa-modal-body">
                {statusConfirmModal.targetStatus === 'DISABLED' ? (
                  <div
                    style={{
                      background: 'rgba(255, 176, 32, 0.06)',
                      border: '1px solid rgba(255, 176, 32, 0.2)',
                      borderRadius: 8,
                      padding: '14px 16px',
                      fontSize: 13,
                      color: 'var(--sa-text)',
                      lineHeight: 1.5,
                    }}
                  >
                    <p style={{ margin: 0 }}>
                      Disabling this website integration will pause active telemetry ingestion and operational access.
                      The website record, credentials, and historical telemetry data will be <strong>safely preserved</strong>.
                    </p>
                  </div>
                ) : (
                  <div
                    style={{
                      background: 'rgba(0, 230, 118, 0.06)',
                      border: '1px solid rgba(0, 230, 118, 0.2)',
                      borderRadius: 8,
                      padding: '14px 16px',
                      fontSize: 13,
                      color: 'var(--sa-text)',
                      lineHeight: 1.5,
                    }}
                  >
                    <p style={{ margin: 0 }}>
                      Enable this website integration and restore its active operational state?
                    </p>
                  </div>
                )}
              </div>

              <div className="sa-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-ghost"
                  onClick={closeStatusConfirmModal}
                  disabled={actionLoading}
                >
                  Cancel
                </button>
                {statusConfirmModal.targetStatus === 'ACTIVE' ? (
                  <button
                    type="button"
                    className="sa-btn sa-btn-primary"
                    onClick={handleConfirmStatusChange}
                    disabled={actionLoading}
                  >
                    {actionLoading ? 'Enabling…' : 'Enable Website'}
                  </button>
                ) : (
                  <button
                    type="button"
                    className="sa-btn sa-btn-ghost"
                    style={{
                      background: 'rgba(255, 176, 32, 0.15)',
                      color: '#FFB020',
                      border: '1px solid rgba(255, 176, 32, 0.4)',
                    }}
                    onClick={handleConfirmStatusChange}
                    disabled={actionLoading}
                  >
                    {actionLoading ? 'Disabling…' : 'Disable Website'}
                  </button>
                )}
              </div>
            </div>
          </div>
        )}

        {/* ============================================================
            MODAL 6: CONFIRM REGENERATE CREDENTIALS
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
                    <p className="sa-modal-sub" style={{ margin: 0 }}>{selectedWebsite.website_id} — {selectedWebsite.name}</p>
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
            MODAL 7: CONFIRM REVOKE CREDENTIALS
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
                    <p className="sa-modal-sub" style={{ margin: 0 }}>{selectedWebsite.website_id} — {selectedWebsite.name}</p>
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
      </div>
    </SuperAdminLayout>
  );
}
