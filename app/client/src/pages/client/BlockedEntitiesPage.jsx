import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Ban, Lock, Shield, ShieldAlert, AlertTriangle, CheckCircle2,
  XCircle, Clock, RefreshCw, Search, Plus, Filter, X, User,
  Globe, Terminal, ExternalLink, ArrowRight, CornerDownRight, Check,
  RotateCw, Info, Layers, Calendar, ChevronRight, HelpCircle,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import { getSessionUser } from '../../services/authApi';
import {
  fetchBlockedEntities,
  blockEntity,
  unblockEntity,
  retryBlockSync,
  fetchProtectedWebsites,
} from '../../services/securityApi';
import { subscribeToRealtimeEvent } from '../../services/realtimeClient';

function formatTime(t) {
  if (!t) return '--';
  const d = new Date(t);
  return isNaN(d.getTime()) ? t : `${d.toLocaleDateString()} ${d.toLocaleTimeString()}`;
}

function formatRelative(t) {
  if (!t) return '--';
  const d = new Date(t);
  if (isNaN(d.getTime())) return '--';
  const sec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return d.toLocaleDateString();
}

function formatExpiryCountdown(expiresAt) {
  if (!expiresAt) return 'Permanent (Until manual unblock)';
  const exp = new Date(expiresAt).getTime();
  const now = Date.now();
  if (exp <= now) return 'Expired';
  const diffMinutes = Math.ceil((exp - now) / (1000 * 60));
  if (diffMinutes < 60) return `Expires in ~${diffMinutes}m (${new Date(expiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })})`;
  const diffHours = Math.ceil(diffMinutes / 60);
  if (diffHours < 24) return `Expires in ~${diffHours}h (${new Date(expiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })})`;
  const diffDays = Math.ceil(diffHours / 24);
  return `Expires in ~${diffDays}d (${new Date(expiresAt).toLocaleDateString()})`;
}

export default function BlockedEntitiesPage() {
  const user = getSessionUser() || { name: 'Admin', role: 'ADMIN' };
  const isAdmin = user.role === 'ADMIN';

  const [blocks, setBlocks] = useState([]);
  const [websites, setWebsites] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [actionMsg, setActionMsg] = useState(null);

  // Filter Tabs: 'ALL' | 'ACTIVE' | 'EXPIRED' | 'UNBLOCKED' | 'SYNC_ISSUES'
  const [activeTab, setActiveTab] = useState('ALL');

  // Secondary Filters
  const [filterType, setFilterType] = useState('ALL'); // 'ALL' | 'IP' | 'ACCOUNT'
  const [filterWebsite, setFilterWebsite] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  // Unblock Modal State
  const [unblockModalEntity, setUnblockModalEntity] = useState(null);
  const [unblockReason, setUnblockReason] = useState('');
  const [unblocking, setUnblocking] = useState(false);
  const [unblockError, setUnblockError] = useState(null);

  // Create Block Modal State
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [createType, setCreateType] = useState('IP'); // 'IP' | 'ACCOUNT'
  const [createValue, setCreateValue] = useState('');
  const [createWebsiteId, setCreateWebsiteId] = useState('ALL');
  const [createReason, setCreateReason] = useState('');
  const [createIncidentRef, setCreateIncidentRef] = useState('');
  const [createDurationType, setCreateDurationType] = useState('1440'); // minutes (15, 30, 60, 1440, 10080, 'PERMANENT')
  const [isPermanent, setIsPermanent] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState(null);
  const [conflictBlock, setConflictBlock] = useState(null);

  // Audit History Inspection Drawer
  const [inspectedBlock, setInspectedBlock] = useState(null);

  // Load Websites for tenant
  const loadWebsites = useCallback(async () => {
    try {
      const res = await fetchProtectedWebsites();
      if (res.ok && res.data.success) {
        setWebsites(res.data.websites || []);
      }
    } catch {
      // silently handle
    }
  }, []);

  // Load Blocked Entities
  const loadBlockedEntities = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchBlockedEntities({
        target_type: filterType,
        website_id: filterWebsite,
        status: activeTab,
        search: searchQuery,
      });

      if (res.ok && res.data.success) {
        setBlocks(res.data.blocks || []);
      } else {
        setError(res.data?.error || 'Failed to load blocked entities.');
      }
    } catch {
      setError('Network error while retrieving blocked entities.');
    } finally {
      setLoading(false);
    }
  }, [activeTab, filterType, filterWebsite, searchQuery]);

  useEffect(() => {
    loadWebsites();
  }, [loadWebsites]);

  useEffect(() => {
    loadBlockedEntities();
  }, [loadBlockedEntities]);

  // Real-time SSE Subscription
  useEffect(() => {
    const unsub = subscribeToRealtimeEvent('RESPONSE_ACTION', () => {
      loadBlockedEntities();
    });
    return unsub;
  }, [loadBlockedEntities]);

  // Handle Unblock Action
  async function handleUnblockSubmit() {
    if (!unblockModalEntity) return;
    if (!unblockReason.trim() || unblockReason.trim().length < 5) {
      setUnblockError('A mandatory justification (minimum 5 characters) is required to authorize an unblock.');
      return;
    }

    setUnblocking(true);
    setUnblockError(null);

    try {
      const res = await unblockEntity(unblockModalEntity.id, {
        unblock_reason: unblockReason.trim(),
      });

      if (res.ok && res.data.success) {
        const entityName = `${unblockModalEntity.target_type} ${unblockModalEntity.target_value}`;
        const syncStatus = res.data.sync_status;
        setUnblockModalEntity(null);
        setUnblockReason('');
        setActionMsg({
          type: 'success',
          text: `${entityName} unblock authorized.${syncStatus === 'REVOKED' ? ' Confirmed & deactivated in ERP.' : syncStatus === 'UNSUPPORTED' ? ' Deactivated in SOC (ERP webhook unsupported).' : ' Registered in SOC (ERP sync pending).'}`,
        });
        loadBlockedEntities();
      } else {
        setUnblockError(res.data?.error || 'Failed to authorize unblock.');
      }
    } catch {
      setUnblockError('Network error while unblocking entity.');
    } finally {
      setUnblocking(false);
    }
  }

  // Handle Create Block Action
  async function handleCreateBlockSubmit() {
    if (!createValue.trim()) {
      setCreateError('Please enter a target IP address or username identifier.');
      return;
    }
    if (!createReason.trim()) {
      setCreateError('Please provide a justification for this security block.');
      return;
    }

    setCreating(true);
    setCreateError(null);

    const isPerm = createDurationType === 'PERMANENT' || isPermanent;
    const durationMinutes = isPerm ? null : Number(createDurationType);

    try {
      const res = await blockEntity({
        target_type: createType,
        target_value: createValue.trim(),
        website_id: createWebsiteId,
        reason: createReason.trim(),
        incident_ref: createIncidentRef.trim() || null,
        duration_minutes: durationMinutes,
        is_permanent: isPerm,
      });

      if (res.ok && res.data.success) {
        setShowCreateModal(false);
        setConflictBlock(null);
        setCreateValue('');
        setCreateReason('');
        setCreateIncidentRef('');
        setCreateWebsiteId('ALL');
        setCreateDurationType('1440');
        setIsPermanent(false);
        setActionMsg({
          type: 'success',
          text: `${createType} ${createValue.trim()} successfully blocked.${res.data.sync_status === 'SYNCED' ? ' Enforced across ERP application.' : ''}`,
        });
        loadBlockedEntities();
      } else {
        if (res.status === 409 || res.data?.existing_block) {
          setConflictBlock(res.data?.existing_block || {
            target_value: createValue.trim(),
            target_type: createType,
            website_name: createWebsiteId === 'ALL' ? 'All Tenant Apps' : createWebsiteId,
            sync_status: 'ACTIVE',
          });
        }
        setCreateError(res.data?.error || 'Failed to authorize block.');
      }
    } catch {
      setCreateError('Network error while submitting block.');
    } finally {
      setCreating(false);
    }
  }

  // Handle Retry ERP Sync
  async function handleRetrySync(id) {
    try {
      const res = await retryBlockSync(id);
      if (res.ok && res.data.success) {
        setActionMsg({ type: 'success', text: `ERP sync updated: ${res.data.sync_status}` });
        loadBlockedEntities();
      } else {
        setActionMsg({ type: 'error', text: res.data?.error || 'Retry sync failed.' });
      }
    } catch {
      setActionMsg({ type: 'error', text: 'Network error retrying ERP sync.' });
    }
  }

  // Computed KPI Metrics
  const stats = useMemo(() => {
    const total = blocks.length;
    const activeIps = blocks.filter((b) => b.target_type === 'IP' && (b.enforcement_status === 'ACTIVE' || b.enforcement_status === 'BLOCKED')).length;
    const activeAccounts = blocks.filter((b) => b.target_type === 'ACCOUNT' && (b.enforcement_status === 'ACTIVE' || b.enforcement_status === 'BLOCKED')).length;
    const unblocked = blocks.filter((b) => b.enforcement_status === 'UNBLOCKED').length;
    const expired = blocks.filter((b) => b.enforcement_status === 'EXPIRED').length;
    const syncIssues = blocks.filter((b) => ['PENDING_SYNC', 'SYNC_FAILED', 'REVOKE_PENDING', 'REVOKE_FAILED'].includes(b.sync_status)).length;

    return { total, activeIps, activeAccounts, unblocked, expired, syncIssues };
  }, [blocks]);

  return (
    <ClientLayout pageTitle="Blocked Entities">
      <div className="client-page">
        {/* Header */}
        <div className="flags-header">
          <div className="flags-header-left">
            <div className="flags-header-icon-wrap" style={{ background: 'rgba(255, 61, 79, 0.12)', color: '#FF4D5E' }}>
              <Ban size={20} />
            </div>
            <div>
              <h1 className="flags-page-title">Blocked Entities & Mitigation Enforcement</h1>
              <p className="flags-page-sub">
                Centralized IP and account restriction command center. Enforce temporary/permanent mitigations and synchronize deactivations with protected ERP applications.
              </p>
            </div>
          </div>
          <div className="flags-header-right">
            {isAdmin && (
              <button
                className="sa-btn sa-btn-primary"
                onClick={() => {
                  setCreateError(null);
                  setShowCreateModal(true);
                }}
              >
                <Plus size={14} />
                <span>Authorize New Block</span>
              </button>
            )}
            <button className="sa-btn sa-btn-subtle" onClick={loadBlockedEntities} disabled={loading} title="Reload blocks">
              <RefreshCw size={14} className={loading ? 'sa-spin' : ''} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Action Message Banner */}
        {actionMsg && (
          <div className={`inv-action-msg ${actionMsg.type}`} style={{ marginBottom: 16 }}>
            {actionMsg.type === 'success' ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
            <span>{actionMsg.text}</span>
            <button onClick={() => setActionMsg(null)} className="inv-msg-close"><X size={14} /></button>
          </div>
        )}

        {/* Error Banner */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 16 }}>
            <AlertTriangle size={16} />
            <span>{error}</span>
            <button className="sa-btn sa-btn-subtle sa-btn-sm" onClick={loadBlockedEntities} style={{ marginLeft: 'auto' }}>
              Retry
            </button>
          </div>
        )}

        {/* ── KPI Ribbon ── */}
        <div className="client-kpi-grid" style={{ marginBottom: 20 }}>
          <div className="client-kpi-card" onClick={() => { setActiveTab('ACTIVE'); setFilterType('IP'); }} style={{ cursor: 'pointer' }}>
            <div className="client-kpi-header">
              <span className="client-kpi-title">Active IP Blocks</span>
              <Ban size={16} style={{ color: '#FF4D5E' }} />
            </div>
            <div className="client-kpi-value" style={{ color: stats.activeIps > 0 ? '#FF4D5E' : 'var(--sa-text)' }}>
              {stats.activeIps}
            </div>
            <div className="client-kpi-subtitle">Ingress network blocks</div>
          </div>

          <div className="client-kpi-card" onClick={() => { setActiveTab('ACTIVE'); setFilterType('ACCOUNT'); }} style={{ cursor: 'pointer' }}>
            <div className="client-kpi-header">
              <span className="client-kpi-title">Active Account Locks</span>
              <Lock size={16} style={{ color: '#C084FC' }} />
            </div>
            <div className="client-kpi-value" style={{ color: stats.activeAccounts > 0 ? '#C084FC' : 'var(--sa-text)' }}>
              {stats.activeAccounts}
            </div>
            <div className="client-kpi-subtitle">Identity access lockouts</div>
          </div>

          <div className="client-kpi-card" onClick={() => setActiveTab('UNBLOCKED')} style={{ cursor: 'pointer' }}>
            <div className="client-kpi-header">
              <span className="client-kpi-title">Unblocked Restrictions</span>
              <CheckCircle2 size={16} style={{ color: 'var(--sa-green-bright)' }} />
            </div>
            <div className="client-kpi-value" style={{ color: 'var(--sa-green-bright)' }}>
              {stats.unblocked}
            </div>
            <div className="client-kpi-subtitle">Admin authorized restorations</div>
          </div>

          <div className="client-kpi-card" onClick={() => setActiveTab('EXPIRED')} style={{ cursor: 'pointer' }}>
            <div className="client-kpi-header">
              <span className="client-kpi-title">Auto-Expired Blocks</span>
              <Clock size={16} style={{ color: '#FFB020' }} />
            </div>
            <div className="client-kpi-value" style={{ color: '#FFB020' }}>
              {stats.expired}
            </div>
            <div className="client-kpi-subtitle">Past temporary durations</div>
          </div>

          <div className="client-kpi-card" onClick={() => setActiveTab('SYNC_ISSUES')} style={{ cursor: 'pointer' }}>
            <div className="client-kpi-header">
              <span className="client-kpi-title">Sync Pending / Issues</span>
              <Globe size={16} style={{ color: stats.syncIssues > 0 ? '#FF4D5E' : '#16B8FF' }} />
            </div>
            <div className="client-kpi-value" style={{ color: stats.syncIssues > 0 ? '#FF4D5E' : '#16B8FF' }}>
              {stats.syncIssues}
            </div>
            <div className="client-kpi-subtitle">Awaiting ERP confirmation</div>
          </div>
        </div>

        {/* ── Navigation Tabs ── */}
        <div className="flags-tabs" style={{ marginBottom: 16 }}>
          {[
            { id: 'ALL', label: 'All Restrictions', count: stats.total },
            { id: 'ACTIVE', label: 'Active Restrictions', count: stats.activeIps + stats.activeAccounts },
            { id: 'EXPIRED', label: 'Expired Restrictions', count: stats.expired },
            { id: 'UNBLOCKED', label: 'Revoked / Unblocked', count: stats.unblocked },
            { id: 'SYNC_ISSUES', label: 'Pending / Failed Sync', count: stats.syncIssues },
          ].map((tab) => (
            <button
              key={tab.id}
              className={`flags-tab-btn ${activeTab === tab.id ? 'active' : ''}`}
              onClick={() => setActiveTab(tab.id)}
            >
              <span>{tab.label}</span>
              <span className="flags-tab-count">{tab.count}</span>
            </button>
          ))}
        </div>

        {/* ── Filter & Search Toolbar ── */}
        <div className="sec-controls-card" style={{ marginBottom: 20 }}>
          <div className="sec-controls-top" style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
            {/* Search Box */}
            <div className="sec-search-wrap" style={{ flex: '1 1 260px' }}>
              <Search size={15} className="sec-search-icon" />
              <input
                type="text"
                className="sa-input"
                placeholder="Search by IP, username, reason, incident ref, application, admin..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                style={{ width: '100%', paddingLeft: 34 }}
              />
              {searchQuery && (
                <button
                  onClick={() => setSearchQuery('')}
                  style={{ position: 'absolute', right: 8, top: '50%', transform: 'translateY(-50%)', background: 'transparent', border: 'none', color: 'var(--sa-text-muted)', cursor: 'pointer' }}
                >
                  <X size={14} />
                </button>
              )}
            </div>

            {/* Target Type Filter */}
            <select
              className="sa-input"
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              style={{ minWidth: 140 }}
            >
              <option value="ALL">All Entity Types</option>
              <option value="IP">🚫 Source IP</option>
              <option value="ACCOUNT">🔒 User Account</option>
            </select>

            {/* Protected Website Filter */}
            <select
              className="sa-input"
              value={filterWebsite}
              onChange={(e) => setFilterWebsite(e.target.value)}
              style={{ minWidth: 160 }}
            >
              <option value="ALL">All Protected Applications</option>
              {websites.map((w) => (
                <option key={w.website_id} value={w.website_id}>
                  {w.name || w.website_name} ({w.website_id})
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* ── Blocked Entities Table ── */}
        <div className="sec-table-card">
          <div className="sec-table-header">
            <div className="sec-table-title">
              <Shield size={16} />
              <span>Restricted Entities Directory ({blocks.length})</span>
            </div>
          </div>

          <div className="sec-table-wrap">
            <table className="sec-table">
              <thead>
                <tr>
                  <th>Target Entity</th>
                  <th>Protected Scope</th>
                  <th>Enforcement Status</th>
                  <th>ERP Synchronization</th>
                  <th>Justification / Reason</th>
                  <th>Initiator</th>
                  <th>Blocked At</th>
                  <th>Expiry / Duration</th>
                  <th>Unblock Audit History</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={10} style={{ textAlign: 'center', padding: '36px 0' }}>
                      <RefreshCw size={22} className="sa-spin" style={{ margin: '0 auto 8px', display: 'block' }} />
                      <span>Loading blocked entities...</span>
                    </td>
                  </tr>
                ) : blocks.length === 0 ? (
                  <tr>
                    <td colSpan={10} style={{ textAlign: 'center', padding: '48px 0', color: 'var(--sa-text-muted)' }}>
                      <Ban size={32} style={{ margin: '0 auto 10px', display: 'block', opacity: 0.5 }} />
                      <div style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--sa-text)' }}>No Blocked Entities Found</div>
                      <div style={{ fontSize: '0.8rem', marginTop: 4 }}>
                        {filterType !== 'ALL' || filterWebsite !== 'ALL' || searchQuery || activeTab !== 'ALL'
                          ? 'No records match your active search filters.'
                          : 'There are currently no active or historical IP/account blocks for your organization.'}
                      </div>
                    </td>
                  </tr>
                ) : (
                  blocks.map((block) => {
                    const isIP = block.target_type === 'IP';
                    const isActive = block.enforcement_status === 'ACTIVE' || block.enforcement_status === 'BLOCKED';
                    const isExpired = block.enforcement_status === 'EXPIRED';
                    const isUnblocked = block.enforcement_status === 'UNBLOCKED';

                    return (
                      <tr key={block.id}>
                        {/* Target Entity */}
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <span
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: 4,
                                padding: '2px 7px',
                                borderRadius: 5,
                                fontSize: '0.72rem',
                                fontWeight: 800,
                                fontFamily: 'var(--sa-font-mono)',
                                background: isIP ? 'rgba(255, 61, 79, 0.12)' : 'rgba(22, 184, 255, 0.12)',
                                color: isIP ? '#FF4D5E' : '#16B8FF',
                                border: `1px solid ${isIP ? 'rgba(255, 61, 79, 0.3)' : 'rgba(22, 184, 255, 0.3)'}`,
                              }}
                            >
                              {isIP ? <Ban size={11} /> : <Lock size={11} />}
                              {block.target_type}
                            </span>
                            <span className="mono" style={{ fontWeight: 700, color: isActive ? 'var(--sa-green-bright)' : 'var(--sa-text)' }}>
                              {block.target_value}
                            </span>
                          </div>
                        </td>

                        {/* Protected Scope */}
                        <td>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                            <span style={{ fontSize: '0.78rem', color: 'var(--sa-text)', fontWeight: 600 }}>
                              {block.website_name || (block.website_id === 'ALL' ? 'All Tenant Apps' : block.website_id)}
                            </span>
                            {block.incident_ref && (
                              <span className="mono" style={{ fontSize: '0.72rem', color: '#FFB020' }}>
                                Ref: {block.incident_ref}
                              </span>
                            )}
                          </div>
                        </td>

                        {/* Enforcement Status */}
                        <td>
                          <span
                            className={`sec-status-badge ${isActive ? 'st-active' : isExpired ? 'st-expired' : 'st-unblocked'
                              }`}
                            style={{
                              padding: '2px 8px',
                              borderRadius: 6,
                              fontSize: '0.72rem',
                              fontWeight: 700,
                              background: isActive
                                ? 'rgba(0, 230, 118, 0.12)'
                                : isExpired
                                  ? 'rgba(255, 176, 32, 0.12)'
                                  : 'rgba(255, 255, 255, 0.05)',
                              color: isActive ? '#00FF88' : isExpired ? '#FFB020' : 'var(--sa-text-muted)',
                              border: `1px solid ${isActive ? 'rgba(0, 230, 118, 0.3)' : isExpired ? 'rgba(255, 176, 32, 0.3)' : 'rgba(255, 255, 255, 0.1)'
                                }`,
                            }}
                          >
                            {block.enforcement_status}
                          </span>
                        </td>

                        {/* ERP Synchronization */}
                        <td>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 2, fontSize: '0.74rem' }}>
                            {block.sync_status === 'SYNCED' || block.sync_status === 'REVOKED' ? (
                              <span style={{ color: '#00FF88', display: 'flex', alignItems: 'center', gap: 4 }}>
                                <Check size={13} />
                                <span>{block.sync_status === 'REVOKED' ? 'Revocation Confirmed' : 'ERP Synced'}</span>
                              </span>
                            ) : block.sync_status === 'REVOKE_PENDING' ? (
                              <span style={{ color: '#FFB020', display: 'flex', alignItems: 'center', gap: 4 }}>
                                <Clock size={13} />
                                <span>Revocation Pending</span>
                                <button
                                  className="sa-btn sa-btn-subtle sa-btn-xs"
                                  onClick={() => handleRetrySync(block.id)}
                                  title="Retry ERP unblock sync"
                                  style={{ padding: '1px 5px', fontSize: '0.68rem', marginLeft: 4 }}
                                >
                                  Retry
                                </button>
                              </span>
                            ) : block.sync_status === 'PENDING_SYNC' ? (
                              <span style={{ color: '#FFB020', display: 'flex', alignItems: 'center', gap: 4 }}>
                                <Clock size={13} />
                                <span>Pending ERP Sync</span>
                                <button
                                  className="sa-btn sa-btn-subtle sa-btn-xs"
                                  onClick={() => handleRetrySync(block.id)}
                                  title="Retry ERP sync push"
                                  style={{ padding: '1px 5px', fontSize: '0.68rem', marginLeft: 4 }}
                                >
                                  Retry
                                </button>
                              </span>
                            ) : block.sync_status === 'UNSUPPORTED' ? (
                              <span style={{ color: 'var(--sa-text-muted)', display: 'flex', alignItems: 'center', gap: 4 }}>
                                <HelpCircle size={13} />
                                <span>Webhook Unsupported</span>
                              </span>
                            ) : (
                              <span style={{ color: '#FF4D5E', display: 'flex', alignItems: 'center', gap: 4 }}>
                                <XCircle size={13} />
                                <span>Sync Failed</span>
                                <button
                                  className="sa-btn sa-btn-subtle sa-btn-xs"
                                  onClick={() => handleRetrySync(block.id)}
                                  title="Retry ERP sync push"
                                  style={{ padding: '1px 5px', fontSize: '0.68rem', marginLeft: 4 }}
                                >
                                  Retry
                                </button>
                              </span>
                            )}
                            {block.last_synced_at && (
                              <span style={{ fontSize: '0.68rem', color: 'var(--sa-text-muted)' }}>
                                {formatRelative(block.last_synced_at)}
                              </span>
                            )}
                          </div>
                        </td>

                        {/* Justification / Reason */}
                        <td style={{ maxWidth: 200 }}>
                          <span title={block.reason} style={{ fontSize: '0.78rem', color: 'var(--sa-text-sub)', display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
                            {block.reason}
                          </span>
                        </td>

                        {/* Initiator */}
                        <td>
                          <span style={{ fontSize: '0.78rem', color: 'var(--sa-text)' }}>
                            {block.blocked_by_name || 'Administrator'}
                          </span>
                        </td>

                        {/* Blocked At */}
                        <td>
                          <span title={formatTime(block.created_at)} style={{ fontSize: '0.76rem', color: 'var(--sa-text-muted)' }}>
                            {formatRelative(block.created_at)}
                          </span>
                        </td>

                        {/* Expiry / Duration */}
                        <td>
                          <span style={{ fontSize: '0.76rem', color: block.expires_at ? '#16B8FF' : 'var(--sa-text-muted)' }}>
                            {formatExpiryCountdown(block.expires_at)}
                          </span>
                        </td>

                        {/* Unblock Audit Details */}
                        <td style={{ maxWidth: 200 }}>
                          {isUnblocked ? (
                            <div style={{ fontSize: '0.74rem', color: 'var(--sa-text-sub)' }}>
                              <div>By: <strong style={{ color: 'var(--sa-text)' }}>{block.unblocked_by_name || 'Admin'}</strong> ({formatRelative(block.unblocked_at)})</div>
                              {block.unblock_reason && <div style={{ color: 'var(--sa-text-muted)', fontStyle: 'italic', marginTop: 2 }}>&ldquo;{block.unblock_reason}&rdquo;</div>}
                            </div>
                          ) : (
                            <span style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)' }}>--</span>
                          )}
                        </td>

                        {/* Action Column */}
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: 6 }}>
                            {isActive && isAdmin && (
                              <button
                                className="sa-btn sa-btn-subtle sa-btn-sm"
                                style={{ color: '#16B8FF', borderColor: 'rgba(22, 184, 255, 0.3)', background: 'rgba(22, 184, 255, 0.08)' }}
                                onClick={() => {
                                  setUnblockError(null);
                                  setUnblockReason('');
                                  setUnblockModalEntity(block);
                                }}
                              >
                                <RotateCw size={13} />
                                <span>Unblock</span>
                              </button>
                            )}
                            <button
                              className="sa-btn sa-btn-subtle sa-btn-sm"
                              onClick={() => setInspectedBlock(block)}
                              title="Inspect full block audit record"
                            >
                              <Info size={13} />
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

        {/* ── UNBLOCK CONFIRMATION MODAL ── */}
        {unblockModalEntity && (
          <div className="sec-modal-backdrop" onClick={() => !unblocking && setUnblockModalEntity(null)}>
            <div className="sec-modal-card sec-flag-modal" onClick={(e) => e.stopPropagation()}>
              <div className="sec-modal-header">
                <div className="sec-modal-header-left">
                  <div className="sec-modal-icon-badge emerald">
                    <RotateCw size={18} />
                  </div>
                  <div className="sec-modal-title-group">
                    <h3 className="sec-modal-title">Authorize Entity Unblock & Deactivation</h3>
                    <p className="sec-modal-subtitle">
                      Authorize restoration of access and propagate deactivation to protected applications.
                    </p>
                  </div>
                </div>
                <button className="sec-modal-close" onClick={() => !unblocking && setUnblockModalEntity(null)} disabled={unblocking}>
                  <X size={16} />
                </button>
              </div>

              <div className="sec-modal-body">
                {unblockError && (
                  <div className="sa-alert sa-alert-error">
                    <AlertTriangle size={15} />
                    <span>{unblockError}</span>
                  </div>
                )}

                {/* Target Metadata Card */}
                <div className="sec-flag-context-strip">
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Target Type</span>
                    <span className="sec-flag-ctx-val">{unblockModalEntity.target_type}</span>
                  </div>
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Target Value</span>
                    <span className="sec-flag-ctx-val mono">{unblockModalEntity.target_value}</span>
                  </div>
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Scope</span>
                    <span className="sec-flag-ctx-val">{unblockModalEntity.website_name || unblockModalEntity.website_id}</span>
                  </div>
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Original Reason</span>
                    <span className="sec-flag-ctx-val">{unblockModalEntity.reason}</span>
                  </div>
                </div>

                {/* Mandatory Unblock Reason */}
                <div className="sec-form-group">
                  <label className="sec-form-label">
                    Administrative Justification / Reason for Unblock <span className="sec-req-star">*</span>
                  </label>
                  <textarea
                    className="sec-modal-textarea reason"
                    placeholder="e.g., Incident investigation completed; confirmed false positive / security remediation verified."
                    value={unblockReason}
                    onChange={(e) => setUnblockReason(e.target.value)}
                    disabled={unblocking}
                    autoFocus
                  />
                  <span className="sec-form-hint">
                    Mandatory for immutable compliance audit trail. Minimum 5 characters.
                  </span>
                </div>
              </div>

              <div className="sec-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-subtle sec-modal-btn-cancel"
                  onClick={() => setUnblockModalEntity(null)}
                  disabled={unblocking}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="sa-btn sa-btn-primary sec-modal-btn-submit"
                  onClick={handleUnblockSubmit}
                  disabled={unblocking || !unblockReason.trim() || unblockReason.trim().length < 5}
                >
                  <Check size={15} />
                  <span>{unblocking ? 'Deactivating Block…' : 'Confirm & Unblock Entity'}</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ── CREATE / AUTHORIZE BLOCK MODAL ── */}
        {showCreateModal && (
          <div className="sec-modal-backdrop" onClick={() => !creating && setShowCreateModal(false)}>
            <div className="sec-modal-card sec-flag-modal" onClick={(e) => e.stopPropagation()}>
              <div className="sec-modal-header">
                <div className="sec-modal-header-left">
                  <div className="sec-modal-icon-badge danger">
                    <Ban size={18} />
                  </div>
                  <div className="sec-modal-title-group">
                    <h3 className="sec-modal-title">Authorize Security Restriction</h3>
                    <p className="sec-modal-subtitle">
                      Deploy an authorized IP address ban or user account lockout to protected application layers.
                    </p>
                  </div>
                </div>
                <button className="sec-modal-close" onClick={() => !creating && setShowCreateModal(false)} disabled={creating}>
                  <X size={16} />
                </button>
              </div>

              <div className="sec-modal-body">
                {createError && (
                  <div className="sa-alert sa-alert-error">
                    <AlertTriangle size={15} />
                    <span>{createError}</span>
                  </div>
                )}

                {/* Active Duplicate Restriction Info Card */}
                {conflictBlock && (
                  <div className="sec-conflict-card">
                    <div className="sec-conflict-header">
                      <ShieldAlert size={16} />
                      <span>Existing Active Restriction Found</span>
                    </div>
                    <div className="sec-conflict-grid">
                      <div>Target: <strong>{conflictBlock.target_value || createValue}</strong></div>
                      <div>Scope: <strong>{conflictBlock.website_name || conflictBlock.website_id || 'All Tenant Apps'}</strong></div>
                      <div>Status: <strong>{conflictBlock.sync_status || 'ACTIVE'}</strong></div>
                      <div>Expiry: <strong>{conflictBlock.expires_at ? formatTime(conflictBlock.expires_at) : 'Permanent'}</strong></div>
                    </div>
                    <button
                      type="button"
                      className="sec-conflict-action"
                      onClick={() => {
                        setShowCreateModal(false);
                        setSearchQuery(conflictBlock.target_value || createValue);
                        setActiveTab('ACTIVE');
                      }}
                    >
                      <span>Filter & Inspect Active Record</span>
                      <ArrowRight size={14} />
                    </button>
                  </div>
                )}

                <div className="sec-modal-form-grid">
                  {/* Scope Selection */}
                  <div className="sec-form-group">
                    <label className="sec-form-label">
                      Target Entity Type <span className="sec-req-star">*</span>
                    </label>
                    <div style={{ display: 'flex', gap: 10 }}>
                      <button
                        type="button"
                        className={`sa-btn ${createType === 'IP' ? 'sa-btn-primary' : 'sa-btn-subtle'}`}
                        onClick={() => setCreateType('IP')}
                        style={{ flex: 1, justifyContent: 'center' }}
                      >
                        <Ban size={14} />
                        <span>Source IP Address</span>
                      </button>
                      <button
                        type="button"
                        className={`sa-btn ${createType === 'ACCOUNT' ? 'sa-btn-primary' : 'sa-btn-subtle'}`}
                        onClick={() => setCreateType('ACCOUNT')}
                        style={{ flex: 1, justifyContent: 'center' }}
                      >
                        <Lock size={14} />
                        <span>User Account Identifier</span>
                      </button>
                    </div>
                  </div>

                  {/* Target Value Input */}
                  <div className="sec-form-group">
                    <label htmlFor="create-target-val" className="sec-form-label">
                      {createType === 'IP' ? 'Target IPv4 / IPv6 Address' : 'Target Account Username / Identifier'} <span className="sec-req-star">*</span>
                    </label>
                    <input
                      id="create-target-val"
                      type="text"
                      className="sec-modal-textarea"
                      style={{ minHeight: 'auto', height: 42, padding: '0 14px' }}
                      placeholder={createType === 'IP' ? 'e.g., 223.228.138.134' : 'e.g., student_10492 or admin@college.edu'}
                      value={createValue}
                      onChange={(e) => setCreateValue(e.target.value)}
                      disabled={creating}
                      autoFocus
                    />
                  </div>

                  {/* Protected Website Scope */}
                  <div className="sec-form-group">
                    <label htmlFor="create-website-select" className="sec-form-label">
                      Target Protected Application <span className="sec-req-star">*</span>
                    </label>
                    <div className="sec-select-wrap">
                      <select
                        id="create-website-select"
                        className="sec-modal-select"
                        value={createWebsiteId}
                        onChange={(e) => setCreateWebsiteId(e.target.value)}
                        disabled={creating}
                      >
                        <option value="ALL">🌐 All Tenant Protected Applications</option>
                        {websites.map((w) => (
                          <option key={w.website_id} value={w.website_id}>
                            {w.name || w.website_name} ({w.website_id})
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {/* Duration Options */}
                  <div className="sec-form-group">
                    <label htmlFor="create-duration-select" className="sec-form-label">
                      Restriction Duration <span className="sec-req-star">*</span>
                    </label>
                    <div className="sec-select-wrap">
                      <select
                        id="create-duration-select"
                        className="sec-modal-select"
                        value={isPermanent ? 'PERMANENT' : createDurationType}
                        onChange={(e) => {
                          if (e.target.value === 'PERMANENT') {
                            setIsPermanent(true);
                            setCreateDurationType('PERMANENT');
                          } else {
                            setIsPermanent(false);
                            setCreateDurationType(e.target.value);
                          }
                        }}
                        disabled={creating}
                      >
                        <option value="15">⏱️ 15 Minutes (Rapid Cool-off)</option>
                        <option value="30">⏱️ 30 Minutes</option>
                        <option value="60">⏱️ 1 Hour</option>
                        <option value="1440">📅 24 Hours (1 Day - Standard)</option>
                        <option value="10080">📅 7 Days</option>
                        <option value="PERMANENT">⛔ Permanent Block (Explicit authorization required)</option>
                      </select>
                    </div>
                  </div>

                  {/* Associated Incident Ref */}
                  <div className="sec-form-group">
                    <label htmlFor="create-incident-ref" className="sec-form-label">
                      Associated Incident Reference <span className="sec-opt-tag">(Optional)</span>
                    </label>
                    <input
                      id="create-incident-ref"
                      type="text"
                      className="sec-modal-textarea"
                      style={{ minHeight: 'auto', height: 42, padding: '0 14px' }}
                      placeholder="e.g., INC-00001"
                      value={createIncidentRef}
                      onChange={(e) => setCreateIncidentRef(e.target.value)}
                      disabled={creating}
                    />
                  </div>

                  {/* Justification Reason */}
                  <div className="sec-form-group">
                    <label htmlFor="create-reason-text" className="sec-form-label">
                      Administrative Justification / Reason <span className="sec-req-star">*</span>
                    </label>
                    <textarea
                      id="create-reason-text"
                      className="sec-modal-textarea reason"
                      placeholder="e.g., Credential stuffing anomaly detected from hostile ASN targeting administrative portals."
                      value={createReason}
                      onChange={(e) => setCreateReason(e.target.value)}
                      disabled={creating}
                    />
                  </div>
                </div>
              </div>

              <div className="sec-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-subtle sec-modal-btn-cancel"
                  onClick={() => setShowCreateModal(false)}
                  disabled={creating}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="sa-btn sec-modal-btn-submit"
                  style={{ background: '#FF3D4F', color: '#FFFFFF', border: 'none' }}
                  onClick={handleCreateBlockSubmit}
                  disabled={creating || !createValue.trim() || !createReason.trim()}
                >
                  <Ban size={15} />
                  <span>{creating ? 'Enforcing Block…' : 'Authorize & Enforce Block'}</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ── INSPECT AUDIT DETAIL MODAL ── */}
        {inspectedBlock && (
          <div className="sec-modal-backdrop" onClick={() => setInspectedBlock(null)}>
            <div className="sec-modal-card sec-flag-modal" onClick={(e) => e.stopPropagation()}>
              <div className="sec-modal-header">
                <div className="sec-modal-header-left">
                  <div className="sec-modal-icon-badge emerald">
                    <Shield size={18} />
                  </div>
                  <div className="sec-modal-title-group">
                    <h3 className="sec-modal-title">Restriction Audit & Enforcement Record</h3>
                    <p className="sec-modal-subtitle">Full immutable lifecycle history for {inspectedBlock.target_type}: {inspectedBlock.target_value}</p>
                  </div>
                </div>
                <button className="sec-modal-close" onClick={() => setInspectedBlock(null)}>
                  <X size={16} />
                </button>
              </div>

              <div className="sec-modal-body">
                <div className="sec-flag-context-strip">
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Block Record ID</span>
                    <span className="sec-flag-ctx-val mono">{inspectedBlock.id}</span>
                  </div>
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Target Entity</span>
                    <span className="sec-flag-ctx-val mono">{inspectedBlock.target_type}: {inspectedBlock.target_value}</span>
                  </div>
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Application Scope</span>
                    <span className="sec-flag-ctx-val">{inspectedBlock.website_name || inspectedBlock.website_id}</span>
                  </div>
                  <div className="sec-flag-ctx-cell">
                    <span className="sec-flag-ctx-label">Status</span>
                    <span className="sec-flag-ctx-val">{inspectedBlock.enforcement_status}</span>
                  </div>
                </div>

                <div style={{ background: 'rgba(0,0,0,0.35)', padding: 16, borderRadius: 8, border: '1px solid var(--sa-border-sub)' }}>
                  <h4 style={{ margin: '0 0 10px', fontSize: '0.85rem', color: 'var(--sa-green-bright)' }}>Enforcement Lifecycle Timeline</h4>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: '0.8rem' }}>
                    <div>
                      <strong>Created At:</strong> {formatTime(inspectedBlock.created_at)} by {inspectedBlock.blocked_by_name} ({inspectedBlock.blocked_by_email})
                    </div>
                    <div>
                      <strong>Block Justification:</strong> {inspectedBlock.reason}
                    </div>
                    <div>
                      <strong>Expiry Schedule:</strong> {formatExpiryCountdown(inspectedBlock.expires_at)} ({formatTime(inspectedBlock.expires_at)})
                    </div>
                    <div>
                      <strong>ERP Synchronization:</strong> {inspectedBlock.sync_status} (Last synced: {formatTime(inspectedBlock.last_synced_at)})
                    </div>
                    {inspectedBlock.unblocked_at && (
                      <div style={{ borderTop: '1px solid var(--sa-border-sub)', paddingTop: 8, marginTop: 4 }}>
                        <div><strong>Unblocked At:</strong> {formatTime(inspectedBlock.unblocked_at)} by {inspectedBlock.unblocked_by_name} ({inspectedBlock.unblocked_by_email})</div>
                        <div><strong>Unblock Justification:</strong> {inspectedBlock.unblock_reason}</div>
                      </div>
                    )}
                  </div>
                </div>
              </div>

              <div className="sec-modal-footer">
                <button type="button" className="sa-btn sa-btn-subtle" onClick={() => setInspectedBlock(null)}>
                  Close
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </ClientLayout>
  );
}
