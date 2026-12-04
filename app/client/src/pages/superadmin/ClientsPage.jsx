/**
 * ClientsPage.jsx
 * Route: /super-admin/clients
 *
 * Client Organizations Directory for Super Admin.
 * Enforces the Client -> Website -> Website Management relationship hierarchy.
 * Features:
 * - Active / Inactive lifecycle management (No delete action)
 * - Confirmation dialogs for Activate / Deactivate
 * - Summary KPI cards (Total, Active, Inactive)
 * - Filter & Search toolbar
 */

import React, { useEffect, useState, useMemo } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Building2,
  PlusCircle,
  Globe,
  Users,
  Search,
  ArrowRight,
  Shield,
  Phone,
  Mail,
  RefreshCw,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Radio,
  X,
} from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import SortableTh from '../../components/common/SortableTh';
import { useSortableData } from '../../hooks/useSortableData';

const TABLE_SORT_ACCESSORS = {};
import { fetchClients, activateClient, deactivateClient } from '../../services/superAdminApi';

export default function ClientsPage() {
  const [clients, setClients] = useState([]);
  // The topbar global search links here as ?q=
  const [searchParams] = useSearchParams();
  const queryParam = searchParams.get('q') || '';
  const [searchTerm, setSearchTerm] = useState(queryParam);
  const [appliedQueryParam, setAppliedQueryParam] = useState(queryParam);
  if (queryParam !== appliedQueryParam) {
    setAppliedQueryParam(queryParam);
    setSearchTerm(queryParam);
  }
  const [filterStatus, setFilterStatus] = useState('ALL');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState(null);
  const [toast, setToast] = useState(null);

  // Confirmation Modals State
  const [confirmModal, setConfirmModal] = useState({
    isOpen: false,
    type: 'deactivate', // 'activate' or 'deactivate'
    client: null,
  });

  async function load(isSilent = false) {
    if (!isSilent) setLoading(true);
    setError(null);
    try {
      const { ok, status, data } = await fetchClients();
      if (ok && data.success) {
        setClients(data.clients || []);
      } else {
        if (status === 401) {
          setError(data.error || 'Session expired. Please sign in again.');
        } else if (status === 403) {
          setError(data.error || 'Access denied. Insufficient permissions.');
        } else {
          setError(data.error || 'Unable to load client organizations.');
        }
      }
    } catch {
      setError('Network error. Please try again.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  // Dismiss toast after 3.5s
  useEffect(() => {
    if (toast) {
      const timer = setTimeout(() => setToast(null), 3500);
      return () => clearTimeout(timer);
    }
  }, [toast]);

  function showToast(message, type = 'success') {
    setToast({ message, type });
  }

  const counts = useMemo(() => {
    const total = clients.length;
    const active = clients.filter((c) => c.is_active || c.status === 'ACTIVE').length;
    const inactive = total - active;
    return { total, active, inactive };
  }, [clients]);

  const filteredClients = useMemo(() => {
    return clients.filter((c) => {
      const isActive = c.is_active || c.status === 'ACTIVE';
      if (filterStatus === 'ACTIVE' && !isActive) return false;
      if (filterStatus === 'INACTIVE' && isActive) return false;

      if (!searchTerm.trim()) return true;
      const q = searchTerm.toLowerCase();
      return (
        c.name?.toLowerCase().includes(q) ||
        c.client_code?.toLowerCase().includes(q) ||
        c.email?.toLowerCase().includes(q)
      );
    });
  }, [clients, searchTerm, filterStatus]);

  function openConfirmModal(client, type) {
    setConfirmModal({
      isOpen: true,
      type,
      client,
    });
  }

  function closeConfirmModal() {
    setConfirmModal({
      isOpen: false,
      type: 'deactivate',
      client: null,
    });
  }

  async function handleConfirmLifecycle() {
    if (!confirmModal.client) return;
    const { client, type } = confirmModal;
    setActionLoading(true);

    try {
      const actionFn = type === 'activate' ? activateClient : deactivateClient;
      const { ok, data } = await actionFn(client.id);

      if (ok && data.success) {
        showToast(
          type === 'activate'
            ? `Client organization "${client.name}" has been activated.`
            : `Client organization "${client.name}" has been deactivated.`
        );
        // Update state locally
        setClients((prev) =>
          prev.map((item) =>
            item.id === client.id
              ? {
                  ...item,
                  is_active: type === 'activate',
                  status: type === 'activate' ? 'ACTIVE' : 'INACTIVE',
                }
              : item
          )
        );
        closeConfirmModal();
      } else {
        showToast(data?.error || `Failed to ${type} client.`, 'error');
      }
    } catch {
      showToast('Network error while updating client status.', 'error');
    } finally {
      setActionLoading(false);
    }
  }

  const { sorted: sortedRows, sort: tableSort, toggleSort: toggleTableSort } = useSortableData(filteredClients, TABLE_SORT_ACCESSORS);

  return (
    <SuperAdminLayout pageTitle="Client Organizations">
      <div className="sa-page">
        {/* ── Toast Notification ── */}
        {toast && (
          <div className={`sa-toast sa-toast--${toast.type}`}>
            {toast.type === 'success' ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
            <span>{toast.message}</span>
          </div>
        )}

        {/* ── Page Heading ── */}
        <div className="sa-page-heading">
          <div>
            <div className="sa-hero-eyebrow" style={{ marginBottom: 6 }}>
              <span className="sa-hero-eyebrow-dot" />
              <span className="sa-hero-eyebrow-text">PLATFORM TENANT DIRECTORY</span>
            </div>
            <h1 className="sa-page-h1">Client Organizations</h1>
            <p className="sa-page-sub">
              Manage client organizations that own registered websites and application users.
            </p>
          </div>
          <div className="sa-page-heading-actions">
            <button
              className={`sa-btn sa-btn-subtle ${refreshing ? 'spinning' : ''}`}
              onClick={() => {
                setRefreshing(true);
                load(true);
              }}
              disabled={loading || refreshing}
              title="Refresh clients list"
            >
              <RefreshCw size={13} className={refreshing ? 'sa-spin' : ''} />
              <span>Refresh</span>
            </button>
            <Link to="/super-admin/clients/new" className="sa-btn sa-btn-primary">
              <PlusCircle size={15} strokeWidth={2.2} />
              <span>Add Client</span>
            </Link>
          </div>
        </div>

        {/* ── Summary Metric Cards ── */}
        <div className="sa-kpi-grid sa-kpi-grid--3">
          {/* Total Clients */}
          <div className="sa-kpi-card" style={{ '--kpi-accent': '#16B8FF', '--kpi-accent-border': '#16B8FF55' }}>
            <div className="sa-kpi-header">
              <div className="sa-kpi-icon" style={{ background: '#16B8FF18', border: '1px solid #16B8FF35', color: '#16B8FF' }}>
                <Building2 size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Total Clients</span>
            </div>
            <div className="sa-kpi-body">
              <div className="sa-kpi-value">{counts.total}</div>
              <div className="sa-kpi-sub">All registered organizations</div>
            </div>
          </div>

          {/* Active Clients */}
          <div className="sa-kpi-card" style={{ '--kpi-accent': '#00E676', '--kpi-accent-border': '#00E67655' }}>
            <div className="sa-kpi-header">
              <div className="sa-kpi-icon" style={{ background: '#00E67618', border: '1px solid #00E67635', color: '#00E676' }}>
                <CheckCircle2 size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Active Clients</span>
            </div>
            <div className="sa-kpi-body">
              <div className="sa-kpi-value" style={{ color: '#00E676' }}>{counts.active}</div>
              <div className="sa-kpi-sub">Full platform operational access</div>
            </div>
          </div>

          {/* Inactive Clients */}
          <div className="sa-kpi-card" style={{ '--kpi-accent': '#FFB020', '--kpi-accent-border': '#FFB02055' }}>
            <div className="sa-kpi-header">
              <div className="sa-kpi-icon" style={{ background: '#FFB02018', border: '1px solid #FFB02035', color: '#FFB020' }}>
                <XCircle size={16} strokeWidth={2.2} />
              </div>
              <span className="sa-kpi-label">Inactive Clients</span>
            </div>
            <div className="sa-kpi-body">
              <div className="sa-kpi-value" style={{ color: '#FFB020' }}>{counts.inactive}</div>
              <div className="sa-kpi-sub">Access disabled • Records preserved</div>
            </div>
          </div>
        </div>

        {/* ── Search & Filter Toolbar ── */}
        <div className="sa-card" style={{ padding: '12px 16px', display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <div style={{ position: 'relative', flex: '1 1 260px' }}>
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
              placeholder="Search by client name, client ID (CLI-xxx), or email..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="sa-input"
              style={{ width: '100%', height: 38, paddingLeft: 34, fontSize: '0.85rem' }}
            />
          </div>

          <div style={{ width: 160 }}>
            <select
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="sa-input sa-select sa-filter-select"
              style={{ width: '100%', height: 38, fontSize: '0.85rem' }}
              aria-label="Filter by lifecycle status"
            >
              <option value="ALL">All Statuses</option>
              <option value="ACTIVE">Active ({counts.active})</option>
              <option value="INACTIVE">Inactive ({counts.inactive})</option>
            </select>
          </div>

          {(searchTerm || filterStatus !== 'ALL') && (
            <button
              className="sa-btn sa-btn-ghost"
              onClick={() => {
                setSearchTerm('');
                setFilterStatus('ALL');
              }}
              style={{ fontSize: 12, padding: '6px 12px', height: 38 }}
            >
              Reset
            </button>
          )}

          <span style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginLeft: 'auto', whiteSpace: 'nowrap' }}>
            {filteredClients.length} organization{filteredClients.length !== 1 ? 's' : ''}
          </span>
        </div>

        {/* ── Clients Table Card ── */}
        <div className="sa-card">
          {loading && (
            <div style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--sa-text-muted)' }}>
              <RefreshCw size={24} className="sa-spin" style={{ display: 'inline-block', marginBottom: 10 }} />
              <div>Loading client organizations…</div>
            </div>
          )}

          {error && (
            <div style={{ padding: '24px 16px', textAlign: 'center' }}>
              <p style={{ margin: 0, color: '#ff6b7a', fontWeight: 500 }}>{error}</p>
              {error.includes('Session expired') || error.includes('sign in') ? (
                <a
                  href="/super-admin/login"
                  className="sa-btn sa-btn-primary"
                  style={{ marginTop: 12, display: 'inline-flex' }}
                >
                  Sign In Again
                </a>
              ) : (
                <button
                  type="button"
                  className="sa-btn sa-btn-primary"
                  onClick={() => load()}
                  style={{ marginTop: 12 }}
                >
                  Try Again
                </button>
              )}
            </div>
          )}

          {!loading && !error && clients.length === 0 && (
            <div style={{ textAlign: 'center', padding: '48px 20px' }}>
              <div
                style={{
                  width: 52,
                  height: 52,
                  borderRadius: '50%',
                  background: 'rgba(22, 184, 255, 0.12)',
                  color: '#16B8FF',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  margin: '0 auto 16px',
                }}
              >
                <Building2 size={26} strokeWidth={1.8} />
              </div>
              <h2 style={{ fontSize: '1.1rem', fontWeight: 700, color: 'var(--sa-text)', margin: '0 0 6px' }}>
                No Client Organizations Yet
              </h2>
              <p style={{ color: 'var(--sa-text-muted)', fontSize: '0.85rem', maxWidth: 420, margin: '0 auto 20px' }}>
                Websites cannot exist without an owning Client Organization. Create your first client organization to begin.
              </p>
              <Link to="/super-admin/clients/new" className="sa-btn sa-btn-primary">
                <PlusCircle size={14} />
                <span>Add First Client</span>
              </Link>
            </div>
          )}

          {!loading && !error && clients.length > 0 && (
            <div className="sa-table-wrap">
              <table className="sa-table">
                <thead>
                  <tr>
                    <SortableTh label="Client ID" sortKey="client_code" sort={tableSort} onSort={toggleTableSort} style={{ width: 110 }} />
                    <SortableTh label="Client Name" sortKey="name" sort={tableSort} onSort={toggleTableSort} />
                    <SortableTh label="Contact Email" sortKey="email" sort={tableSort} onSort={toggleTableSort} />
                    <SortableTh label="Websites" sortKey="websiteCount" sort={tableSort} onSort={toggleTableSort} style={{ width: 100, textAlign: 'center' }} />
                    <SortableTh label="Admins" sortKey="adminCount" sort={tableSort} onSort={toggleTableSort} style={{ width: 90, textAlign: 'center' }} />
                    <SortableTh label="Analysts" sortKey="analystCount" sort={tableSort} onSort={toggleTableSort} style={{ width: 90, textAlign: 'center' }} />
                    <SortableTh label="Status" sortKey="status" sort={tableSort} onSort={toggleTableSort} style={{ width: 120 }} />
                    <th style={{ textAlign: 'right', width: 220 }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredClients.length === 0 ? (
                    <tr>
                      <td colSpan={8} style={{ textAlign: 'center', padding: '28px 16px', color: 'var(--sa-text-muted)' }}>
                        No clients matched your search criteria.
                      </td>
                    </tr>
                  ) : (
                    sortedRows.map((c) => {
                      const isActive = c.is_active || c.status === 'ACTIVE';
                      return (
                        <tr key={c.id}>
                          {/* Client ID Code */}
                          <td style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 700, color: '#16B8FF' }}>
                            {c.client_code || 'CLI-001'}
                          </td>

                          {/* Client Name */}
                          <td>
                            <div className="sa-table-primary" style={{ fontWeight: 600 }}>{c.name}</div>
                            {c.phone && (
                              <div style={{ fontSize: '0.72rem', color: 'var(--sa-text-muted)', display: 'flex', alignItems: 'center', gap: 4, marginTop: 2 }}>
                                <Phone size={10} />
                                <span>{c.phone}</span>
                              </div>
                            )}
                          </td>

                          {/* Contact Email */}
                          <td>
                            {c.email ? (
                              <span style={{ fontSize: '0.82rem', color: 'var(--sa-text-sub)' }}>
                                {c.email}
                              </span>
                            ) : (
                              <span style={{ fontSize: '0.82rem', color: 'var(--sa-text-muted)' }}>--</span>
                            )}
                          </td>

                          {/* Websites Count */}
                          <td style={{ textAlign: 'center' }}>
                            <Link
                              to={`/super-admin/websites?client=${c.id}`}
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: 5,
                                textDecoration: 'none',
                                color: (c.websiteCount || 0) > 0 ? 'var(--sa-green-bright)' : 'var(--sa-text-muted)',
                                fontWeight: 700,
                                fontFamily: 'var(--sa-font-mono)',
                                fontSize: '0.88rem',
                              }}
                              title="View Websites"
                            >
                              <Globe size={12} />
                              <span>{c.websiteCount || 0}</span>
                            </Link>
                          </td>

                          {/* Admins Count */}
                          <td style={{ textAlign: 'center' }}>
                            <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 600, color: (c.adminCount || 0) > 0 ? 'var(--sa-text)' : 'var(--sa-text-muted)' }}>
                              {c.adminCount || 0}
                            </span>
                          </td>

                          {/* Analysts Count */}
                          <td style={{ textAlign: 'center' }}>
                            <span style={{ fontFamily: 'var(--sa-font-mono)', fontWeight: 600, color: (c.analystCount || 0) > 0 ? 'var(--sa-text)' : 'var(--sa-text-muted)' }}>
                              {c.analystCount || 0}
                            </span>
                          </td>

                          {/* Status Badge */}
                          <td>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                              <span
                                style={{
                                  width: 8,
                                  height: 8,
                                  borderRadius: '50%',
                                  background: isActive ? '#00E676' : '#FFB020',
                                  boxShadow: isActive ? '0 0 8px rgba(0,230,118,0.7)' : 'none',
                                  display: 'inline-block',
                                }}
                              />
                              <span
                                className={`sa-badge ${isActive ? 'green' : 'amber'}`}
                                style={{ fontSize: '0.74rem', padding: '2px 8px', letterSpacing: '0.04em' }}
                              >
                                {isActive ? 'ACTIVE' : 'INACTIVE'}
                              </span>
                            </div>
                          </td>

                          {/* Actions */}
                          <td style={{ textAlign: 'right' }}>
                            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                              <Link
                                to={`/super-admin/websites?client=${c.id}`}
                                className="sa-btn sa-btn-subtle sa-btn-sm"
                                style={{ fontSize: '0.74rem', padding: '4px 10px' }}
                                title="Manage Websites & Applications under this Client"
                              >
                                <span>Manage</span>
                                <ArrowRight size={11} />
                              </Link>

                              {isActive ? (
                                <button
                                  type="button"
                                  className="sa-btn sa-btn-ghost sa-btn-sm"
                                  style={{
                                    fontSize: '0.74rem',
                                    padding: '4px 8px',
                                    color: '#FFB020',
                                    borderColor: 'rgba(255, 176, 32, 0.3)',
                                  }}
                                  onClick={() => openConfirmModal(c, 'deactivate')}
                                  title="Deactivate this client organization"
                                >
                                  <span>Deactivate Client</span>
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="sa-btn sa-btn-secondary sa-btn-sm"
                                  style={{
                                    fontSize: '0.74rem',
                                    padding: '4px 8px',
                                    color: '#00E676',
                                    borderColor: 'rgba(0, 230, 118, 0.35)',
                                  }}
                                  onClick={() => openConfirmModal(c, 'activate')}
                                  title="Activate this client organization"
                                >
                                  <CheckCircle2 size={12} />
                                  <span>Activate Client</span>
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* ============================================================
            LIFECYCLE CONFIRMATION DIALOG (Activate / Deactivate)
            ============================================================ */}
        {confirmModal.isOpen && confirmModal.client && (
          <div className="sa-modal-backdrop">
            <div className="sa-modal" style={{ maxWidth: 460 }}>
              <div className="sa-modal-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <div
                    style={{
                      width: 36,
                      height: 36,
                      borderRadius: 8,
                      background:
                        confirmModal.type === 'activate'
                          ? 'rgba(0, 230, 118, 0.15)'
                          : 'rgba(255, 176, 32, 0.15)',
                      border:
                        confirmModal.type === 'activate'
                          ? '1px solid rgba(0, 230, 118, 0.35)'
                          : '1px solid rgba(255, 176, 32, 0.35)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: confirmModal.type === 'activate' ? '#00E676' : '#FFB020',
                    }}
                  >
                    {confirmModal.type === 'activate' ? (
                      <CheckCircle2 size={18} />
                    ) : (
                      <AlertTriangle size={18} />
                    )}
                  </div>
                  <div>
                    <h2 className="sa-modal-title">
                      {confirmModal.type === 'activate' ? 'Activate Client?' : 'Deactivate Client?'}
                    </h2>
                    <p className="sa-modal-sub" style={{ margin: 0 }}>
                      {confirmModal.client.name} ({confirmModal.client.client_code || 'Client'})
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  className="sa-modal-close"
                  onClick={closeConfirmModal}
                  aria-label="Close dialog"
                >
                  <X size={16} />
                </button>
              </div>

              <div className="sa-modal-body">
                {confirmModal.type === 'deactivate' ? (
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
                      Deactivating this client will disable the client's active access and related operational scope.
                      Existing records, websites, admins, analysts, and telemetry history will be <strong>preserved</strong>.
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
                      Activate this client and restore its active platform access?
                    </p>
                  </div>
                )}
              </div>

              <div className="sa-modal-footer">
                <button
                  type="button"
                  className="sa-btn sa-btn-ghost"
                  onClick={closeConfirmModal}
                  disabled={actionLoading}
                >
                  Cancel
                </button>
                {confirmModal.type === 'activate' ? (
                  <button
                    type="button"
                    className="sa-btn sa-btn-primary"
                    onClick={handleConfirmLifecycle}
                    disabled={actionLoading}
                  >
                    {actionLoading ? 'Activating…' : 'Activate Client'}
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
                    onClick={handleConfirmLifecycle}
                    disabled={actionLoading}
                  >
                    {actionLoading ? 'Deactivating…' : 'Deactivate Client'}
                  </button>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </SuperAdminLayout>
  );
}
