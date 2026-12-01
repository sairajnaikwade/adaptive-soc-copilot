import React, { useState, useEffect } from 'react';
import ClientLayout from '../../components/client/ClientLayout';
import {
  Bell,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Info,
  RefreshCw,
  Mail,
  Check,
  Clock,
  ExternalLink,
} from 'lucide-react';
import {
  fetchThreatNotifications,
  markNotificationRead,
} from '../../services/securityApi';
import { getSessionUser } from '../../services/authApi';

function formatTimestamp(isoStr) {
  if (!isoStr) return '—';
  try {
    const d = new Date(isoStr);
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return isoStr;
  }
}

export default function ThreatNotificationsPage() {
  const currentUser = getSessionUser() || { role: 'ADMIN', name: 'User' };
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [unreadOnly, setUnreadOnly] = useState(false);

  async function loadNotifications() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchThreatNotifications({
        unread_only: unreadOnly ? 'true' : undefined,
        limit: 50,
      });
      if (res.success) {
        setNotifications(res.notifications || []);
        setUnreadCount(res.unread_count || 0);
      } else {
        setError(res.error || 'Failed to load notifications.');
      }
    } catch (err) {
      setError(err.message || 'Error communicating with notification engine.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadNotifications();
  }, [unreadOnly]);

  async function handleMarkRead(id) {
    try {
      const res = await markNotificationRead(id);
      if (res.success) {
        loadNotifications();
      }
    } catch (err) {
      console.error('Error marking notification as read:', err);
    }
  }

  return (
    <ClientLayout title="Threat Notifications">
      <div className="sa-page-container" style={{ padding: '24px 32px' }}>
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
          <div>
            <h1 style={{ fontSize: '1.45rem', fontWeight: 700, margin: '0 0 6px 0', color: '#fff', display: 'flex', alignItems: 'center', gap: 10 }}>
              <Bell size={26} style={{ color: '#16B8FF' }} />
              Threat Notifications & Incident Dispatch
            </h1>
            <p style={{ margin: 0, fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)' }}>
              Real-time audit alerts, automated critical burst notices, and email notification records scoped to your tenant.
            </p>
          </div>
          <div style={{ display: 'flex', gap: 12 }}>
            <button
              onClick={() => handleMarkRead('all')}
              disabled={loading || unreadCount === 0}
              className="sa-btn sa-btn-outline"
              style={{ display: 'flex', alignItems: 'center', gap: 6 }}
            >
              <Check size={14} /> Mark All as Read
            </button>
            <button
              onClick={loadNotifications}
              disabled={loading}
              className="sa-btn sa-btn-outline"
              style={{ display: 'flex', alignItems: 'center', gap: 6 }}
            >
              <RefreshCw size={14} className={loading ? 'sa-spin' : ''} />
            </button>
          </div>
        </div>

        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: 20 }}>
            <AlertTriangle size={16} /> <span>{error}</span>
          </div>
        )}

        {/* Filter Pill */}
        <div style={{ display: 'flex', gap: 10, marginBottom: 18 }}>
          <button
            onClick={() => setUnreadOnly(false)}
            style={{
              background: !unreadOnly ? '#16B8FF' : 'rgba(255,255,255,0.05)',
              color: !unreadOnly ? '#000' : 'rgba(255,255,255,0.7)',
              fontWeight: 600,
              fontSize: '0.78rem',
              padding: '6px 14px',
              borderRadius: 6,
              border: 'none',
              cursor: 'pointer',
            }}
          >
            All Notifications
          </button>
          <button
            onClick={() => setUnreadOnly(true)}
            style={{
              background: unreadOnly ? '#16B8FF' : 'rgba(255,255,255,0.05)',
              color: unreadOnly ? '#000' : 'rgba(255,255,255,0.7)',
              fontWeight: 600,
              fontSize: '0.78rem',
              padding: '6px 14px',
              borderRadius: 6,
              border: 'none',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: 6,
            }}
          >
            <span>Unread Only</span>
            {unreadCount > 0 && (
              <span style={{ background: '#FF3D4F', color: '#fff', borderRadius: 10, padding: '1px 6px', fontSize: '0.7rem' }}>
                {unreadCount}
              </span>
            )}
          </button>
        </div>

        {/* Notifications List */}
        <div className="sec-table-card" style={{ padding: 20 }}>
          {loading ? (
            <div style={{ textAlign: 'center', padding: '40px 0', color: 'rgba(255,255,255,0.5)' }}>
              <RefreshCw size={24} className="sa-spin" style={{ marginBottom: 8, display: 'inline-block' }} />
              <div>Checking for security notifications…</div>
            </div>
          ) : notifications.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '48px 0', color: 'rgba(255,255,255,0.5)' }}>
              <CheckCircle2 size={32} style={{ marginBottom: 8, color: '#00FF88' }} />
              <div style={{ fontWeight: 600, color: '#fff' }}>No Notifications</div>
              <div style={{ fontSize: '0.8rem', marginTop: 4 }}>
                All clear! No pending notifications in your inbox.
              </div>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {notifications.map((n) => {
                const isCrit = n.severity === 'CRITICAL';
                const isHigh = n.severity === 'HIGH';
                const badgeColor = isCrit ? '#FF3D4F' : isHigh ? '#FFB020' : '#16B8FF';

                return (
                  <div
                    key={n.id}
                    style={{
                      background: n.is_read ? 'rgba(255,255,255,0.015)' : 'rgba(22, 184, 255, 0.05)',
                      border: `1px solid ${n.is_read ? 'rgba(255,255,255,0.06)' : 'rgba(22, 184, 255, 0.25)'}`,
                      borderRadius: 8,
                      padding: '14px 18px',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                    }}
                  >
                    <div style={{ display: 'flex', gap: 14, alignItems: 'center' }}>
                      <div
                        style={{
                          width: 36,
                          height: 36,
                          borderRadius: '50%',
                          background: `${badgeColor}20`,
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          color: badgeColor,
                        }}
                      >
                        {isCrit ? <ShieldAlert size={18} /> : isHigh ? <AlertTriangle size={18} /> : <Mail size={18} />}
                      </div>

                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span style={{ fontSize: '0.9rem', fontWeight: 600, color: '#fff' }}>
                            {n.title}
                          </span>
                          <span
                            style={{
                              fontSize: '0.68rem',
                              fontWeight: 700,
                              padding: '1px 6px',
                              borderRadius: 4,
                              background: `${badgeColor}25`,
                              color: badgeColor,
                            }}
                          >
                            {n.severity}
                          </span>
                          {!n.is_read && (
                            <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#16B8FF' }} />
                          )}
                        </div>
                        <div style={{ fontSize: '0.8rem', color: 'rgba(255,255,255,0.7)', marginTop: 3 }}>
                          {n.message}
                        </div>
                      </div>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                      <div style={{ fontSize: '0.72rem', color: 'rgba(255,255,255,0.4)', display: 'flex', alignItems: 'center', gap: 4 }}>
                        <Clock size={12} /> {formatTimestamp(n.created_at)}
                      </div>
                      {!n.is_read && (
                        <button
                          onClick={() => handleMarkRead(n.id)}
                          className="sa-btn sa-btn-outline"
                          style={{ fontSize: '0.72rem', padding: '3px 8px' }}
                        >
                          Mark Read
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </ClientLayout>
  );
}
