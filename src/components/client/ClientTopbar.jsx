import React, { useState, useEffect } from 'react';
import {
  Menu,
  RefreshCw,
  Radio,
  Search,
  Globe,
  Bell,
  HelpCircle,
  User,
  Shield,
  Layers,
  ChevronDown,
} from 'lucide-react';
import { getSessionUser } from '../../services/authApi';
import { subscribeToConnectionStatus } from '../../services/realtimeClient';

export default function ClientTopbar({
  pageTitle = 'Security Command Center',
  onMenuToggle,
  onRefresh,
  loading = false,
  websites = [],
  selectedWebsite = 'ALL',
  onWebsiteChange,
  searchQuery = '',
  onSearchChange,
}) {
  const user = getSessionUser() || { name: 'Admin', role: 'ADMIN' };
  const isAnalyst = user.role === 'ANALYST';
  const roleTitle = isAnalyst ? 'SOC Security Analyst' : 'Security Administrator';

  const [streamStatus, setStreamStatus] = useState('CONNECTING');

  useEffect(() => {
    const unsub = subscribeToConnectionStatus((status) => {
      setStreamStatus(status);
    });
    return unsub;
  }, []);

  // Listen for Ctrl+K keyboard shortcut to focus search input
  useEffect(() => {
    function handleKeyDown(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        const searchInput = document.getElementById('client-topbar-search');
        if (searchInput) searchInput.focus();
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  return (
    <header className="sa-topbar client-topbar" role="banner">
      {/* Left: Mobile hamburger + Global Search */}
      <div className="sa-topbar-left client-topbar-left">
        <button
          className="sa-topbar-menu-btn"
          onClick={onMenuToggle}
          aria-label="Toggle navigation menu"
        >
          <Menu size={20} />
        </button>

        {/* Global Security Search */}
        <div className="client-topbar-search-wrap">
          <Search size={14} className="client-topbar-search-icon" />
          <input
            id="client-topbar-search"
            type="text"
            className="client-topbar-search-input"
            placeholder="Search alerts, users, incidents, events..."
            value={searchQuery}
            onChange={(e) => onSearchChange && onSearchChange(e.target.value)}
          />
          <div className="client-topbar-kbd">Ctrl K</div>
        </div>
      </div>

      {/* Right: Website Filter, Live Ingestion, Notifications, Help, User Profile */}
      <div className="sa-topbar-right client-topbar-right">
        {/* Website Selector Dropdown */}
        <div className="client-website-selector-wrap">
          <Globe size={13} className="client-website-selector-icon" />
          <select
            className="client-website-select"
            value={selectedWebsite}
            onChange={(e) => onWebsiteChange && onWebsiteChange(e.target.value)}
            title="Filter dashboard by protected website"
            aria-label="Filter by protected website"
          >
            <option value="ALL">All Websites</option>
            {websites.map((w) => (
              <option key={w.id} value={w.id}>
                {w.name || w.website_name || w.website_id}
              </option>
            ))}
          </select>
          <ChevronDown size={12} className="client-website-selector-arrow" />
        </div>

        {/* Live 24/7 Security Telemetry Stream Indicator */}
        <div
          className={`client-telemetry-badge status-${(streamStatus || 'LIVE').toLowerCase()}`}
          title={`24/7 Real-Time SOC Stream: ${streamStatus}`}
        >
          <span
            className="client-telemetry-dot"
            style={{
              background:
                streamStatus === 'LIVE'
                  ? '#00E676'
                  : streamStatus === 'CONNECTING'
                  ? '#16B8FF'
                  : streamStatus === 'RECONNECTING'
                  ? '#FFB020'
                  : '#FF3D4F',
              boxShadow:
                streamStatus === 'LIVE'
                  ? '0 0 8px #00E676'
                  : streamStatus === 'RECONNECTING'
                  ? '0 0 8px #FFB020'
                  : 'none',
            }}
          />
          <Radio size={12} className="client-telemetry-icon" />
          <span className="client-telemetry-text">
            {streamStatus === 'LIVE'
              ? 'LIVE'
              : streamStatus === 'CONNECTING'
              ? 'CONNECTING...'
              : streamStatus === 'RECONNECTING'
              ? 'RECONNECTING...'
              : 'OFFLINE'}
          </span>
        </div>

        {/* Notifications Icon Button */}
        <button
          className="client-icon-btn"
          title="Security Notifications"
          aria-label="Security Notifications"
          onClick={() => {}}
        >
          <Bell size={16} />
          <span className="client-icon-badge" />
        </button>

        {/* Help & Documentation */}
        <button
          className="client-icon-btn"
          title="Security Guide & SOC Help"
          aria-label="Help and Documentation"
          onClick={() => {}}
        >
          <HelpCircle size={16} />
        </button>

        {/* Refresh Button */}
        {onRefresh && (
          <button
            className={`sa-btn sa-btn-subtle client-refresh-btn ${loading ? 'spinning' : ''}`}
            onClick={onRefresh}
            disabled={loading}
            title="Refresh dashboard data"
          >
            <RefreshCw size={14} className={loading ? 'sa-spin' : ''} />
            <span className="client-refresh-text">Refresh</span>
          </button>
        )}

        {/* User Pill */}
        <div className="client-topbar-user">
          <div className="client-topbar-avatar">
            <User size={14} />
          </div>
          <div className="client-topbar-user-text">
            <span className="client-topbar-name">{user.name || 'Client Admin'}</span>
            <span className="client-topbar-role-sub">{roleTitle}</span>
          </div>
        </div>
      </div>
    </header>
  );
}
