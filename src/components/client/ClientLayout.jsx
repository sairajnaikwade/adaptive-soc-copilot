import React, { useState, useEffect } from 'react';
import '../../SuperAdmin.css';
import './ClientSecurity.css';
import ClientSidebar from './ClientSidebar';
import ClientTopbar from './ClientTopbar';
import { initRealtimeConnection } from '../../services/realtimeClient';

export default function ClientLayout({
  pageTitle = 'Security Command Center',
  children,
  onRefresh,
  loading = false,
  websites = [],
  selectedWebsite = 'ALL',
  onWebsiteChange,
  searchQuery = '',
  onSearchChange,
}) {
  const [collapsed, setCollapsed] = useState(() => {
    try { return localStorage.getItem('client_sidebar_collapsed') === 'true'; }
    catch { return false; }
  });

  const [mobileOpen, setMobileOpen] = useState(false);

  function toggleSidebar() {
    setCollapsed((v) => {
      const next = !v;
      try { localStorage.setItem('client_sidebar_collapsed', String(next)); } catch {}
      return next;
    });
  }

  function toggleMobile() {
    setMobileOpen((v) => !v);
  }

  // Combined menu toggle: collapses/expands sidebar on desktop, toggles mobile drawer on smaller screens
  function handleMenuToggle() {
    if (typeof window !== 'undefined' && window.innerWidth <= 900) {
      toggleMobile();
    } else {
      toggleSidebar();
    }
  }

  useEffect(() => {
    initRealtimeConnection();
    const handler = () => { if (window.innerWidth > 900) setMobileOpen(false); };
    window.addEventListener('resize', handler);
    return () => window.removeEventListener('resize', handler);
  }, []);

  return (
    <div className={`sa-shell client-shell${collapsed ? ' sidebar-collapsed' : ''}`}>
      {/* Mobile backdrop */}
      {mobileOpen && (
        <div
          className="sa-mobile-backdrop"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar */}
      <div className={`sa-sidebar-wrap${mobileOpen ? ' mobile-open' : ''}`}>
        <ClientSidebar collapsed={collapsed} />
      </div>

      {/* Main column */}
      <div className="sa-main-col">
        <ClientTopbar
          pageTitle={pageTitle}
          onMenuToggle={handleMenuToggle}
          onRefresh={onRefresh}
          loading={loading}
          websites={websites}
          selectedWebsite={selectedWebsite}
          onWebsiteChange={onWebsiteChange}
          searchQuery={searchQuery}
          onSearchChange={onSearchChange}
        />
        <main className="sa-main-content client-main-content" role="main">
          {children}
        </main>
      </div>
    </div>
  );
}
