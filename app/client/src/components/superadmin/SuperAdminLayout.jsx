/**
 * SuperAdminLayout.jsx
 *
 * Shell layout: sidebar + topbar + main content area.
 *
 * Props:
 *   pageTitle: string — passed to Topbar
 *   children : ReactNode
 */
import React, { useState, useEffect } from 'react';
import '../../SuperAdmin.css';
import SuperAdminSidebar from './SuperAdminSidebar';
import SuperAdminTopbar  from './SuperAdminTopbar';

export default function SuperAdminLayout({ pageTitle = 'Dashboard', children }) {
  // Sidebar collapsed state — persisted in localStorage for UX
  const [collapsed, setCollapsed] = useState(() => {
    try { return localStorage.getItem('sa_sidebar_collapsed') === 'true'; }
    catch { return false; }
  });

  // Mobile nav overlay
  const [mobileOpen, setMobileOpen] = useState(false);

  function toggleSidebar() {
    setCollapsed((v) => {
      const next = !v;
      try { localStorage.setItem('sa_sidebar_collapsed', String(next)); } catch {}
      return next;
    });
  }

  function toggleMobile() {
    setMobileOpen((v) => !v);
  }

  // Close mobile overlay on route change or resize
  useEffect(() => {
    const handler = () => { if (window.innerWidth > 900) setMobileOpen(false); };
    window.addEventListener('resize', handler);
    return () => window.removeEventListener('resize', handler);
  }, []);

  return (
    <div className={`sa-shell${collapsed ? ' sidebar-collapsed' : ''}`}>
      {/* Mobile overlay backdrop */}
      {mobileOpen && (
        <div
          className="sa-mobile-backdrop"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar */}
      <div className={`sa-sidebar-wrap${mobileOpen ? ' mobile-open' : ''}`}>
        <SuperAdminSidebar collapsed={collapsed} onToggle={toggleSidebar} />
      </div>

      {/* Main column */}
      <div className="sa-main-col">
        <SuperAdminTopbar pageTitle={pageTitle} onMenuToggle={toggleMobile} />
        <main className="sa-main-content" role="main">
          {children}
        </main>
      </div>
    </div>
  );
}
