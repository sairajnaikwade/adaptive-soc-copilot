import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import './App.css';

// ---- Login pages (existing — do NOT modify) ----
import SuperAdminLoginPage from './pages/SuperAdminLoginPage';
import ClientLoginPage     from './pages/ClientLoginPage';

// ---- Authentication guard ----
import RequireSuperAdmin from './components/superadmin/RequireSuperAdmin';

// ---- Super Admin pages ----
import SuperAdminDashboard    from './pages/superadmin/SuperAdminDashboard';
import ClientsPage            from './pages/superadmin/ClientsPage';
import AddClientPage          from './pages/superadmin/AddClientPage';
import WebsitesPage           from './pages/superadmin/WebsitesPage';
import RegisterWebsitePage    from './pages/superadmin/RegisterWebsitePage';
import UsersPage              from './pages/superadmin/UsersPage';
import CreateUserPage         from './pages/superadmin/CreateUserPage';
import SecurityOverviewPage   from './pages/superadmin/SecurityOverviewPage';
import AuditLogsPage          from './pages/superadmin/AuditLogsPage';

// ---- New dedicated Super Admin pages ----
import SupportRequestsPage    from './pages/superadmin/SupportRequestsPage';
import AccountAccessPage      from './pages/superadmin/AccountAccessPage';
import IntegrationsPage       from './pages/superadmin/IntegrationsPage';
import PlatformSettingsPage   from './pages/superadmin/PlatformSettingsPage';
import EmailNotificationsPage from './pages/superadmin/EmailNotificationsPage';
import PlatformHealthPage     from './pages/superadmin/PlatformHealthPage';
import ManagementActivityPage from './pages/superadmin/ManagementActivityPage';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        {/* ============================================================
            Public login routes — unchanged
            ============================================================ */}
        {/* Super Admin login — dedicated route, no role selector */}
        <Route path="/super-admin/login" element={<SuperAdminLoginPage />} />

        {/* Client login — Admin / Analyst roles only */}
        <Route path="/client/login" element={<ClientLoginPage />} />

        {/* ============================================================
            Super Admin protected area
            RequireSuperAdmin checks sessionStorage token + SUPER_ADMIN role.
            The backend independently enforces authorization on every API call.
            ============================================================ */}

        {/* Dashboard (index) */}
        <Route
          path="/super-admin"
          element={
            <RequireSuperAdmin>
              <SuperAdminDashboard />
            </RequireSuperAdmin>
          }
        />
        {/* Legacy redirect from /super-admin/dashboard → /super-admin */}
        <Route path="/super-admin/dashboard" element={<Navigate to="/super-admin" replace />} />

        {/* Client management */}
        <Route
          path="/super-admin/clients"
          element={<RequireSuperAdmin><ClientsPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/clients/new"
          element={<RequireSuperAdmin><AddClientPage /></RequireSuperAdmin>}
        />

        {/* Website management */}
        <Route
          path="/super-admin/websites"
          element={<RequireSuperAdmin><WebsitesPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/websites/new"
          element={<RequireSuperAdmin><RegisterWebsitePage /></RequireSuperAdmin>}
        />

        {/* User management */}
        <Route
          path="/super-admin/users"
          element={<RequireSuperAdmin><UsersPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/users/admins"
          element={<RequireSuperAdmin><UsersPage filter="ADMIN" /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/users/analysts"
          element={<RequireSuperAdmin><UsersPage filter="ANALYST" /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/users/new"
          element={<RequireSuperAdmin><CreateUserPage /></RequireSuperAdmin>}
        />

        {/* Security overview (existing — unchanged) */}
        <Route
          path="/super-admin/security"
          element={<RequireSuperAdmin><SecurityOverviewPage /></RequireSuperAdmin>}
        />

        {/* Audit logs (existing — unchanged) */}
        <Route
          path="/super-admin/audit-logs"
          element={<RequireSuperAdmin><AuditLogsPage /></RequireSuperAdmin>}
        />

        {/* ── Support ─────────────────────────────────────────── */}
        <Route
          path="/super-admin/support-requests"
          element={<RequireSuperAdmin><SupportRequestsPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/account-access"
          element={<RequireSuperAdmin><AccountAccessPage /></RequireSuperAdmin>}
        />

        {/* ── Platform ────────────────────────────────────────── */}
        <Route
          path="/super-admin/integrations"
          element={<RequireSuperAdmin><IntegrationsPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/platform-settings"
          element={<RequireSuperAdmin><PlatformSettingsPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/email-notifications"
          element={<RequireSuperAdmin><EmailNotificationsPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/platform-health"
          element={<RequireSuperAdmin><PlatformHealthPage /></RequireSuperAdmin>}
        />

        {/* Legacy /super-admin/settings redirect → platform-settings */}
        <Route path="/super-admin/settings" element={<Navigate to="/super-admin/platform-settings" replace />} />

        {/* ── Audit ───────────────────────────────────────────── */}
        <Route
          path="/super-admin/management-activity"
          element={<RequireSuperAdmin><ManagementActivityPage /></RequireSuperAdmin>}
        />

        {/* ============================================================
            Default: redirect root and any unknown path to client login
            ============================================================ */}
        <Route path="*" element={<Navigate to="/client/login" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
