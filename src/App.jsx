import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import './App.css';

// ---- Login pages (existing — do NOT modify) ----
import SuperAdminLoginPage from './pages/SuperAdminLoginPage';
import ClientLoginPage     from './pages/ClientLoginPage';

// ---- Authentication guard ----
import RequireSuperAdmin from './components/superadmin/RequireSuperAdmin';

// ---- Super Admin pages ----
import SuperAdminDashboard   from './pages/superadmin/SuperAdminDashboard';
import ClientsPage           from './pages/superadmin/ClientsPage';
import AddClientPage         from './pages/superadmin/AddClientPage';
import WebsitesPage          from './pages/superadmin/WebsitesPage';
import RegisterWebsitePage   from './pages/superadmin/RegisterWebsitePage';
import UsersPage             from './pages/superadmin/UsersPage';
import CreateUserPage        from './pages/superadmin/CreateUserPage';
import SecurityOverviewPage  from './pages/superadmin/SecurityOverviewPage';
import AuditLogsPage         from './pages/superadmin/AuditLogsPage';
import SettingsPage          from './pages/superadmin/SettingsPage';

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
          element={
            <RequireSuperAdmin>
              <ClientsPage />
            </RequireSuperAdmin>
          }
        />
        <Route
          path="/super-admin/clients/new"
          element={
            <RequireSuperAdmin>
              <AddClientPage />
            </RequireSuperAdmin>
          }
        />

        {/* Website management */}
        <Route
          path="/super-admin/websites"
          element={
            <RequireSuperAdmin>
              <WebsitesPage />
            </RequireSuperAdmin>
          }
        />
        <Route
          path="/super-admin/websites/new"
          element={
            <RequireSuperAdmin>
              <RegisterWebsitePage />
            </RequireSuperAdmin>
          }
        />

        {/* User management — all, admins only, analysts only, create */}
        <Route
          path="/super-admin/users"
          element={
            <RequireSuperAdmin>
              <UsersPage />
            </RequireSuperAdmin>
          }
        />
        <Route
          path="/super-admin/users/admins"
          element={
            <RequireSuperAdmin>
              <UsersPage filter="ADMIN" />
            </RequireSuperAdmin>
          }
        />
        <Route
          path="/super-admin/users/analysts"
          element={
            <RequireSuperAdmin>
              <UsersPage filter="ANALYST" />
            </RequireSuperAdmin>
          }
        />
        <Route
          path="/super-admin/users/new"
          element={
            <RequireSuperAdmin>
              <CreateUserPage />
            </RequireSuperAdmin>
          }
        />

        {/* Security overview */}
        <Route
          path="/super-admin/security"
          element={
            <RequireSuperAdmin>
              <SecurityOverviewPage />
            </RequireSuperAdmin>
          }
        />

        {/* Audit logs */}
        <Route
          path="/super-admin/audit-logs"
          element={
            <RequireSuperAdmin>
              <AuditLogsPage />
            </RequireSuperAdmin>
          }
        />

        {/* Settings */}
        <Route
          path="/super-admin/settings"
          element={
            <RequireSuperAdmin>
              <SettingsPage />
            </RequireSuperAdmin>
          }
        />

        {/* ============================================================
            Default: redirect root and any unknown path to client login
            ============================================================ */}
        <Route path="*" element={<Navigate to="/client/login" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
