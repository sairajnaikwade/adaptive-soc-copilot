import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import './App.css';

// ---- Login pages (existing — do NOT modify) ----
import SuperAdminLoginPage from './pages/SuperAdminLoginPage';
import ClientLoginPage     from './pages/ClientLoginPage';
import TermsOfServicePage  from './pages/TermsOfServicePage';
import PrivacyPolicyPage   from './pages/PrivacyPolicyPage';

// ---- Authentication guard ----
import RequireSuperAdmin from './components/superadmin/RequireSuperAdmin';

// ---- Super Admin pages ----
import SuperAdminDashboard    from './pages/superadmin/SuperAdminDashboard';
import ClientsPage            from './pages/superadmin/ClientsPage';
import AddClientPage          from './pages/superadmin/AddClientPage';
import WebsitesPage           from './pages/superadmin/WebsitesPage';
import WebsiteDetailPage      from './pages/superadmin/WebsiteDetailPage';
import RegisterWebsitePage    from './pages/superadmin/RegisterWebsitePage';
import SuperAdminsPage        from './pages/superadmin/SuperAdminsPage';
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

// ---- Client pages & guards ----
import RequireClientAuth       from './components/client/RequireClientAuth';
import ClientDashboard         from './pages/client/ClientDashboard';
import SecurityEventsPage      from './pages/client/SecurityEventsPage';
import ProtectedAppsPage       from './pages/client/ProtectedAppsPage';
import ThreatAlertsPage        from './pages/client/ThreatAlertsPage';
import AnalystFlagsPage        from './pages/client/AnalystFlagsPage';
import BehaviourAnalysisPage   from './pages/client/BehaviourAnalysisPage';
import TrustScoresPage         from './pages/client/TrustScoresPage';
import BlockedEntitiesPage     from './pages/client/BlockedEntitiesPage';
import IncidentInvestigationPage from './pages/client/IncidentInvestigationPage';
import IncidentsListPage         from './pages/client/IncidentsListPage';
import ExplainabilityPage        from './pages/client/ExplainabilityPage';
import FeedbackPage              from './pages/client/FeedbackPage';
import AttackTimelinePage        from './pages/client/AttackTimelinePage';
import SecurityReportsPage       from './pages/client/SecurityReportsPage';
import ThreatNotificationsPage   from './pages/client/ThreatNotificationsPage';
import SecurityPoliciesPage      from './pages/client/SecurityPoliciesPage';
import HoneypotPage              from './pages/client/HoneypotPage';
import EntityProfilesPage        from './pages/client/EntityProfilesPage';
import ResponseActionsPage      from './pages/client/ResponseActionsPage';
import ComingSoonPage            from './pages/client/ComingSoonPage';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        {/* ============================================================
            Public login routes — root, /login, /client/login, /super-admin/login
            ============================================================ */}
        {/* Root route: / -> renders primary client login page */}
        <Route path="/" element={<ClientLoginPage />} />
        <Route path="/login" element={<ClientLoginPage />} />

        {/* Client login — Admin / Analyst roles only */}
        <Route path="/client/login" element={<ClientLoginPage />} />

        {/* Super Admin login — dedicated route, no role selector */}
        <Route path="/super-admin/login" element={<SuperAdminLoginPage />} />

        {/* Legal pages */}
        <Route path="/terms" element={<TermsOfServicePage />} />
        <Route path="/privacy" element={<PrivacyPolicyPage />} />

        {/* ============================================================
            Client Organization (Admin & Analyst) protected area
            RequireClientAuth checks session token + ADMIN/ANALYST role.
            ============================================================ */}
        {/* Core Working Feature 1: Client Security Dashboard */}
        <Route
          path="/dashboard"
          element={
            <RequireClientAuth>
              <ClientDashboard />
            </RequireClientAuth>
          }
        />
        <Route
          path="/client/dashboard"
          element={
            <RequireClientAuth>
              <ClientDashboard />
            </RequireClientAuth>
          }
        />

        {/* Core Working Feature 2: Live Security Events Collection & Inspection */}
        <Route
          path="/security/events"
          element={
            <RequireClientAuth>
              <SecurityEventsPage />
            </RequireClientAuth>
          }
        />

        {/* Core Working Feature 3: Protected Applications & Integration Status */}
        <Route
          path="/security/applications"
          element={
            <RequireClientAuth>
              <ProtectedAppsPage />
            </RequireClientAuth>
          }
        />

        {/* ============================================================
            Client Admin & Analyst Modules
            ============================================================ */}
        {/* Threat Alerts: Actionable Detection Bursts */}
        <Route
          path="/security/alerts"
          element={
            <RequireClientAuth>
              <ThreatAlertsPage />
            </RequireClientAuth>
          }
        />

        {/* Incident Management & Investigation */}
        <Route
          path="/security/incidents"
          element={
            <RequireClientAuth>
              <IncidentsListPage />
            </RequireClientAuth>
          }
        />
        <Route
          path="/security/incidents/:id"
          element={
            <RequireClientAuth>
              <IncidentInvestigationPage />
            </RequireClientAuth>
          }
        />
        <Route
          path="/security/analyst-flags"
          element={
            <RequireClientAuth>
              <AnalystFlagsPage />
            </RequireClientAuth>
          }
        />
        <Route
          path="/security/investigate"
          element={
            <RequireClientAuth>
              <Navigate to="/security/incidents" replace />
            </RequireClientAuth>
          }
        />
        <Route
          path="/security/investigate/:id"
          element={
            <RequireClientAuth>
              <IncidentInvestigationPage />
            </RequireClientAuth>
          }
        />

        {/* AI Behaviour Analysis */}
        <Route
          path="/security/behaviour"
          element={
            <RequireClientAuth>
              <BehaviourAnalysisPage />
            </RequireClientAuth>
          }
        />

        {/* Dynamic Trust Scores */}
        <Route
          path="/security/trust-scores"
          element={
            <RequireClientAuth>
              <TrustScoresPage />
            </RequireClientAuth>
          }
        />

        {/* AI Explainability & Feature Attribution */}
        <Route
          path="/security/explainability"
          element={
            <RequireClientAuth>
              <ExplainabilityPage />
            </RequireClientAuth>
          }
        />

        {/* Entity Risk Profiling */}
        <Route
          path="/security/users"
          element={
            <RequireClientAuth>
              <EntityProfilesPage />
            </RequireClientAuth>
          }
        />

        {/* Attack Timeline */}
        <Route
          path="/security/timeline"
          element={
            <RequireClientAuth>
              <AttackTimelinePage />
            </RequireClientAuth>
          }
        />

        {/* Honeypot Deception */}
        <Route
          path="/security/honeypot"
          element={
            <RequireClientAuth>
              <HoneypotPage />
            </RequireClientAuth>
          }
        />

        {/* Blocked Entities & Mitigation Management */}
        <Route
          path="/security/blocked-entities"
          element={
            <RequireClientAuth>
              <BlockedEntitiesPage />
            </RequireClientAuth>
          }
        />

        {/* Automated Response & Containment */}
        <Route
          path="/security/response-actions"
          element={
            <RequireClientAuth>
              <ResponseActionsPage />
            </RequireClientAuth>
          }
        />

        {/* Model Feedback Loop */}
        <Route
          path="/security/feedback"
          element={
            <RequireClientAuth>
              <FeedbackPage />
            </RequireClientAuth>
          }
        />

        {/* Security Reports */}
        <Route
          path="/security/reports"
          element={
            <RequireClientAuth>
              <SecurityReportsPage />
            </RequireClientAuth>
          }
        />

        {/* Threat Notifications */}
        <Route
          path="/security/notifications"
          element={
            <RequireClientAuth>
              <ThreatNotificationsPage />
            </RequireClientAuth>
          }
        />

        {/* Security Policies */}
        <Route
          path="/security/policies"
          element={
            <RequireClientAuth>
              <SecurityPoliciesPage />
            </RequireClientAuth>
          }
        />

        {/* Team / Audit logs fallbacks */}
        <Route
          path="/security/team"
          element={
            <RequireClientAuth>
              <ProtectedAppsPage />
            </RequireClientAuth>
          }
        />
        <Route
          path="/security/audit-logs"
          element={
            <RequireClientAuth>
              <SecurityEventsPage />
            </RequireClientAuth>
          }
        />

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

        {/* Website management & Website-Centric Panel */}
        <Route
          path="/super-admin/websites"
          element={<RequireSuperAdmin><WebsitesPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/websites/new"
          element={<RequireSuperAdmin><RegisterWebsitePage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/websites/:id"
          element={<RequireSuperAdmin><WebsiteDetailPage /></RequireSuperAdmin>}
        />

        {/* Super Admins management */}
        <Route
          path="/super-admin/super-admins"
          element={<RequireSuperAdmin><SuperAdminsPage /></RequireSuperAdmin>}
        />

        {/* Legacy user routes -> Super Admins */}
        <Route
          path="/super-admin/users"
          element={<RequireSuperAdmin><SuperAdminsPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/users/admins"
          element={<Navigate to="/super-admin/websites" replace />}
        />
        <Route
          path="/super-admin/users/analysts"
          element={<Navigate to="/super-admin/websites" replace />}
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
        {/* ── Platform Settings & Aliases ────────────────────────── */}
        <Route
          path="/super-admin/platform-settings"
          element={<RequireSuperAdmin><PlatformSettingsPage /></RequireSuperAdmin>}
        />
        <Route path="/super-admin/settings" element={<Navigate to="/super-admin/platform-settings" replace />} />
        <Route path="/super-admin/admin-settings" element={<Navigate to="/super-admin/platform-settings" replace />} />
        <Route path="/admin/settings" element={<RequireSuperAdmin><PlatformSettingsPage /></RequireSuperAdmin>} />
        <Route path="/settings" element={<RequireSuperAdmin><PlatformSettingsPage /></RequireSuperAdmin>} />
        <Route path="/admin" element={<Navigate to="/super-admin" replace />} />

        {/* ── Email & Platform Health ─────────────────────────── */}
        <Route
          path="/super-admin/email-notifications"
          element={<RequireSuperAdmin><EmailNotificationsPage /></RequireSuperAdmin>}
        />
        <Route
          path="/super-admin/platform-health"
          element={<RequireSuperAdmin><PlatformHealthPage /></RequireSuperAdmin>}
        />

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
