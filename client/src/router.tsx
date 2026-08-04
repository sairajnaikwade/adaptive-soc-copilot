import { createBrowserRouter } from 'react-router-dom';
import { AppLayout } from '@/components/layout/AppLayout';
import { LoginPage } from '@/pages/auth/LoginPage';
import { OnboardingPage } from '@/pages/onboarding/OnboardingPage';
import { DashboardPage } from '@/pages/dashboard/DashboardPage';
import { ApplicationsPage } from '@/pages/applications/ApplicationsPage';
import { EventsPage } from '@/pages/events/EventsPage';
import { LogsPage } from '@/pages/logs/LogsPage';
import { ThreatsPage } from '@/pages/threats/ThreatsPage';
import { IncidentsPage } from '@/pages/incidents/IncidentsPage';
import { UsersPage } from '@/pages/users/UsersPage';
import { ReportsPage } from '@/pages/reports/ReportsPage';
import { HelpPage } from '@/pages/help/HelpPage';
import { SettingsPage } from '@/pages/settings/SettingsPage';
import { NotFoundPage } from '@/pages/NotFoundPage';

export const router = createBrowserRouter([
  /* ── Auth routes (no app shell) ────────────────── */
  {
    path: '/login',
    element: <LoginPage />,
  },

  /* ── Onboarding (standalone layout) ────────────── */
  {
    path: '/onboarding',
    element: <OnboardingPage />,
  },

  /* ── App routes (with sidebar + topnav shell) ──── */
  {
    path: '/',
    element: <AppLayout />,
    children: [
      {
        index: true,
        element: <DashboardPage />,
      },
      {
        path: 'applications',
        element: <ApplicationsPage />,
      },
      {
        path: 'events',
        element: <EventsPage />,
      },
      {
        path: 'logs',
        element: <LogsPage />,
      },
      {
        path: 'threats',
        element: <ThreatsPage />,
      },
      {
        path: 'incidents',
        element: <IncidentsPage />,
      },
      {
        path: 'users',
        element: <UsersPage />,
      },
      {
        path: 'reports',
        element: <ReportsPage />,
      },
      {
        path: 'settings',
        element: <SettingsPage />,
      },
      {
        path: 'help',
        element: <HelpPage />,
      },
      {
        path: '*',
        element: <NotFoundPage />,
      },
    ],
  },
]);
