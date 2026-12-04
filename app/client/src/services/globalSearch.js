/**
 * globalSearch.js
 * Result sources for the topbar GlobalSearch, built on the existing API services.
 *
 * Small reference lists (websites, flags, clients, users) are fetched once and cached for a
 * minute, so typing does not repeat those requests against the rate-limited API. Events are
 * searched on the server on each (debounced) query because the table is large and paginated.
 */
import { fetchSecurityEvents, fetchProtectedWebsites, fetchAnalystFlags } from './securityApi';
import { fetchClients, fetchWebsites, fetchUsers } from './superAdminApi';

const CACHE_MS = 60 * 1000;
const MAX_PER_GROUP = 5;
const cache = new Map();

async function cached(key, loader, pick) {
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < CACHE_MS) return hit.rows;
  const { ok, data } = await loader();
  const rows = ok && data?.success ? pick(data) || [] : [];
  // Failures are not cached, so the next keystroke retries
  if (ok && data?.success) cache.set(key, { at: Date.now(), rows });
  return rows;
}

const matches = (term, ...values) => values.some((v) => v && String(v).toLowerCase().includes(term));

function pageItems(term, pages) {
  return pages.filter((p) => matches(term, p.title, p.keywords)).map((p) => ({ id: p.to, title: p.title, subtitle: p.subtitle, to: p.to }));
}

const CLIENT_PAGES = [
  { title: 'Dashboard', subtitle: 'Security command center', to: '/dashboard', keywords: 'home overview kpi' },
  { title: 'Threat Alerts', subtitle: 'Unresolved medium+ and flagged events', to: '/security/alerts', keywords: 'alerts incidents queue' },
  { title: 'Live Events', subtitle: 'All security telemetry', to: '/security/events', keywords: 'events telemetry logs stream' },
  { title: 'Analyst Flags', subtitle: 'Escalations and admin review', to: '/security/analyst-flags', keywords: 'flags escalation review' },
  { title: 'Protected Applications', subtitle: 'Websites sending telemetry', to: '/security/applications', keywords: 'websites apps applications' },
];

const SUPER_ADMIN_PAGES = [
  { title: 'Dashboard', subtitle: 'Platform overview', to: '/super-admin', keywords: 'home overview' },
  { title: 'Clients', subtitle: 'Client organizations', to: '/super-admin/clients', keywords: 'organizations tenants' },
  { title: 'Websites & Applications', subtitle: 'Registered websites and credentials', to: '/super-admin/websites', keywords: 'websites apps integrations keys' },
  { title: 'Super Admins', subtitle: 'Platform administrators', to: '/super-admin/super-admins', keywords: 'admins users' },
  { title: 'Audit Logs', subtitle: 'Platform activity records', to: '/super-admin/audit-logs', keywords: 'audit logs activity history' },
];

/** Client workspace (Admin / Analyst): events, protected websites, analyst flags, pages. */
export async function searchClientWorkspace(query) {
  const term = query.toLowerCase();
  const [eventsRes, websites, flags] = await Promise.all([
    fetchSecurityEvents({ search: query, limit: MAX_PER_GROUP }),
    cached('client:websites', fetchProtectedWebsites, (d) => d.websites),
    cached('client:flags', () => fetchAnalystFlags(), (d) => d.flags),
  ]);
  const events = eventsRes.ok && eventsRes.data?.success ? eventsRes.data.events : [];

  return [
    {
      label: 'Security events',
      items: events.map((e) => ({
        id: e.id,
        title: `${e.event_type} · ${e.user_id || 'unknown user'}`,
        subtitle: [e.website_name || e.website_id, e.ip_address, e.severity, new Date(e.timestamp).toLocaleString()].filter(Boolean).join(' · '),
        to: `/security/investigate/${e.id}`,
      })),
    },
    {
      label: 'Protected websites',
      items: websites
        .filter((w) => matches(term, w.name, w.website_name, w.website_id, w.website_url))
        .slice(0, MAX_PER_GROUP)
        .map((w) => ({
          id: w.id,
          title: `${w.name || w.website_name} (${w.website_id})`,
          subtitle: w.website_url,
          to: `/security/events?website=${encodeURIComponent(w.website_id)}`,
        })),
    },
    {
      label: 'Analyst flags',
      items: flags
        .filter((f) => matches(term, f.incident_ref, f.target_user, f.reason, f.website_name))
        .slice(0, MAX_PER_GROUP)
        .map((f) => ({
          id: f.id,
          title: `${f.incident_ref} · ${f.status}`,
          subtitle: [f.target_user, f.reason].filter(Boolean).join(' · '),
          to: `/security/investigate/${f.event_id}`,
        })),
    },
    { label: 'Pages', items: pageItems(term, CLIENT_PAGES) },
  ];
}

/** Super Admin: websites, client organizations, users, pages. */
export async function searchSuperAdmin(query) {
  const term = query.toLowerCase();
  const [websites, clients, users] = await Promise.all([
    cached('sa:websites', fetchWebsites, (d) => d.websites),
    cached('sa:clients', fetchClients, (d) => d.clients),
    cached('sa:users', () => fetchUsers(), (d) => d.users),
  ]);

  return [
    {
      label: 'Websites',
      items: websites
        .filter((w) => matches(term, w.name, w.website_id, w.website_url, w.client_name))
        .slice(0, MAX_PER_GROUP)
        .map((w) => ({ id: w.id, title: `${w.name} (${w.website_id})`, subtitle: [w.client_name, w.website_url].filter(Boolean).join(' · '), to: `/super-admin/websites/${w.id}` })),
    },
    {
      label: 'Client organizations',
      items: clients
        .filter((c) => matches(term, c.name, c.client_code, c.email))
        .slice(0, MAX_PER_GROUP)
        .map((c) => ({ id: c.id, title: c.name, subtitle: [c.client_code, c.email, c.status].filter(Boolean).join(' · '), to: `/super-admin/clients?q=${encodeURIComponent(c.name)}` })),
    },
    {
      label: 'Users',
      items: users
        .filter((u) => matches(term, u.name, u.email, u.client_name))
        .slice(0, MAX_PER_GROUP)
        .map((u) => ({
          id: u.id,
          title: `${u.name} · ${u.role.replace('_', ' ')}`,
          subtitle: [u.email, u.client_name].filter(Boolean).join(' · '),
          to: u.role === 'SUPER_ADMIN' ? '/super-admin/super-admins' : `/super-admin/clients?q=${encodeURIComponent(u.client_name || '')}`,
        })),
    },
    { label: 'Pages', items: pageItems(term, SUPER_ADMIN_PAGES) },
  ];
}
