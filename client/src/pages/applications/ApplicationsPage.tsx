import { useState } from 'react';
import {
  Plus,
  Search as SearchIcon,
  Cloud,
  Shield,
  Eye,
  Server,
  Database,
  Lock,
  RefreshCw,
  ExternalLink,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { Modal } from '@/components/ui/Modal';
import { Search } from '@/components/ui/Search';
import { Select } from '@/components/ui/Select';
import { EmptyState } from '@/components/ui/EmptyState';

/* ── Mock Data ─────────────────────────────────────── */

interface Application {
  id: string;
  name: string;
  provider: string;
  status: 'connected' | 'disconnected' | 'syncing';
  eventsToday: number;
  lastSync: string;
  icon: React.ReactNode;
  category: string;
}

const mockApps: Application[] = [
  {
    id: '1',
    name: 'AWS CloudTrail',
    provider: 'Amazon Web Services',
    status: 'connected',
    eventsToday: 12_482,
    lastSync: '2 min ago',
    icon: <Cloud className="h-5 w-5" />,
    category: 'cloud',
  },
  {
    id: '2',
    name: 'Azure Sentinel',
    provider: 'Microsoft Azure',
    status: 'connected',
    eventsToday: 8_741,
    lastSync: '5 min ago',
    icon: <Shield className="h-5 w-5" />,
    category: 'siem',
  },
  {
    id: '3',
    name: 'CrowdStrike Falcon',
    provider: 'CrowdStrike',
    status: 'syncing',
    eventsToday: 3_290,
    lastSync: 'Syncing...',
    icon: <Eye className="h-5 w-5" />,
    category: 'edr',
  },
  {
    id: '4',
    name: 'Okta SSO',
    provider: 'Okta',
    status: 'connected',
    eventsToday: 1_856,
    lastSync: '1 min ago',
    icon: <Lock className="h-5 w-5" />,
    category: 'identity',
  },
  {
    id: '5',
    name: 'GCP Security Command',
    provider: 'Google Cloud',
    status: 'connected',
    eventsToday: 6_123,
    lastSync: '3 min ago',
    icon: <Cloud className="h-5 w-5" />,
    category: 'cloud',
  },
  {
    id: '6',
    name: 'Splunk SIEM',
    provider: 'Splunk',
    status: 'disconnected',
    eventsToday: 0,
    lastSync: '2 hours ago',
    icon: <Database className="h-5 w-5" />,
    category: 'siem',
  },
  {
    id: '7',
    name: 'Palo Alto Firewall',
    provider: 'Palo Alto Networks',
    status: 'connected',
    eventsToday: 24_510,
    lastSync: '30 sec ago',
    icon: <Shield className="h-5 w-5" />,
    category: 'network',
  },
  {
    id: '8',
    name: 'Carbon Black',
    provider: 'VMware',
    status: 'disconnected',
    eventsToday: 0,
    lastSync: '1 day ago',
    icon: <Eye className="h-5 w-5" />,
    category: 'edr',
  },
];

const availableIntegrations = [
  { name: 'AWS CloudTrail', category: 'Cloud' },
  { name: 'Azure Sentinel', category: 'SIEM' },
  { name: 'GCP Security Command Center', category: 'Cloud' },
  { name: 'CrowdStrike Falcon', category: 'EDR' },
  { name: 'SentinelOne', category: 'EDR' },
  { name: 'Okta', category: 'Identity' },
  { name: 'Palo Alto Networks', category: 'Network' },
  { name: 'Fortinet FortiGate', category: 'Network' },
  { name: 'Splunk', category: 'SIEM' },
  { name: 'Elastic SIEM', category: 'SIEM' },
];

const statusConfig = {
  connected: { label: 'Connected', variant: 'success' as const },
  disconnected: { label: 'Disconnected', variant: 'danger' as const },
  syncing: { label: 'Syncing', variant: 'warning' as const },
};

/* ── Component ─────────────────────────────────────── */

export function ApplicationsPage() {
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [connectModalOpen, setConnectModalOpen] = useState(false);

  const filtered = mockApps.filter((app) => {
    const matchesSearch =
      app.name.toLowerCase().includes(search.toLowerCase()) ||
      app.provider.toLowerCase().includes(search.toLowerCase());
    const matchesCategory = !categoryFilter || app.category === categoryFilter;
    return matchesSearch && matchesCategory;
  });

  const connectedCount = mockApps.filter((a) => a.status === 'connected').length;
  const totalEvents = mockApps.reduce((sum, a) => sum + a.eventsToday, 0);

  return (
    <div>
      <PageHeader
        title="Applications"
        description="Manage connected security applications and integrations"
        actions={
          <Button
            iconLeft={<Plus className="h-4 w-4" />}
            onClick={() => setConnectModalOpen(true)}
          >
            Connect App
          </Button>
        }
      />

      {/* Summary stats */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-6">
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Connected</p>
            <p className="text-2xl font-semibold text-text-primary">{connectedCount}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Total Apps</p>
            <p className="text-2xl font-semibold text-text-primary">{mockApps.length}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Events Today</p>
            <p className="text-2xl font-semibold text-text-primary">
              {totalEvents.toLocaleString()}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Filters */}
      <div className="flex flex-col sm:flex-row gap-3 mb-6">
        <Search
          placeholder="Search applications..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          shortcutHint=""
          className="flex-1 max-w-sm"
        />
        <Select
          options={[
            { label: 'Cloud', value: 'cloud' },
            { label: 'SIEM', value: 'siem' },
            { label: 'EDR', value: 'edr' },
            { label: 'Identity', value: 'identity' },
            { label: 'Network', value: 'network' },
          ]}
          placeholder="All Categories"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="w-44"
        />
      </div>

      {/* App grid */}
      {filtered.length > 0 ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {filtered.map((app) => (
            <AppCard key={app.id} app={app} />
          ))}
        </div>
      ) : (
        <Card>
          <EmptyState
            icon={<Server className="h-12 w-12" strokeWidth={1} />}
            title="No applications found"
            description="Try adjusting your search or filter criteria."
          />
        </Card>
      )}

      {/* Connect Modal */}
      <Modal
        open={connectModalOpen}
        onClose={() => setConnectModalOpen(false)}
        title="Connect Application"
        description="Select an integration to connect to your SOC."
      >
        <div className="space-y-2 max-h-72 overflow-y-auto">
          {availableIntegrations.map((integration) => (
            <div
              key={integration.name}
              className="flex items-center justify-between p-3 rounded-lg border border-border-default hover:bg-bg-hover/50 transition-colors cursor-pointer"
            >
              <div>
                <p className="text-sm font-medium text-text-primary">
                  {integration.name}
                </p>
                <p className="text-xs text-text-muted">{integration.category}</p>
              </div>
              <Button
                size="sm"
                variant="outline"
                iconLeft={<ExternalLink className="h-3.5 w-3.5" />}
              >
                Connect
              </Button>
            </div>
          ))}
        </div>
      </Modal>
    </div>
  );
}

/* ── App Card ──────────────────────────────────────── */

function AppCard({ app }: { app: Application }) {
  const status = statusConfig[app.status];

  return (
    <Card className="hover:border-zinc-600 transition-colors">
      <CardContent className="py-5">
        <div className="flex items-start justify-between mb-4">
          <div className="flex items-center gap-3">
            <div className="flex items-center justify-center h-10 w-10 rounded-lg bg-bg-hover text-text-secondary">
              {app.icon}
            </div>
            <div>
              <p className="text-sm font-medium text-text-primary">{app.name}</p>
              <p className="text-xs text-text-muted">{app.provider}</p>
            </div>
          </div>
          <Badge variant={status.variant}>{status.label}</Badge>
        </div>

        <div className="flex items-center justify-between text-xs text-text-muted">
          <span className="flex items-center gap-1.5">
            <SearchIcon className="h-3 w-3" />
            {app.eventsToday.toLocaleString()} events today
          </span>
          <span className="flex items-center gap-1.5">
            <RefreshCw className="h-3 w-3" />
            {app.lastSync}
          </span>
        </div>
      </CardContent>
    </Card>
  );
}
