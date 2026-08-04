import { useState } from 'react';
import clsx from 'clsx';
import {
  Building2,
  ShieldCheck,
  Key,
  Bell,
  Plug,
  Info,
  Paintbrush,
  Moon,
  Copy,
  RefreshCw,
  Plus,
  ExternalLink,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';
import { Badge } from '@/components/ui/Badge';

/* ── Settings Categories ───────────────────────────── */

interface SettingsCategory {
  id: string;
  label: string;
  icon: React.ReactNode;
}

const categories: SettingsCategory[] = [
  { id: 'organization', label: 'Organization', icon: <Building2 className="h-4 w-4" /> },
  { id: 'security', label: 'Security', icon: <ShieldCheck className="h-4 w-4" /> },
  { id: 'api-keys', label: 'API Keys', icon: <Key className="h-4 w-4" /> },
  { id: 'notifications', label: 'Notifications', icon: <Bell className="h-4 w-4" /> },
  { id: 'integrations', label: 'Integrations', icon: <Plug className="h-4 w-4" /> },
  { id: 'about', label: 'About', icon: <Info className="h-4 w-4" /> },
  { id: 'appearance', label: 'Appearance', icon: <Paintbrush className="h-4 w-4" /> },
];

export function SettingsPage() {
  const [activeCategory, setActiveCategory] = useState('organization');

  return (
    <div>
      <PageHeader title="Settings" description="Manage your workspace settings" />

      <div className="flex flex-col lg:flex-row gap-6">
        {/* Settings sidebar */}
        <nav
          className="lg:w-56 shrink-0"
          aria-label="Settings categories"
        >
          <ul className="flex lg:flex-col gap-1 overflow-x-auto lg:overflow-visible pb-2 lg:pb-0">
            {categories.map((cat) => (
              <li key={cat.id}>
                <button
                  onClick={() => setActiveCategory(cat.id)}
                  className={clsx(
                    'flex items-center gap-2.5 w-full px-3 py-2 rounded-md',
                    'text-sm font-medium transition-colors duration-150',
                    'whitespace-nowrap cursor-pointer',
                    activeCategory === cat.id
                      ? 'bg-bg-hover text-text-primary'
                      : 'text-text-secondary hover:bg-bg-hover/50 hover:text-text-primary'
                  )}
                  aria-current={activeCategory === cat.id ? 'page' : undefined}
                >
                  <span className="shrink-0">{cat.icon}</span>
                  {cat.label}
                </button>
              </li>
            ))}
          </ul>
        </nav>

        {/* Settings content */}
        <div className="flex-1 min-w-0 animate-fade-in">
          {activeCategory === 'organization' && <OrganizationSettings />}
          {activeCategory === 'security' && <SecuritySettings />}
          {activeCategory === 'api-keys' && <ApiKeysSettings />}
          {activeCategory === 'notifications' && <NotificationsSettings />}
          {activeCategory === 'integrations' && <IntegrationsSettings />}
          {activeCategory === 'about' && <AboutSettings />}
          {activeCategory === 'appearance' && <AppearanceSettings />}
        </div>
      </div>
    </div>
  );
}

/* ── Settings Sections ─────────────────────────────── */

function OrganizationSettings() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Organization</CardTitle>
        <CardDescription>Manage your organization details and preferences.</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="space-y-5 max-w-md">
          <Input label="Organization Name" defaultValue="Acme Corp" />
          <Input label="Organization Slug" defaultValue="acme-corp" helperText="Used in URLs and API endpoints" />
          <Input label="Contact Email" type="email" defaultValue="admin@acme.com" />
          <div className="pt-2">
            <Button>Save Changes</Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function SecuritySettings() {
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Security</CardTitle>
          <CardDescription>Configure security policies for your organization.</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-6">
            <ToggleRow
              label="Two-Factor Authentication"
              description="Require 2FA for all users in your organization."
              enabled={false}
            />
            <ToggleRow
              label="Session Timeout"
              description="Automatically sign out users after 30 minutes of inactivity."
              enabled={true}
            />
            <ToggleRow
              label="IP Allowlist"
              description="Restrict access to specific IP addresses."
              enabled={false}
            />
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

function ApiKeysSettings() {
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <div>
            <CardTitle>API Keys</CardTitle>
            <CardDescription>Manage your API keys for programmatic access.</CardDescription>
          </div>
          <Button
            size="sm"
            iconLeft={<Plus className="h-3.5 w-3.5" />}
          >
            Create Key
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        <div className="space-y-3">
          <ApiKeyRow name="Production" keyValue="soc_pk_live_••••••••••••abcd" created="Aug 1, 2026" />
          <ApiKeyRow name="Development" keyValue="soc_pk_dev_••••••••••••efgh" created="Jul 28, 2026" />
        </div>
      </CardContent>
    </Card>
  );
}

function NotificationsSettings() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Notifications</CardTitle>
        <CardDescription>Choose how you want to be notified.</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="space-y-6">
          <ToggleRow
            label="Email Notifications"
            description="Receive email alerts for critical security events."
            enabled={true}
          />
          <ToggleRow
            label="Slack Notifications"
            description="Send alerts to your Slack channels."
            enabled={false}
          />
          <ToggleRow
            label="Weekly Report"
            description="Receive a weekly summary of your security posture."
            enabled={true}
          />
        </div>
      </CardContent>
    </Card>
  );
}

function IntegrationsSettings() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Integrations</CardTitle>
        <CardDescription>Connect external services and platforms.</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="space-y-3">
          <IntegrationRow
            name="Slack"
            description="Send security alerts to Slack channels."
            connected={false}
          />
          <IntegrationRow
            name="Jira"
            description="Create incidents as Jira tickets automatically."
            connected={false}
          />
          <IntegrationRow
            name="PagerDuty"
            description="Escalate critical incidents via PagerDuty."
            connected={false}
          />
        </div>
      </CardContent>
    </Card>
  );
}

function AboutSettings() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>About</CardTitle>
        <CardDescription>Information about your SOC CoPilot instance.</CardDescription>
      </CardHeader>
      <CardContent>
        <dl className="space-y-4">
          <InfoRow label="Version" value="1.0.0-beta" />
          <InfoRow label="Environment" value="Production" />
          <InfoRow label="Region" value="Asia Pacific (Mumbai)" />
          <InfoRow label="Plan" value="Enterprise" />
          <InfoRow label="License" value="Active" />
        </dl>
      </CardContent>
    </Card>
  );
}

function AppearanceSettings() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Appearance</CardTitle>
        <CardDescription>Customize how SOC CoPilot looks.</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-center justify-between p-4 rounded-lg border border-border-default bg-bg-primary">
          <div className="flex items-center gap-3">
            <div className="flex items-center justify-center h-10 w-10 rounded-lg bg-bg-hover">
              <Moon className="h-5 w-5 text-text-secondary" />
            </div>
            <div>
              <p className="text-sm font-medium text-text-primary">Dark Mode</p>
              <p className="text-xs text-text-muted">Permanently enabled for optimal visibility</p>
            </div>
          </div>
          <Badge variant="success">Enabled</Badge>
        </div>
      </CardContent>
    </Card>
  );
}

/* ── Shared Settings Sub-components ────────────────── */

interface ToggleRowProps {
  label: string;
  description: string;
  enabled: boolean;
}

function ToggleRow({ label, description, enabled }: ToggleRowProps) {
  const [isOn, setIsOn] = useState(enabled);

  return (
    <div className="flex items-start justify-between gap-4">
      <div>
        <p className="text-sm font-medium text-text-primary">{label}</p>
        <p className="text-xs text-text-muted mt-0.5">{description}</p>
      </div>
      <button
        role="switch"
        aria-checked={isOn}
        onClick={() => setIsOn((prev) => !prev)}
        className={clsx(
          'relative inline-flex h-5 w-9 items-center rounded-full',
          'transition-colors duration-200 shrink-0 cursor-pointer',
          isOn ? 'bg-accent-primary' : 'bg-bg-hover'
        )}
      >
        <span
          className={clsx(
            'inline-block h-3.5 w-3.5 rounded-full bg-white',
            'transition-transform duration-200',
            isOn ? 'translate-x-4' : 'translate-x-0.5'
          )}
        />
      </button>
    </div>
  );
}

interface ApiKeyRowProps {
  name: string;
  keyValue: string;
  created: string;
}

function ApiKeyRow({ name, keyValue, created }: ApiKeyRowProps) {
  return (
    <div className="flex items-center justify-between p-3 rounded-lg border border-border-default bg-bg-primary">
      <div>
        <p className="text-sm font-medium text-text-primary">{name}</p>
        <p className="text-xs text-text-muted font-mono mt-0.5">{keyValue}</p>
      </div>
      <div className="flex items-center gap-2">
        <span className="text-xs text-text-muted hidden sm:inline">{created}</span>
        <Button variant="ghost" size="sm" iconLeft={<Copy className="h-3.5 w-3.5" />}>
          Copy
        </Button>
        <Button variant="ghost" size="sm" iconLeft={<RefreshCw className="h-3.5 w-3.5" />}>
          Regenerate
        </Button>
      </div>
    </div>
  );
}

interface IntegrationRowProps {
  name: string;
  description: string;
  connected: boolean;
}

function IntegrationRow({ name, description, connected }: IntegrationRowProps) {
  return (
    <div className="flex items-center justify-between p-3 rounded-lg border border-border-default bg-bg-primary">
      <div>
        <p className="text-sm font-medium text-text-primary">{name}</p>
        <p className="text-xs text-text-muted mt-0.5">{description}</p>
      </div>
      <Button
        variant={connected ? 'secondary' : 'outline'}
        size="sm"
        iconLeft={connected ? undefined : <ExternalLink className="h-3.5 w-3.5" />}
      >
        {connected ? 'Connected' : 'Connect'}
      </Button>
    </div>
  );
}

interface InfoRowProps {
  label: string;
  value: string;
}

function InfoRow({ label, value }: InfoRowProps) {
  return (
    <div className="flex items-center justify-between">
      <dt className="text-sm text-text-secondary">{label}</dt>
      <dd className="text-sm text-text-primary font-medium">{value}</dd>
    </div>
  );
}
