import { useState } from 'react';
import {
  ShieldAlert,
  Search as SearchIcon,
  Eye,
  Clock,
  Target,
  AlertTriangle,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card, CardContent } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Drawer } from '@/components/ui/Drawer';
import { Search } from '@/components/ui/Search';
import { Select } from '@/components/ui/Select';

/* ── Mock Data ─────────────────────────────────────── */

type ThreatSeverity = 'critical' | 'high' | 'medium' | 'low';
type ThreatStatus = 'active' | 'investigating' | 'mitigated' | 'false_positive';

interface Threat {
  id: string;
  title: string;
  description: string;
  source: string;
  severity: ThreatSeverity;
  status: ThreatStatus;
  mitreTactic: string;
  mitreId: string;
  detectedAt: string;
  affectedAssets: string[];
  iocType: string;
  iocValue: string;
}

const severityConfig: Record<ThreatSeverity, { label: string; variant: 'danger' | 'warning' | 'default'; color: string }> = {
  critical: { label: 'Critical', variant: 'danger', color: 'border-l-red-500' },
  high: { label: 'High', variant: 'danger', color: 'border-l-orange-500' },
  medium: { label: 'Medium', variant: 'warning', color: 'border-l-amber-500' },
  low: { label: 'Low', variant: 'default', color: 'border-l-zinc-500' },
};

const statusConfig: Record<ThreatStatus, { label: string; variant: 'danger' | 'warning' | 'success' | 'default'; icon: React.ReactNode }> = {
  active: { label: 'Active', variant: 'danger', icon: <AlertTriangle className="h-3.5 w-3.5" /> },
  investigating: { label: 'Investigating', variant: 'warning', icon: <Eye className="h-3.5 w-3.5" /> },
  mitigated: { label: 'Mitigated', variant: 'success', icon: <CheckCircle2 className="h-3.5 w-3.5" /> },
  false_positive: { label: 'False Positive', variant: 'default', icon: <XCircle className="h-3.5 w-3.5" /> },
};

const mockThreats: Threat[] = [
  {
    id: 'THR-001',
    title: 'Ransomware Execution Attempt',
    description: 'Detected ransomware signature matching LockBit 3.0 variant on production server. Binary attempted to encrypt files in /data/shared before being blocked by endpoint protection.',
    source: 'CrowdStrike Falcon',
    severity: 'critical',
    status: 'active',
    mitreTactic: 'Impact',
    mitreId: 'T1486',
    detectedAt: '2026-08-04 14:08:12',
    affectedAssets: ['SRV-PROD-003', 'SRV-PROD-004'],
    iocType: 'SHA256',
    iocValue: 'a1b2c3d4e5f6...7890abcdef',
  },
  {
    id: 'THR-002',
    title: 'Brute Force Attack on Admin Portal',
    description: 'Over 500 failed authentication attempts targeting the admin portal from multiple IP addresses in the 203.0.113.0/24 range within a 10-minute window.',
    source: 'Okta SSO',
    severity: 'high',
    status: 'investigating',
    mitreTactic: 'Credential Access',
    mitreId: 'T1110',
    detectedAt: '2026-08-04 13:45:00',
    affectedAssets: ['admin-portal.acme.com'],
    iocType: 'IP Range',
    iocValue: '203.0.113.0/24',
  },
  {
    id: 'THR-003',
    title: 'C2 Communication Detected',
    description: 'Outbound HTTPS connections to a known command-and-control server detected from internal workstation. Connection matched threat intelligence feed for APT-29 infrastructure.',
    source: 'Palo Alto Firewall',
    severity: 'critical',
    status: 'investigating',
    mitreTactic: 'Command and Control',
    mitreId: 'T1071',
    detectedAt: '2026-08-04 14:12:01',
    affectedAssets: ['WS-2847'],
    iocType: 'Domain',
    iocValue: 'malicious-c2.example.net',
  },
  {
    id: 'THR-004',
    title: 'Suspicious IAM Role Escalation',
    description: 'A service account attempted to assume an administrator role outside of normal operating hours. The role provides full access to production S3 buckets.',
    source: 'AWS CloudTrail',
    severity: 'high',
    status: 'active',
    mitreTactic: 'Privilege Escalation',
    mitreId: 'T1078',
    detectedAt: '2026-08-04 13:22:15',
    affectedAssets: ['arn:aws:iam::123456:role/admin-role'],
    iocType: 'ARN',
    iocValue: 'arn:aws:iam::123456:user/svc-deploy',
  },
  {
    id: 'THR-005',
    title: 'DNS Tunneling Activity',
    description: 'Anomalous DNS query patterns detected indicating potential data exfiltration via DNS tunneling. High entropy in subdomain labels with consistent query frequency.',
    source: 'Palo Alto Firewall',
    severity: 'medium',
    status: 'investigating',
    mitreTactic: 'Exfiltration',
    mitreId: 'T1048',
    detectedAt: '2026-08-04 14:06:33',
    affectedAssets: ['10.0.5.42'],
    iocType: 'Domain',
    iocValue: '*.tunnel.suspicious-domain.com',
  },
  {
    id: 'THR-006',
    title: 'Impossible Travel Login',
    description: 'User authenticated from New York and then from Singapore within 5 minutes, which is physically impossible. This may indicate compromised credentials.',
    source: 'Azure Sentinel',
    severity: 'medium',
    status: 'mitigated',
    mitreTactic: 'Initial Access',
    mitreId: 'T1078',
    detectedAt: '2026-08-04 14:05:18',
    affectedAssets: ['user: james.wilson@acme.com'],
    iocType: 'IP',
    iocValue: '45.33.32.156, 103.25.60.12',
  },
  {
    id: 'THR-007',
    title: 'PowerShell Obfuscation Detected',
    description: 'Heavily obfuscated PowerShell script execution detected on developer workstation. Script contains Base64-encoded payload with known evasion patterns.',
    source: 'CrowdStrike Falcon',
    severity: 'high',
    status: 'mitigated',
    mitreTactic: 'Execution',
    mitreId: 'T1059.001',
    detectedAt: '2026-08-04 14:02:11',
    affectedAssets: ['WS-1023'],
    iocType: 'Hash',
    iocValue: 'b5c7d8e9f0a1...2345678901',
  },
  {
    id: 'THR-008',
    title: 'Security Group Misconfiguration',
    description: 'SSH port 22 opened to 0.0.0.0/0 on a production security group. This exposes the resource to the entire internet.',
    source: 'Azure Sentinel',
    severity: 'low',
    status: 'false_positive',
    mitreTactic: 'Defense Evasion',
    mitreId: 'T1562',
    detectedAt: '2026-08-04 14:10:55',
    affectedAssets: ['sg-prod-web-001'],
    iocType: 'Config',
    iocValue: 'Port 22 → 0.0.0.0/0',
  },
];

/* ── Component ─────────────────────────────────────── */

export function ThreatsPage() {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selectedThreat, setSelectedThreat] = useState<Threat | null>(null);

  const filtered = mockThreats.filter((t) => {
    const matchesSearch =
      t.title.toLowerCase().includes(search.toLowerCase()) ||
      t.id.toLowerCase().includes(search.toLowerCase());
    const matchesStatus = !statusFilter || t.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  const activeCount = mockThreats.filter((t) => t.status === 'active').length;
  const investigatingCount = mockThreats.filter((t) => t.status === 'investigating').length;
  const mitigatedCount = mockThreats.filter((t) => t.status === 'mitigated').length;

  return (
    <div>
      <PageHeader
        title="Threats"
        description="Detected threats and indicators of compromise"
      />

      {/* Stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 mb-6">
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Active</p>
            <p className="text-2xl font-semibold text-status-danger">{activeCount}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Investigating</p>
            <p className="text-2xl font-semibold text-status-warning">{investigatingCount}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Mitigated</p>
            <p className="text-2xl font-semibold text-status-success">{mitigatedCount}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Total</p>
            <p className="text-2xl font-semibold text-text-primary">{mockThreats.length}</p>
          </CardContent>
        </Card>
      </div>

      {/* Filters */}
      <div className="flex flex-col sm:flex-row gap-3 mb-6">
        <Search
          placeholder="Search threats..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          shortcutHint=""
          className="flex-1 max-w-sm"
        />
        <Select
          options={[
            { label: 'Active', value: 'active' },
            { label: 'Investigating', value: 'investigating' },
            { label: 'Mitigated', value: 'mitigated' },
            { label: 'False Positive', value: 'false_positive' },
          ]}
          placeholder="All Statuses"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="w-44"
        />
      </div>

      {/* Threat Cards */}
      <div className="space-y-3">
        {filtered.length > 0 ? (
          filtered.map((threat) => (
            <ThreatCard
              key={threat.id}
              threat={threat}
              onClick={() => setSelectedThreat(threat)}
            />
          ))
        ) : (
          <Card>
            <div className="flex items-center justify-center py-12 text-sm text-text-muted">
              <ShieldAlert className="h-4 w-4 mr-2" />
              No threats match your filters.
            </div>
          </Card>
        )}
      </div>

      {/* Detail Drawer */}
      <Drawer
        open={!!selectedThreat}
        onClose={() => setSelectedThreat(null)}
        title={selectedThreat?.title || ''}
        width="max-w-lg"
      >
        {selectedThreat && <ThreatDetail threat={selectedThreat} />}
      </Drawer>
    </div>
  );
}

/* ── Threat Card ───────────────────────────────────── */

function ThreatCard({
  threat,
  onClick,
}: {
  threat: Threat;
  onClick: () => void;
}) {
  const sev = severityConfig[threat.severity];
  const status = statusConfig[threat.status];

  return (
    <Card
      className={`border-l-4 ${sev.color} hover:bg-bg-hover/30 cursor-pointer transition-colors`}
      onClick={onClick}
    >
      <CardContent className="py-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-1.5">
              <span className="text-xs font-mono text-text-muted">{threat.id}</span>
              <Badge variant={sev.variant}>{sev.label}</Badge>
              <Badge variant={status.variant}>
                <span className="flex items-center gap-1">
                  {status.icon}
                  {status.label}
                </span>
              </Badge>
            </div>
            <h3 className="text-sm font-medium text-text-primary mb-1">
              {threat.title}
            </h3>
            <p className="text-xs text-text-muted line-clamp-1">
              {threat.description}
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs text-text-muted shrink-0">
            <span className="flex items-center gap-1">
              <Target className="h-3 w-3" />
              {threat.mitreTactic}
            </span>
            <span className="flex items-center gap-1">
              <Clock className="h-3 w-3" />
              {threat.detectedAt.split(' ')[1]}
            </span>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

/* ── Threat Detail ─────────────────────────────────── */

function ThreatDetail({ threat }: { threat: Threat }) {
  const sev = severityConfig[threat.severity];
  const status = statusConfig[threat.status];

  return (
    <div className="space-y-6">
      {/* Header badges */}
      <div className="flex items-center gap-2 flex-wrap">
        <Badge variant={sev.variant}>{sev.label}</Badge>
        <Badge variant={status.variant}>
          <span className="flex items-center gap-1">{status.icon}{status.label}</span>
        </Badge>
        <Badge variant="outline">{threat.id}</Badge>
      </div>

      {/* Description */}
      <div>
        <h4 className="text-xs font-medium text-text-muted uppercase tracking-wider mb-2">Description</h4>
        <p className="text-sm text-text-secondary leading-relaxed">{threat.description}</p>
      </div>

      {/* Details grid */}
      <div className="grid grid-cols-2 gap-4">
        <DetailItem label="Source" value={threat.source} />
        <DetailItem label="Detected" value={threat.detectedAt} />
        <DetailItem label="MITRE Tactic" value={threat.mitreTactic} />
        <DetailItem label="MITRE ID" value={threat.mitreId} />
        <DetailItem label="IoC Type" value={threat.iocType} />
        <DetailItem label="IoC Value" value={threat.iocValue} />
      </div>

      {/* Affected Assets */}
      <div>
        <h4 className="text-xs font-medium text-text-muted uppercase tracking-wider mb-2">Affected Assets</h4>
        <div className="space-y-1.5">
          {threat.affectedAssets.map((asset) => (
            <div
              key={asset}
              className="flex items-center gap-2 px-3 py-2 rounded-md bg-bg-primary border border-border-default"
            >
              <SearchIcon className="h-3.5 w-3.5 text-text-muted" />
              <span className="text-sm text-text-primary font-mono">{asset}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Actions */}
      <div className="flex gap-2 pt-2">
        <Button size="sm">Escalate to Incident</Button>
        <Button size="sm" variant="outline">Mark as Mitigated</Button>
      </div>
    </div>
  );
}

function DetailItem({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-xs text-text-muted mb-0.5">{label}</p>
      <p className="text-sm text-text-primary font-medium">{value}</p>
    </div>
  );
}
