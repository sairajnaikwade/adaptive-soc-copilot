import { useState, useMemo } from 'react';
import {
  Activity,
  Filter,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card, CardContent } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Select } from '@/components/ui/Select';
import { Search } from '@/components/ui/Search';
import { Pagination } from '@/components/ui/Pagination';
import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from '@/components/ui/Table';

/* ── Mock Data ─────────────────────────────────────── */

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface SecurityEvent {
  id: string;
  timestamp: string;
  source: string;
  eventType: string;
  severity: Severity;
  description: string;
}

const severityConfig: Record<Severity, { label: string; variant: 'danger' | 'warning' | 'default' | 'success' | 'outline' }> = {
  critical: { label: 'Critical', variant: 'danger' },
  high: { label: 'High', variant: 'danger' },
  medium: { label: 'Medium', variant: 'warning' },
  low: { label: 'Low', variant: 'default' },
  info: { label: 'Info', variant: 'outline' },
};

const mockEvents: SecurityEvent[] = [
  { id: 'EVT-001', timestamp: '2026-08-04 14:15:32', source: 'AWS CloudTrail', eventType: 'Authentication', severity: 'critical', description: 'Root account login detected from unknown IP 203.0.113.42' },
  { id: 'EVT-002', timestamp: '2026-08-04 14:14:18', source: 'CrowdStrike', eventType: 'Malware', severity: 'high', description: 'Suspicious binary execution blocked on endpoint WS-2847' },
  { id: 'EVT-003', timestamp: '2026-08-04 14:13:45', source: 'Okta SSO', eventType: 'Authentication', severity: 'medium', description: 'Multiple failed login attempts for user john.doe@acme.com' },
  { id: 'EVT-004', timestamp: '2026-08-04 14:12:01', source: 'Palo Alto', eventType: 'Network', severity: 'high', description: 'Outbound connection to known C2 server detected and blocked' },
  { id: 'EVT-005', timestamp: '2026-08-04 14:11:22', source: 'Azure Sentinel', eventType: 'Policy', severity: 'medium', description: 'Security group rule modified: inbound port 22 opened to 0.0.0.0/0' },
  { id: 'EVT-006', timestamp: '2026-08-04 14:10:55', source: 'AWS CloudTrail', eventType: 'Data Access', severity: 'low', description: 'S3 bucket policy updated for production-logs bucket' },
  { id: 'EVT-007', timestamp: '2026-08-04 14:09:30', source: 'GCP Security', eventType: 'Configuration', severity: 'info', description: 'Firewall rule created: allow-internal-traffic' },
  { id: 'EVT-008', timestamp: '2026-08-04 14:08:12', source: 'CrowdStrike', eventType: 'Malware', severity: 'critical', description: 'Ransomware signature detected on server SRV-PROD-003' },
  { id: 'EVT-009', timestamp: '2026-08-04 14:07:45', source: 'Okta SSO', eventType: 'Authentication', severity: 'info', description: 'Successful MFA enrollment for user alice@acme.com' },
  { id: 'EVT-010', timestamp: '2026-08-04 14:06:33', source: 'Palo Alto', eventType: 'Network', severity: 'medium', description: 'DNS tunneling attempt detected from internal host 10.0.5.42' },
  { id: 'EVT-011', timestamp: '2026-08-04 14:05:18', source: 'Azure Sentinel', eventType: 'Authentication', severity: 'high', description: 'Impossible travel detected: login from US and Asia within 5 minutes' },
  { id: 'EVT-012', timestamp: '2026-08-04 14:04:02', source: 'AWS CloudTrail', eventType: 'Data Access', severity: 'low', description: 'IAM role assumed by Lambda function process-events' },
  { id: 'EVT-013', timestamp: '2026-08-04 14:03:44', source: 'GCP Security', eventType: 'Policy', severity: 'medium', description: 'Service account key created for compute-engine-sa' },
  { id: 'EVT-014', timestamp: '2026-08-04 14:02:11', source: 'CrowdStrike', eventType: 'Malware', severity: 'high', description: 'PowerShell obfuscation detected on endpoint WS-1023' },
  { id: 'EVT-015', timestamp: '2026-08-04 14:01:00', source: 'Palo Alto', eventType: 'Network', severity: 'info', description: 'VPN session established for user remote-admin@acme.com' },
];

const PAGE_SIZE = 8;

/* ── Component ─────────────────────────────────────── */

export function EventsPage() {
  const [search, setSearch] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [page, setPage] = useState(1);

  const filtered = useMemo(() => {
    return mockEvents.filter((evt) => {
      const matchesSearch =
        evt.description.toLowerCase().includes(search.toLowerCase()) ||
        evt.id.toLowerCase().includes(search.toLowerCase());
      const matchesSource = !sourceFilter || evt.source === sourceFilter;
      const matchesSeverity = !severityFilter || evt.severity === severityFilter;
      return matchesSearch && matchesSource && matchesSeverity;
    });
  }, [search, sourceFilter, severityFilter]);

  const totalPages = Math.ceil(filtered.length / PAGE_SIZE);
  const paged = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  const criticalCount = mockEvents.filter((e) => e.severity === 'critical').length;
  const highCount = mockEvents.filter((e) => e.severity === 'high').length;

  return (
    <div>
      <PageHeader
        title="Event Collection"
        description="Real-time security events from connected sources"
        actions={
          <div className="flex items-center gap-2">
            <Badge variant="danger">{criticalCount} Critical</Badge>
            <Badge variant="warning">{highCount} High</Badge>
          </div>
        }
      />

      {/* Stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 mb-6">
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Total Events</p>
            <p className="text-2xl font-semibold text-text-primary">{mockEvents.length.toLocaleString()}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Sources</p>
            <p className="text-2xl font-semibold text-text-primary">
              {new Set(mockEvents.map((e) => e.source)).size}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">Critical</p>
            <p className="text-2xl font-semibold text-status-danger">{criticalCount}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-sm text-text-secondary">High</p>
            <p className="text-2xl font-semibold text-status-warning">{highCount}</p>
          </CardContent>
        </Card>
      </div>

      {/* Filters */}
      <div className="flex flex-col sm:flex-row gap-3 mb-4">
        <Search
          placeholder="Search events..."
          value={search}
          onChange={(e) => { setSearch(e.target.value); setPage(1); }}
          shortcutHint=""
          className="flex-1 max-w-sm"
        />
        <Select
          options={[
            { label: 'AWS CloudTrail', value: 'AWS CloudTrail' },
            { label: 'Azure Sentinel', value: 'Azure Sentinel' },
            { label: 'CrowdStrike', value: 'CrowdStrike' },
            { label: 'Okta SSO', value: 'Okta SSO' },
            { label: 'Palo Alto', value: 'Palo Alto' },
            { label: 'GCP Security', value: 'GCP Security' },
          ]}
          placeholder="All Sources"
          value={sourceFilter}
          onChange={(e) => { setSourceFilter(e.target.value); setPage(1); }}
          className="w-44"
        />
        <Select
          options={[
            { label: 'Critical', value: 'critical' },
            { label: 'High', value: 'high' },
            { label: 'Medium', value: 'medium' },
            { label: 'Low', value: 'low' },
            { label: 'Info', value: 'info' },
          ]}
          placeholder="All Severities"
          value={severityFilter}
          onChange={(e) => { setSeverityFilter(e.target.value); setPage(1); }}
          className="w-40"
        />
        {(sourceFilter || severityFilter || search) && (
          <Button
            variant="ghost"
            size="sm"
            iconLeft={<Filter className="h-3.5 w-3.5" />}
            onClick={() => { setSearch(''); setSourceFilter(''); setSeverityFilter(''); setPage(1); }}
          >
            Clear
          </Button>
        )}
      </div>

      {/* Events table */}
      <Card>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>ID</TableHead>
              <TableHead>Timestamp</TableHead>
              <TableHead>Source</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>Severity</TableHead>
              <TableHead className="hidden lg:table-cell">Description</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.length > 0 ? (
              paged.map((evt) => {
                const sev = severityConfig[evt.severity];
                return (
                  <TableRow key={evt.id}>
                    <TableCell className="font-mono text-xs text-text-muted">{evt.id}</TableCell>
                    <TableCell className="text-xs text-text-muted whitespace-nowrap">{evt.timestamp}</TableCell>
                    <TableCell className="whitespace-nowrap">{evt.source}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{evt.eventType}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={sev.variant}>{sev.label}</Badge>
                    </TableCell>
                    <TableCell className="hidden lg:table-cell max-w-xs truncate text-text-secondary">
                      {evt.description}
                    </TableCell>
                  </TableRow>
                );
              })
            ) : (
              <TableRow>
                <TableCell colSpan={6}>
                  <div className="flex items-center justify-center py-8 text-sm text-text-muted">
                    <Activity className="h-4 w-4 mr-2" />
                    No events match your filters.
                  </div>
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </Card>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex justify-center mt-4">
          <Pagination
            currentPage={page}
            totalPages={totalPages}
            onPageChange={setPage}
          />
        </div>
      )}
    </div>
  );
}
