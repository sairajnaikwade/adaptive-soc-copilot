import { useState } from 'react';
import {
  Plus,
  AlertCircle,
  Clock,
  Filter,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Avatar } from '@/components/ui/Avatar';
import { Pagination } from '@/components/ui/Pagination';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/Tabs';
import { Search } from '@/components/ui/Search';
import { Modal } from '@/components/ui/Modal';
import { Input } from '@/components/ui/Input';
import { Select } from '@/components/ui/Select';
import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from '@/components/ui/Table';

/* ── Mock Data ─────────────────────────────────────── */

type IncidentStatus = 'open' | 'investigating' | 'resolved' | 'closed';
type Severity = 'critical' | 'high' | 'medium' | 'low';

interface Incident {
  id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  assignee: { name: string; initials: string };
  created: string;
  updated: string;
  relatedThreats: number;
}

const statusConfig: Record<IncidentStatus, { label: string; variant: 'danger' | 'warning' | 'success' | 'default' }> = {
  open: { label: 'Open', variant: 'danger' },
  investigating: { label: 'Investigating', variant: 'warning' },
  resolved: { label: 'Resolved', variant: 'success' },
  closed: { label: 'Closed', variant: 'default' },
};

const severityConfig: Record<Severity, { label: string; variant: 'danger' | 'warning' | 'default' }> = {
  critical: { label: 'Critical', variant: 'danger' },
  high: { label: 'High', variant: 'danger' },
  medium: { label: 'Medium', variant: 'warning' },
  low: { label: 'Low', variant: 'default' },
};

const mockIncidents: Incident[] = [
  { id: 'INC-042', title: 'Ransomware attack on production servers', severity: 'critical', status: 'open', assignee: { name: 'Sarah Chen', initials: 'SC' }, created: 'Aug 4, 14:08', updated: '5 min ago', relatedThreats: 2 },
  { id: 'INC-041', title: 'Brute force attack on admin portal', severity: 'high', status: 'investigating', assignee: { name: 'Mike Torres', initials: 'MT' }, created: 'Aug 4, 13:45', updated: '20 min ago', relatedThreats: 1 },
  { id: 'INC-040', title: 'C2 communication from internal host', severity: 'critical', status: 'investigating', assignee: { name: 'Sarah Chen', initials: 'SC' }, created: 'Aug 4, 14:12', updated: '3 min ago', relatedThreats: 1 },
  { id: 'INC-039', title: 'Unauthorized IAM role escalation', severity: 'high', status: 'open', assignee: { name: 'Alex Patel', initials: 'AP' }, created: 'Aug 4, 13:22', updated: '45 min ago', relatedThreats: 1 },
  { id: 'INC-038', title: 'Data exfiltration via DNS tunneling', severity: 'medium', status: 'investigating', assignee: { name: 'Lisa Kim', initials: 'LK' }, created: 'Aug 4, 14:06', updated: '10 min ago', relatedThreats: 1 },
  { id: 'INC-037', title: 'Compromised user credentials — impossible travel', severity: 'medium', status: 'resolved', assignee: { name: 'Mike Torres', initials: 'MT' }, created: 'Aug 4, 14:05', updated: '8 min ago', relatedThreats: 1 },
  { id: 'INC-036', title: 'Obfuscated PowerShell execution on workstation', severity: 'high', status: 'resolved', assignee: { name: 'Sarah Chen', initials: 'SC' }, created: 'Aug 4, 14:02', updated: '12 min ago', relatedThreats: 1 },
  { id: 'INC-035', title: 'Phishing campaign targeting finance team', severity: 'medium', status: 'closed', assignee: { name: 'Alex Patel', initials: 'AP' }, created: 'Aug 3, 16:30', updated: '22 hours ago', relatedThreats: 0 },
  { id: 'INC-034', title: 'Unauthorized access to staging database', severity: 'high', status: 'closed', assignee: { name: 'Lisa Kim', initials: 'LK' }, created: 'Aug 3, 11:15', updated: '1 day ago', relatedThreats: 0 },
  { id: 'INC-033', title: 'SSL certificate expiration warning', severity: 'low', status: 'closed', assignee: { name: 'Mike Torres', initials: 'MT' }, created: 'Aug 2, 09:00', updated: '2 days ago', relatedThreats: 0 },
  { id: 'INC-032', title: 'Suspicious login from Tor exit node', severity: 'medium', status: 'resolved', assignee: { name: 'Sarah Chen', initials: 'SC' }, created: 'Aug 1, 22:45', updated: '3 days ago', relatedThreats: 1 },
  { id: 'INC-031', title: 'Malware detection on shared drive', severity: 'high', status: 'resolved', assignee: { name: 'Alex Patel', initials: 'AP' }, created: 'Aug 1, 14:30', updated: '3 days ago', relatedThreats: 2 },
];

const PAGE_SIZE = 8;

/* ── Component ─────────────────────────────────────── */

export function IncidentsPage() {
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [createModalOpen, setCreateModalOpen] = useState(false);

  const filterByTab = (tab: string) => {
    return mockIncidents.filter((inc) => {
      const matchesSearch =
        inc.title.toLowerCase().includes(search.toLowerCase()) ||
        inc.id.toLowerCase().includes(search.toLowerCase());
      if (tab === 'all') return matchesSearch;
      if (tab === 'open') return matchesSearch && (inc.status === 'open' || inc.status === 'investigating');
      if (tab === 'resolved') return matchesSearch && (inc.status === 'resolved' || inc.status === 'closed');
      return matchesSearch;
    });
  };

  const openCount = mockIncidents.filter((i) => i.status === 'open' || i.status === 'investigating').length;
  const resolvedCount = mockIncidents.filter((i) => i.status === 'resolved' || i.status === 'closed').length;

  return (
    <div>
      <PageHeader
        title="Incidents"
        description="Track and manage security incidents"
        actions={
          <Button
            iconLeft={<Plus className="h-4 w-4" />}
            onClick={() => setCreateModalOpen(true)}
          >
            Create Incident
          </Button>
        }
      />

      {/* Filters */}
      <div className="flex flex-col sm:flex-row gap-3 mb-4">
        <Search
          placeholder="Search incidents..."
          value={search}
          onChange={(e) => { setSearch(e.target.value); setPage(1); }}
          shortcutHint=""
          className="flex-1 max-w-sm"
        />
        {search && (
          <Button
            variant="ghost"
            size="sm"
            iconLeft={<Filter className="h-3.5 w-3.5" />}
            onClick={() => { setSearch(''); setPage(1); }}
          >
            Clear
          </Button>
        )}
      </div>

      {/* Tabs */}
      <Tabs defaultValue="all">
        <TabsList>
          <TabsTrigger value="all">
            All <Badge variant="outline" className="ml-2">{filterByTab('all').length}</Badge>
          </TabsTrigger>
          <TabsTrigger value="open">
            Open <Badge variant="danger" className="ml-2">{openCount}</Badge>
          </TabsTrigger>
          <TabsTrigger value="resolved">
            Resolved <Badge variant="success" className="ml-2">{resolvedCount}</Badge>
          </TabsTrigger>
        </TabsList>

        {['all', 'open', 'resolved'].map((tab) => {
          const items = filterByTab(tab);
          const totalPages = Math.ceil(items.length / PAGE_SIZE);
          const paged = items.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

          return (
            <TabsContent key={tab} value={tab}>
              <IncidentsTable incidents={paged} />
              {totalPages > 1 && (
                <div className="flex justify-center mt-4">
                  <Pagination currentPage={page} totalPages={totalPages} onPageChange={setPage} />
                </div>
              )}
            </TabsContent>
          );
        })}
      </Tabs>

      {/* Create Incident Modal */}
      <Modal
        open={createModalOpen}
        onClose={() => setCreateModalOpen(false)}
        title="Create Incident"
        description="Log a new security incident for investigation."
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateModalOpen(false)}>Cancel</Button>
            <Button onClick={() => setCreateModalOpen(false)}>Create</Button>
          </>
        }
      >
        <div className="space-y-4">
          <Input label="Incident Title" placeholder="Brief description of the incident" />
          <Select
            label="Severity"
            options={[
              { label: 'Critical', value: 'critical' },
              { label: 'High', value: 'high' },
              { label: 'Medium', value: 'medium' },
              { label: 'Low', value: 'low' },
            ]}
            placeholder="Select severity"
            defaultValue=""
          />
          <Input label="Assignee" placeholder="Name or email" />
          <Input label="Related Threat ID" placeholder="e.g. THR-001 (optional)" />
        </div>
      </Modal>
    </div>
  );
}

/* ── Incidents Table ───────────────────────────────── */

function IncidentsTable({ incidents }: { incidents: Incident[] }) {
  if (incidents.length === 0) {
    return (
      <Card>
        <div className="flex items-center justify-center py-12 text-sm text-text-muted">
          <AlertCircle className="h-4 w-4 mr-2" />
          No incidents found.
        </div>
      </Card>
    );
  }

  return (
    <Card>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>ID</TableHead>
            <TableHead>Title</TableHead>
            <TableHead>Severity</TableHead>
            <TableHead>Status</TableHead>
            <TableHead className="hidden md:table-cell">Assignee</TableHead>
            <TableHead className="hidden lg:table-cell">Updated</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {incidents.map((inc) => {
            const sev = severityConfig[inc.severity];
            const status = statusConfig[inc.status];
            return (
              <TableRow key={inc.id} className="cursor-pointer">
                <TableCell className="font-mono text-xs text-text-muted">{inc.id}</TableCell>
                <TableCell>
                  <div>
                    <p className="text-sm text-text-primary">{inc.title}</p>
                    {inc.relatedThreats > 0 && (
                      <p className="text-xs text-text-muted mt-0.5">
                        {inc.relatedThreats} related threat{inc.relatedThreats !== 1 ? 's' : ''}
                      </p>
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <Badge variant={sev.variant}>{sev.label}</Badge>
                </TableCell>
                <TableCell>
                  <Badge variant={status.variant}>{status.label}</Badge>
                </TableCell>
                <TableCell className="hidden md:table-cell">
                  <div className="flex items-center gap-2">
                    <Avatar fallback={inc.assignee.initials} size="sm" />
                    <span className="text-sm text-text-secondary">{inc.assignee.name}</span>
                  </div>
                </TableCell>
                <TableCell className="hidden lg:table-cell">
                  <span className="flex items-center gap-1 text-xs text-text-muted">
                    <Clock className="h-3 w-3" />
                    {inc.updated}
                  </span>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </Card>
  );
}
