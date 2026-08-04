import { useState } from 'react';
import {
  Plus,
  Users as UsersIcon,
  Clock,
  Filter,
  UserPlus,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Avatar } from '@/components/ui/Avatar';
import { Pagination } from '@/components/ui/Pagination';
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

type UserRole = 'admin' | 'analyst' | 'viewer';
type UserStatus = 'active' | 'inactive' | 'pending';

interface UserRecord {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  status: UserStatus;
  lastActive: string;
  initials: string;
}

const roleConfig: Record<UserRole, { label: string; variant: 'danger' | 'warning' | 'default' }> = {
  admin: { label: 'Admin', variant: 'danger' },
  analyst: { label: 'Analyst', variant: 'warning' },
  viewer: { label: 'Viewer', variant: 'default' },
};

const statusConfig: Record<UserStatus, { label: string; variant: 'success' | 'default' | 'warning' }> = {
  active: { label: 'Active', variant: 'success' },
  inactive: { label: 'Inactive', variant: 'default' },
  pending: { label: 'Pending', variant: 'warning' },
};

const mockUsers: UserRecord[] = [
  { id: 'USR-001', name: 'Sarah Chen', email: 'sarah.chen@acme.com', role: 'admin', status: 'active', lastActive: '2 min ago', initials: 'SC' },
  { id: 'USR-002', name: 'Mike Torres', email: 'mike.torres@acme.com', role: 'analyst', status: 'active', lastActive: '5 min ago', initials: 'MT' },
  { id: 'USR-003', name: 'Alex Patel', email: 'alex.patel@acme.com', role: 'analyst', status: 'active', lastActive: '12 min ago', initials: 'AP' },
  { id: 'USR-004', name: 'Lisa Kim', email: 'lisa.kim@acme.com', role: 'analyst', status: 'active', lastActive: '30 min ago', initials: 'LK' },
  { id: 'USR-005', name: 'James Wilson', email: 'james.wilson@acme.com', role: 'viewer', status: 'active', lastActive: '1 hour ago', initials: 'JW' },
  { id: 'USR-006', name: 'Emily Davis', email: 'emily.davis@acme.com', role: 'viewer', status: 'inactive', lastActive: '3 days ago', initials: 'ED' },
  { id: 'USR-007', name: 'Robert Brown', email: 'robert.brown@acme.com', role: 'analyst', status: 'active', lastActive: '45 min ago', initials: 'RB' },
  { id: 'USR-008', name: 'Diana Lopez', email: 'diana.lopez@acme.com', role: 'admin', status: 'active', lastActive: '10 min ago', initials: 'DL' },
  { id: 'USR-009', name: 'Kevin Zhang', email: 'kevin.zhang@acme.com', role: 'viewer', status: 'pending', lastActive: 'Never', initials: 'KZ' },
  { id: 'USR-010', name: 'Priya Sharma', email: 'priya.sharma@acme.com', role: 'analyst', status: 'pending', lastActive: 'Never', initials: 'PS' },
  { id: 'USR-011', name: 'Tom Anderson', email: 'tom.anderson@acme.com', role: 'viewer', status: 'inactive', lastActive: '1 week ago', initials: 'TA' },
  { id: 'USR-012', name: 'Maria Garcia', email: 'maria.garcia@acme.com', role: 'analyst', status: 'active', lastActive: '20 min ago', initials: 'MG' },
];

const PAGE_SIZE = 8;

/* ── Component ─────────────────────────────────────── */

export function UsersPage() {
  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [page, setPage] = useState(1);
  const [inviteModalOpen, setInviteModalOpen] = useState(false);

  const filtered = mockUsers.filter((user) => {
    const matchesSearch =
      user.name.toLowerCase().includes(search.toLowerCase()) ||
      user.email.toLowerCase().includes(search.toLowerCase());
    const matchesRole = !roleFilter || user.role === roleFilter;
    return matchesSearch && matchesRole;
  });

  const totalPages = Math.ceil(filtered.length / PAGE_SIZE);
  const paged = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  const activeCount = mockUsers.filter((u) => u.status === 'active').length;
  const adminCount = mockUsers.filter((u) => u.role === 'admin').length;

  return (
    <div>
      <PageHeader
        title="Users"
        description="Manage team members and access permissions"
        actions={
          <Button
            iconLeft={<Plus className="h-4 w-4" />}
            onClick={() => setInviteModalOpen(true)}
          >
            Invite User
          </Button>
        }
      />

      {/* Filters */}
      <div className="flex flex-col sm:flex-row gap-3 mb-4">
        <Search
          placeholder="Search users..."
          value={search}
          onChange={(e) => { setSearch(e.target.value); setPage(1); }}
          shortcutHint=""
          className="flex-1 max-w-sm"
        />
        <Select
          options={[
            { label: 'Admin', value: 'admin' },
            { label: 'Analyst', value: 'analyst' },
            { label: 'Viewer', value: 'viewer' },
          ]}
          placeholder="All Roles"
          value={roleFilter}
          onChange={(e) => { setRoleFilter(e.target.value); setPage(1); }}
          className="w-36"
        />
        {(search || roleFilter) && (
          <Button
            variant="ghost"
            size="sm"
            iconLeft={<Filter className="h-3.5 w-3.5" />}
            onClick={() => { setSearch(''); setRoleFilter(''); setPage(1); }}
          >
            Clear
          </Button>
        )}
      </div>

      {/* Summary row */}
      <div className="flex items-center gap-4 mb-4 text-sm text-text-muted">
        <span>{mockUsers.length} total users</span>
        <span>·</span>
        <span>{activeCount} active</span>
        <span>·</span>
        <span>{adminCount} admins</span>
      </div>

      {/* Users table */}
      {paged.length > 0 ? (
        <Card>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>User</TableHead>
                <TableHead className="hidden sm:table-cell">Email</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="hidden lg:table-cell">Last Active</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.map((user) => {
                const role = roleConfig[user.role];
                const status = statusConfig[user.status];
                return (
                  <TableRow key={user.id}>
                    <TableCell>
                      <div className="flex items-center gap-3">
                        <Avatar fallback={user.initials} size="sm" />
                        <span className="text-sm font-medium text-text-primary">{user.name}</span>
                      </div>
                    </TableCell>
                    <TableCell className="hidden sm:table-cell text-text-secondary">{user.email}</TableCell>
                    <TableCell>
                      <Badge variant={role.variant}>{role.label}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={status.variant}>{status.label}</Badge>
                    </TableCell>
                    <TableCell className="hidden lg:table-cell">
                      <span className="flex items-center gap-1 text-xs text-text-muted">
                        <Clock className="h-3 w-3" />
                        {user.lastActive}
                      </span>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </Card>
      ) : (
        <Card>
          <div className="flex items-center justify-center py-12 text-sm text-text-muted">
            <UsersIcon className="h-4 w-4 mr-2" />
            No users match your search.
          </div>
        </Card>
      )}

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex justify-center mt-4">
          <Pagination currentPage={page} totalPages={totalPages} onPageChange={setPage} />
        </div>
      )}

      {/* Invite Modal */}
      <Modal
        open={inviteModalOpen}
        onClose={() => setInviteModalOpen(false)}
        title="Invite User"
        description="Send an invitation to join your SOC workspace."
        footer={
          <>
            <Button variant="ghost" onClick={() => setInviteModalOpen(false)}>Cancel</Button>
            <Button iconLeft={<UserPlus className="h-4 w-4" />} onClick={() => setInviteModalOpen(false)}>
              Send Invite
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Input label="Full Name" placeholder="John Doe" />
          <Input label="Email Address" type="email" placeholder="john@acme.com" />
          <Select
            label="Role"
            options={[
              { label: 'Admin — Full access', value: 'admin' },
              { label: 'Analyst — Investigate & respond', value: 'analyst' },
              { label: 'Viewer — Read-only access', value: 'viewer' },
            ]}
            placeholder="Select role"
            defaultValue=""
          />
        </div>
      </Modal>
    </div>
  );
}
