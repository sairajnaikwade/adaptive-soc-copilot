import {
  AppWindow,
  Activity,
  ShieldAlert,
  AlertCircle,
  Server,
  Clock,
  Plus,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { EmptyState } from '@/components/ui/EmptyState';

/* ── Stat Cards Data ───────────────────────────────── */

const stats = [
  {
    label: 'Applications Connected',
    value: '0',
    change: null,
    icon: <AppWindow className="h-4 w-4" />,
    iconBg: 'bg-[#34b67c]/10 text-[#34b67c] border border-[#34b67c]/20',
  },
  {
    label: 'Events Today',
    value: '0',
    change: null,
    icon: <Activity className="h-4 w-4" />,
    iconBg: 'bg-[#34b67c]/10 text-[#34b67c] border border-[#34b67c]/20',
  },
  {
    label: 'Threat Alerts',
    value: '0',
    change: null,
    icon: <ShieldAlert className="h-4 w-4" />,
    iconBg: 'bg-amber-500/10 text-amber-400 border border-amber-500/20',
  },
  {
    label: 'Incidents',
    value: '0',
    change: null,
    icon: <AlertCircle className="h-4 w-4" />,
    iconBg: 'bg-red-500/10 text-red-400 border border-red-500/20',
  },
];

export function DashboardPage() {
  return (
    <div>
      <PageHeader
        title="Dashboard"
        description="Overview of your security operations"
        actions={
          <Button
            iconLeft={<Plus className="h-3.5 w-3.5" />}
            size="sm"
          >
            Connect App
          </Button>
        }
      />

      {/* Stats grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 mb-5">
        {stats.map((stat) => (
          <Card key={stat.label}>
            <CardContent className="py-3.5 px-3.5">
              <div className="flex items-start justify-between">
                <div>
                  <p className="text-xs text-text-secondary mb-1">
                    {stat.label}
                  </p>
                  <p className="text-xl font-semibold text-text-primary">
                    {stat.value}
                  </p>
                </div>
                <div
                  className={`flex items-center justify-center h-8 w-8 rounded-md ${stat.iconBg}`}
                >
                  {stat.icon}
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Two-column layout */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        {/* System Health */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle>System Health</CardTitle>
              <Badge variant="success">Operational</Badge>
            </div>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              <HealthBar label="API Gateway" percentage={98} status="success" />
              <HealthBar label="Event Pipeline" percentage={100} status="success" />
              <HealthBar label="Log Ingestion" percentage={95} status="success" />
              <HealthBar label="Threat Engine" percentage={0} status="default" />
            </div>
          </CardContent>
        </Card>

        {/* Recent Activity */}
        <Card>
          <CardHeader>
            <CardTitle>Recent Activity</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              {/* Placeholder activity items */}
              <ActivityItem
                title="System initialized"
                time="Just now"
                type="info"
              />
              <ActivityItem
                title="Dashboard created"
                time="Just now"
                type="success"
              />
              <ActivityItem
                title="Awaiting first connection"
                time="Pending"
                type="pending"
              />
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Empty State */}
      <div className="mt-5">
        <Card>
          <EmptyState
            icon={<Server className="h-8 w-8 text-text-muted" strokeWidth={1.5} />}
            title="No applications connected"
            description="Connect your first application to begin monitoring. SOC CoPilot will start collecting events automatically."
            action={
              <Button
                iconLeft={<Plus className="h-3.5 w-3.5" />}
                size="sm"
              >
                Connect Application
              </Button>
            }
          />
        </Card>
      </div>
    </div>
  );
}

/* ── Sub-components ────────────────────────────────── */

interface HealthBarProps {
  label: string;
  percentage: number;
  status: 'success' | 'warning' | 'danger' | 'default';
}

const statusColors: Record<string, string> = {
  success: 'bg-[#34b67c]',
  warning: 'bg-amber-400',
  danger: 'bg-red-400',
  default: 'bg-bg-hover',
};

function HealthBar({ label, percentage, status }: HealthBarProps) {
  return (
    <div>
      <div className="flex items-center justify-between mb-1">
        <span className="text-xs text-text-secondary">{label}</span>
        <span className="text-xs text-text-muted">
          {percentage > 0 ? `${percentage}%` : 'Inactive'}
        </span>
      </div>
      <div className="h-1.5 w-full bg-bg-secondary rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${statusColors[status]}`}
          style={{ width: `${percentage}%` }}
        />
      </div>
    </div>
  );
}

interface ActivityItemProps {
  title: string;
  time: string;
  type: 'info' | 'success' | 'pending';
}

const activityDotColors: Record<string, string> = {
  info: 'bg-[#34b67c]',
  success: 'bg-[#34b67c]',
  pending: 'bg-text-muted',
};

function ActivityItem({ title, time, type }: ActivityItemProps) {
  return (
    <div className="flex items-start gap-2.5">
      <span
        className={`mt-1 h-1.5 w-1.5 rounded-full shrink-0 ${activityDotColors[type]}`}
        aria-hidden="true"
      />
      <div className="flex-1 min-w-0">
        <p className="text-xs text-text-primary truncate">{title}</p>
        <p className="text-[11px] text-text-muted flex items-center gap-1 mt-0.5">
          <Clock className="h-3 w-3" />
          {time}
        </p>
      </div>
    </div>
  );
}
