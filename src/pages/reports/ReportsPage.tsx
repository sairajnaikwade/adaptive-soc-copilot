import {
  BarChart3,
  TrendingUp,
  Clock,
  ShieldCheck,
  Download,
  Calendar,
  FileText,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/Tabs';

/* ── Mock Data ─────────────────────────────────────── */

const kpiStats = [
  {
    label: 'Total Events (24h)',
    value: '57,002',
    change: '+12.4%',
    icon: <BarChart3 className="h-5 w-5" />,
    iconBg: 'bg-blue-500/10 text-accent-primary',
  },
  {
    label: 'Threats Blocked',
    value: '342',
    change: '+8.1%',
    icon: <ShieldCheck className="h-5 w-5" />,
    iconBg: 'bg-emerald-500/10 text-status-success',
  },
  {
    label: 'Mean Time to Respond',
    value: '14 min',
    change: '-23%',
    icon: <Clock className="h-5 w-5" />,
    iconBg: 'bg-amber-500/10 text-status-warning',
  },
  {
    label: 'Compliance Score',
    value: '94%',
    change: '+2%',
    icon: <TrendingUp className="h-5 w-5" />,
    iconBg: 'bg-violet-500/10 text-violet-400',
  },
];

interface Report {
  id: string;
  title: string;
  description: string;
  generatedAt: string;
  status: 'ready' | 'generating' | 'scheduled';
  type: string;
}

const generatedReports: Report[] = [
  { id: 'RPT-001', title: 'Weekly Security Summary', description: 'Overview of all security events, threats, and incidents from the past 7 days.', generatedAt: 'Aug 4, 2026 12:00', status: 'ready', type: 'Weekly' },
  { id: 'RPT-002', title: 'Incident Response Report — INC-042', description: 'Detailed incident response timeline and remediation steps for the ransomware attack.', generatedAt: 'Aug 4, 2026 14:30', status: 'ready', type: 'Incident' },
  { id: 'RPT-003', title: 'Compliance Audit — SOC 2 Type II', description: 'SOC 2 compliance posture assessment including control evidence and gaps.', generatedAt: 'Aug 3, 2026 09:00', status: 'ready', type: 'Compliance' },
  { id: 'RPT-004', title: 'Threat Landscape Analysis', description: 'Summary of observed TTPs, threat actors, and MITRE ATT&CK coverage across connected sources.', generatedAt: 'Aug 2, 2026 18:00', status: 'ready', type: 'Threat Intel' },
  { id: 'RPT-005', title: 'User Access Review', description: 'Review of user permissions, role assignments, and access anomalies.', generatedAt: 'Aug 1, 2026 10:00', status: 'ready', type: 'Access' },
  { id: 'RPT-006', title: 'Monthly Executive Summary — July 2026', description: 'Executive-level overview of security posture, key metrics, and improvement areas.', generatedAt: 'Aug 1, 2026 08:00', status: 'ready', type: 'Executive' },
];

const scheduledReports: Report[] = [
  { id: 'SCH-001', title: 'Weekly Security Summary', description: 'Auto-generated every Monday at 08:00 UTC.', generatedAt: 'Next: Aug 11, 2026', status: 'scheduled', type: 'Weekly' },
  { id: 'SCH-002', title: 'Monthly Executive Summary', description: 'Auto-generated on the 1st of every month.', generatedAt: 'Next: Sep 1, 2026', status: 'scheduled', type: 'Executive' },
  { id: 'SCH-003', title: 'Compliance Posture Report', description: 'Auto-generated quarterly for audit review.', generatedAt: 'Next: Oct 1, 2026', status: 'scheduled', type: 'Compliance' },
];

/* ── Component ─────────────────────────────────────── */

export function ReportsPage() {
  return (
    <div>
      <PageHeader
        title="Reports"
        description="Security analytics and generated reports"
        actions={
          <Button iconLeft={<FileText className="h-4 w-4" />}>
            Generate Report
          </Button>
        }
      />

      {/* KPI Stats */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-8">
        {kpiStats.map((stat) => (
          <Card key={stat.label}>
            <CardContent className="py-5">
              <div className="flex items-start justify-between">
                <div>
                  <p className="text-sm text-text-secondary mb-1">{stat.label}</p>
                  <p className="text-2xl font-semibold text-text-primary">{stat.value}</p>
                  <p className="text-xs text-status-success mt-1 flex items-center gap-1">
                    <TrendingUp className="h-3 w-3" />
                    {stat.change} vs last week
                  </p>
                </div>
                <div className={`flex items-center justify-center h-10 w-10 rounded-lg ${stat.iconBg}`}>
                  {stat.icon}
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Tabs */}
      <Tabs defaultValue="overview">
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="generated">
            Generated Reports <Badge variant="outline" className="ml-2">{generatedReports.length}</Badge>
          </TabsTrigger>
          <TabsTrigger value="scheduled">
            Scheduled <Badge variant="outline" className="ml-2">{scheduledReports.length}</Badge>
          </TabsTrigger>
        </TabsList>

        {/* Overview */}
        <TabsContent value="overview">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Threat Breakdown */}
            <Card>
              <CardHeader>
                <CardTitle>Threat Breakdown (7 days)</CardTitle>
                <CardDescription>Distribution of threats by severity</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <BreakdownBar label="Critical" value={12} max={100} color="bg-status-danger" />
                  <BreakdownBar label="High" value={38} max={100} color="bg-orange-500" />
                  <BreakdownBar label="Medium" value={67} max={100} color="bg-status-warning" />
                  <BreakdownBar label="Low" value={25} max={100} color="bg-zinc-500" />
                </div>
              </CardContent>
            </Card>

            {/* Incident Resolution */}
            <Card>
              <CardHeader>
                <CardTitle>Incident Resolution</CardTitle>
                <CardDescription>Resolution statistics this month</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <MetricRow icon={<CheckCircle2 className="h-4 w-4 text-status-success" />} label="Resolved" value="28" subtext="incidents" />
                  <MetricRow icon={<AlertTriangle className="h-4 w-4 text-status-warning" />} label="Open" value="5" subtext="incidents" />
                  <MetricRow icon={<Clock className="h-4 w-4 text-accent-primary" />} label="Avg Resolution" value="2.4 hrs" subtext="mean time" />
                  <MetricRow icon={<TrendingUp className="h-4 w-4 text-status-success" />} label="SLA Met" value="96%" subtext="on-time" />
                </div>
              </CardContent>
            </Card>

            {/* Top Sources */}
            <Card>
              <CardHeader>
                <CardTitle>Top Event Sources</CardTitle>
                <CardDescription>Most active data sources this week</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  <SourceRow name="Palo Alto Firewall" events="145K" percentage={95} />
                  <SourceRow name="AWS CloudTrail" events="89K" percentage={72} />
                  <SourceRow name="Azure Sentinel" events="62K" percentage={54} />
                  <SourceRow name="CrowdStrike Falcon" events="34K" percentage={38} />
                  <SourceRow name="Okta SSO" events="12K" percentage={18} />
                </div>
              </CardContent>
            </Card>

            {/* MITRE Coverage */}
            <Card>
              <CardHeader>
                <CardTitle>MITRE ATT&CK Coverage</CardTitle>
                <CardDescription>Detection rules mapped to tactics</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  <CoverageRow tactic="Initial Access" coverage={85} />
                  <CoverageRow tactic="Execution" coverage={72} />
                  <CoverageRow tactic="Persistence" coverage={60} />
                  <CoverageRow tactic="Privilege Escalation" coverage={78} />
                  <CoverageRow tactic="Command and Control" coverage={90} />
                  <CoverageRow tactic="Exfiltration" coverage={55} />
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Generated Reports */}
        <TabsContent value="generated">
          <div className="space-y-3">
            {generatedReports.map((report) => (
              <ReportCard key={report.id} report={report} />
            ))}
          </div>
        </TabsContent>

        {/* Scheduled Reports */}
        <TabsContent value="scheduled">
          <div className="space-y-3">
            {scheduledReports.map((report) => (
              <Card key={report.id}>
                <CardContent className="py-4">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="flex items-start gap-3">
                      <div className="flex items-center justify-center h-10 w-10 rounded-lg bg-blue-500/10 shrink-0">
                        <Calendar className="h-5 w-5 text-accent-primary" />
                      </div>
                      <div>
                        <p className="text-sm font-medium text-text-primary">{report.title}</p>
                        <p className="text-xs text-text-muted mt-0.5">{report.description}</p>
                        <p className="text-xs text-text-secondary mt-1">{report.generatedAt}</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <Badge variant="outline">{report.type}</Badge>
                      <Badge variant="warning">Scheduled</Badge>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}

/* ── Sub-components ────────────────────────────────── */

function ReportCard({ report }: { report: Report }) {
  return (
    <Card className="hover:border-zinc-600 transition-colors">
      <CardContent className="py-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="flex items-center justify-center h-10 w-10 rounded-lg bg-emerald-500/10 shrink-0">
              <FileText className="h-5 w-5 text-status-success" />
            </div>
            <div>
              <p className="text-sm font-medium text-text-primary">{report.title}</p>
              <p className="text-xs text-text-muted mt-0.5">{report.description}</p>
              <p className="text-xs text-text-secondary mt-1">Generated: {report.generatedAt}</p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Badge variant="outline">{report.type}</Badge>
            <Button
              variant="outline"
              size="sm"
              iconLeft={<Download className="h-3.5 w-3.5" />}
            >
              Download
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function BreakdownBar({ label, value, max, color }: { label: string; value: number; max: number; color: string }) {
  return (
    <div>
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-sm text-text-secondary">{label}</span>
        <span className="text-sm text-text-primary font-medium">{value}</span>
      </div>
      <div className="h-2 w-full bg-bg-secondary rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${color}`}
          style={{ width: `${(value / max) * 100}%` }}
        />
      </div>
    </div>
  );
}

function MetricRow({ icon, label, value, subtext }: { icon: React.ReactNode; label: string; value: string; subtext: string }) {
  return (
    <div className="flex items-center justify-between p-3 rounded-lg bg-bg-primary border border-border-default">
      <div className="flex items-center gap-3">
        {icon}
        <span className="text-sm text-text-secondary">{label}</span>
      </div>
      <div className="text-right">
        <span className="text-sm font-semibold text-text-primary">{value}</span>
        <span className="text-xs text-text-muted ml-1.5">{subtext}</span>
      </div>
    </div>
  );
}

function SourceRow({ name, events, percentage }: { name: string; events: string; percentage: number }) {
  return (
    <div>
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-sm text-text-secondary">{name}</span>
        <span className="text-xs text-text-muted">{events} events</span>
      </div>
      <div className="h-1.5 w-full bg-bg-secondary rounded-full overflow-hidden">
        <div
          className="h-full rounded-full bg-accent-primary transition-all duration-500"
          style={{ width: `${percentage}%` }}
        />
      </div>
    </div>
  );
}

function CoverageRow({ tactic, coverage }: { tactic: string; coverage: number }) {
  const color = coverage >= 80 ? 'bg-status-success' : coverage >= 60 ? 'bg-status-warning' : 'bg-status-danger';

  return (
    <div>
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-sm text-text-secondary">{tactic}</span>
        <span className="text-xs text-text-muted">{coverage}%</span>
      </div>
      <div className="h-1.5 w-full bg-bg-secondary rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${color}`}
          style={{ width: `${coverage}%` }}
        />
      </div>
    </div>
  );
}
