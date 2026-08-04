import { useState } from 'react';
import {
  BookOpen,
  Code2,
  MessageCircle,
  Headphones,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  ExternalLink,
  Send,
} from 'lucide-react';
import { PageHeader } from '@/components/layout/PageHeader';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';

/* ── Mock Data ─────────────────────────────────────── */

interface FAQ {
  question: string;
  answer: string;
}

const faqs: FAQ[] = [
  {
    question: 'How do I connect a new application?',
    answer: 'Navigate to the Applications page and click "Connect App". Select the integration you want to connect, provide the required credentials (API key or OAuth), and follow the setup wizard. SOC CoPilot will begin ingesting events automatically once connected.',
  },
  {
    question: 'What is the difference between a Threat and an Incident?',
    answer: 'A Threat is an automatically detected potential security issue based on correlation rules and threat intelligence. An Incident is a confirmed or escalated security event that requires investigation and response. Threats can be escalated to Incidents when they require human attention.',
  },
  {
    question: 'How do I set up email notifications?',
    answer: 'Go to Settings → Notifications and toggle "Email Notifications" on. You can configure which severity levels trigger email alerts and specify additional recipients beyond the default security team distribution list.',
  },
  {
    question: 'Can I integrate with our existing SIEM?',
    answer: 'Yes! SOC CoPilot supports integration with major SIEM platforms including Splunk, Elastic SIEM, Azure Sentinel, and IBM QRadar. Navigate to Applications to set up the connector, or use our REST API for custom integrations.',
  },
  {
    question: 'How are MITRE ATT&CK tactics mapped?',
    answer: 'SOC CoPilot automatically maps detected threats to MITRE ATT&CK tactics and techniques using our built-in correlation engine. You can view coverage in the Reports → Overview tab. Custom detection rules can also be tagged with MITRE IDs.',
  },
  {
    question: 'What user roles are available?',
    answer: 'There are three roles: Admin (full access including user management and settings), Analyst (can investigate threats, manage incidents, and view all data), and Viewer (read-only access to dashboards and reports).',
  },
  {
    question: 'How do I generate a compliance report?',
    answer: 'Go to Reports → Generated Reports and click "Generate Report". Select the compliance framework (SOC 2, ISO 27001, etc.) and the date range. Reports can also be scheduled for automatic generation on a recurring basis.',
  },
  {
    question: 'Is there an API available?',
    answer: 'Yes, SOC CoPilot provides a comprehensive REST API. API keys can be managed in Settings → API Keys. Full API documentation is available at docs.soccopilot.io/api.',
  },
];

const quickLinks = [
  {
    icon: <BookOpen className="h-4 w-4" />,
    title: 'Documentation',
    description: 'Comprehensive guides and tutorials',
    href: '#',
    color: 'bg-[#34b67c]/10 text-[#34b67c] border border-[#34b67c]/20',
  },
  {
    icon: <Code2 className="h-4 w-4" />,
    title: 'API Reference',
    description: 'REST API endpoints and SDKs',
    href: '#',
    color: 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20',
  },
  {
    icon: <MessageCircle className="h-4 w-4" />,
    title: 'Community Forum',
    description: 'Ask questions and share knowledge',
    href: '#',
    color: 'bg-teal-500/10 text-teal-400 border border-teal-500/20',
  },
  {
    icon: <Headphones className="h-4 w-4" />,
    title: 'Contact Support',
    description: '24/7 enterprise support team',
    href: '#',
    color: 'bg-amber-500/10 text-amber-400 border border-amber-500/20',
  },
];

/* ── Component ─────────────────────────────────────── */

export function HelpPage() {
  return (
    <div>
      <PageHeader
        title="Help & Support"
        description="Find answers, access documentation, and get help"
      />

      {/* Quick Links */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 mb-6">
        {quickLinks.map((link) => (
          <Card key={link.title} className="hover:border-zinc-700 transition-colors cursor-pointer">
            <CardContent className="py-3.5 px-3.5">
              <div className={`flex items-center justify-center h-8 w-8 rounded-lg ${link.color} mb-2.5`}>
                {link.icon}
              </div>
              <h3 className="text-xs font-semibold text-text-primary mb-0.5">{link.title}</h3>
              <p className="text-[11px] text-text-muted mb-2 leading-relaxed">{link.description}</p>
              <span className="inline-flex items-center gap-1 text-[11px] text-accent-primary font-medium">
                Open <ExternalLink className="h-2.5 w-2.5" />
              </span>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-5 gap-4">
        {/* FAQ Accordion */}
        <div className="lg:col-span-3">
          <Card>
            <CardHeader>
              <CardTitle>Frequently Asked Questions</CardTitle>
              <CardDescription>Common questions about SOC CoPilot</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="divide-y divide-border-default">
                {faqs.map((faq, index) => (
                  <FAQItem key={index} faq={faq} />
                ))}
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Right column */}
        <div className="lg:col-span-2 space-y-4">
          {/* System Status */}
          <Card>
            <CardHeader>
              <CardTitle>System Status</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-2.5">
                <StatusRow service="API Gateway" status="operational" />
                <StatusRow service="Event Pipeline" status="operational" />
                <StatusRow service="Threat Engine" status="operational" />
                <StatusRow service="Log Ingestion" status="degraded" />
                <StatusRow service="Report Generation" status="operational" />
              </div>
              <div className="mt-3 pt-3 border-t border-border-default">
                <p className="text-[11px] text-text-muted">
                  Last checked: 2 minutes ago
                </p>
              </div>
            </CardContent>
          </Card>

          {/* Contact Support */}
          <Card>
            <CardHeader>
              <CardTitle>Submit a Ticket</CardTitle>
              <CardDescription>Our team typically responds within 2 hours.</CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={(e) => e.preventDefault()} className="space-y-3">
                <Input label="Subject" placeholder="Brief description of your issue" />
                <div>
                  <label className="text-xs font-medium text-text-primary block mb-1">
                    Description
                  </label>
                  <textarea
                    placeholder="Provide details about your issue..."
                    rows={3}
                    className="w-full rounded-md bg-bg-primary text-xs text-text-primary border border-border-default placeholder:text-text-muted px-2.5 py-1.5 transition-colors duration-150 hover:border-zinc-700 focus:outline-none focus:border-accent-primary focus:ring-1 focus:ring-accent-primary resize-none"
                  />
                </div>
                <Button iconLeft={<Send className="h-3.5 w-3.5" />} fullWidth size="md">
                  Submit Ticket
                </Button>
              </form>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}

/* ── FAQ Accordion Item ────────────────────────────── */

function FAQItem({ faq }: { faq: FAQ }) {
  const [open, setOpen] = useState(false);

  return (
    <div className="py-2.5 first:pt-0 last:pb-0">
      <button
        onClick={() => setOpen(!open)}
        className="w-full flex items-start justify-between gap-3 text-left cursor-pointer"
      >
        <span className="text-xs font-medium text-text-primary">{faq.question}</span>
        {open ? (
          <ChevronUp className="h-3.5 w-3.5 text-text-muted shrink-0 mt-0.5" />
        ) : (
          <ChevronDown className="h-3.5 w-3.5 text-text-muted shrink-0 mt-0.5" />
        )}
      </button>
      {open && (
        <p className="text-xs text-text-secondary mt-2 leading-relaxed animate-fade-in">
          {faq.answer}
        </p>
      )}
    </div>
  );
}

/* ── Status Row ────────────────────────────────────── */

function StatusRow({ service, status }: { service: string; status: 'operational' | 'degraded' | 'outage' }) {
  const config = {
    operational: { label: 'Operational', variant: 'success' as const, icon: <CheckCircle2 className="h-3 w-3" /> },
    degraded: { label: 'Degraded', variant: 'warning' as const, icon: <CheckCircle2 className="h-3 w-3" /> },
    outage: { label: 'Outage', variant: 'danger' as const, icon: <CheckCircle2 className="h-3 w-3" /> },
  };

  const s = config[status];

  return (
    <div className="flex items-center justify-between">
      <span className="text-xs text-text-secondary">{service}</span>
      <Badge variant={s.variant}>
        <span className="flex items-center gap-1">{s.icon}{s.label}</span>
      </Badge>
    </div>
  );
}
