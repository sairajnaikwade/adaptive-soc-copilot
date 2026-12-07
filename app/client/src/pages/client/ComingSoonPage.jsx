import React from 'react';
import { useLocation } from 'react-router-dom';
import {
  AlertTriangle,
  ShieldAlert,
  Gauge,
  Brain,
  Sparkles,
  Users,
  GitCommit,
  Flame,
  Flag,
  Shield,
  MessageSquareCheck,
  FileText,
  Bell,
  Sliders,
  Construction,
} from 'lucide-react';
import ClientLayout from '../../components/client/ClientLayout';
import ComingSoonPlaceholder from '../../components/client/ComingSoonPlaceholder';

const MODULE_CONFIGS = {
  '/security/alerts': {
    title: 'Advanced Threat Alerts',
    category: 'THREAT DETECTION ENGINE',
    badge: 'COMING SOON',
    subtitle: 'Automated threat trigger generation based on multi-source security event correlation.',
    icon: AlertTriangle,
    description: 'The automated threat alert engine will continuously evaluate ingested security logs against behavioral baselines and known threat signatures to generate prioritized alert queues for security analysts.',
    capabilities: [
      {
        title: 'Multi-Event Correlation',
        desc: 'Group sequential anomalies across authentication endpoints and API routes into unified threat alerts.',
      },
      {
        title: 'Dynamic Priority Scoring',
        desc: 'Classify alerts into Critical, High, Medium, and Low severity tiers based on risk exposure and confidence metrics.',
      },
      {
        title: 'Noise Suppression & Deduplication',
        desc: 'Intelligent filtering to prevent alert fatigue from repetitive benign anomalies.',
      },
    ],
  },
  '/security/incidents': {
    title: 'Full Incident Investigation Workflow',
    category: 'INCIDENT RESPONSE WORKFLOW',
    badge: 'COMING SOON',
    subtitle: 'End-to-end incident lifecycle management from initial detection to containment and resolution.',
    icon: ShieldAlert,
    description: 'A comprehensive investigation workbench enabling SOC analysts to track confirmed security breaches, assign tickets, record forensic evidence, and escalate mitigation decisions to client administrators.',
    capabilities: [
      {
        title: 'Incident Lifecycle Tracking',
        desc: 'Structured progression through Triage, Investigation, Containment, Mitigation, and Post-Mortem phases.',
      },
      {
        title: 'Forensic Audit Trail',
        desc: 'Immutable recording of analyst notes, forensic evidence snapshots, and response action history.',
      },
      {
        title: 'Collaborative Triage',
        desc: 'Multi-analyst case assignment with real-time status synchronization and administrative oversight.',
      },
    ],
  },
  '/security/investigate': {
    title: 'Incident Investigation Workbench',
    category: 'INVESTIGATION & FORENSICS',
    badge: 'COMING SOON',
    subtitle: 'Deep forensic analysis workbench for individual security events and threat clusters.',
    icon: ShieldAlert,
    description: 'The in-depth investigation workbench will provide root-cause attribution, full-session replay indicators, geo-telemetry heatmaps, and step-by-step mitigation triggers.',
    capabilities: [
      {
        title: 'Session Forensics',
        desc: 'Drill down into HTTP payloads, user agents, TLS fingerprints, and network telemetry.',
      },
      {
        title: 'Entity Relationship Graph',
        desc: 'Visual cross-referencing between IP addresses, user accounts, and affected endpoints.',
      },
      {
        title: 'Direct Response Execution',
        desc: 'One-click initiation of account containment or deceptive honeypot routing.',
      },
    ],
  },
  '/security/behaviour': {
    title: 'Advanced AI Behaviour Analysis',
    category: 'MACHINE LEARNING & ANOMALIES',
    badge: 'COMING SOON',
    subtitle: 'Unsupervised and semi-supervised anomaly detection modeling normal user patterns.',
    icon: Brain,
    description: 'Machine learning pipelines will learn baseline behavioral profiles for application users and services, detecting credential stuffing, abnormal velocity, enumeration, and session hijacking.',
    capabilities: [
      {
        title: 'Temporal & Velocity Modeling',
        desc: 'Detect impossible travel times, sudden spikes in API request frequencies, and off-hours access.',
      },
      {
        title: 'Endpoint Traversal Analysis',
        desc: 'Identify malicious sequence patterns such as enumeration and unauthorized parameter probes.',
      },
      {
        title: 'Adaptive Baseline Training',
        desc: 'Models adapt continuously to organic traffic patterns while filtering out anomalous deviations.',
      },
    ],
  },
  '/security/trust-scores': {
    title: 'Automated Trust Score Engine',
    category: 'DYNAMIC TRUST EVALUATION',
    badge: 'COMING SOON',
    subtitle: 'Real-time continuous trust scoring (0–100) computed for every user session and entity.',
    icon: Gauge,
    description: 'A dynamic trust scoring algorithm that calculates a 0–100 score for authenticated entities based on authentication history, device consistency, IP reputation, and behavioral indicators.',
    capabilities: [
      {
        title: 'Continuous Risk Assessment',
        desc: 'Trust scores dynamically increase with consistent trusted activity and decrease on suspicious deviations.',
      },
      {
        title: 'Tiered Policy Thresholds',
        desc: 'Automated triggers: Trusted (66–100), Elevated Risk (31–65), and Critical Risk (0–30).',
      },
      {
        title: 'Factor Breakdown Attribution',
        desc: 'Clear, transparent score deductions highlighting exactly which factors reduced entity trust.',
      },
    ],
  },
  '/security/explainability': {
    title: 'SHAP-Based Explainable AI',
    category: 'MODEL INTERPRETABILITY',
    badge: 'COMING SOON',
    subtitle: 'Transparent machine learning explanations using Shapley Additive Explanations (SHAP).',
    icon: Sparkles,
    description: 'Explainable AI dashboards providing mathematical feature attributions for every threat detection, ensuring analysts understand exactly why an anomaly was flagged before taking action.',
    capabilities: [
      {
        title: 'Feature Importance Attribution',
        desc: 'Visual SHAP summary plots highlighting the weight of each input feature toward the threat score.',
      },
      {
        title: 'Human-in-the-Loop Clarity',
        desc: 'Zero black-box decisions — empower analysts with verifiable algorithmic evidence.',
      },
      {
        title: 'Model Confidence Metrics',
        desc: 'Statistical confidence intervals accompanying every anomaly detection prediction.',
      },
    ],
  },
  '/security/users': {
    title: 'Entity & User Risk Profiling',
    category: 'ENTITY ANALYTICS',
    badge: 'COMING SOON',
    subtitle: 'Comprehensive entity risk profiles tracking cross-application user identity security.',
    icon: Users,
    description: 'Unified user profile directories displaying historical trust trends, previous authentication results, associated IP addresses, and flag histories across all protected websites.',
    capabilities: [
      {
        title: 'Cross-Application Entity Tracking',
        desc: 'Aggregate risk posture for specific users across ERPs, portals, and internal services.',
      },
      {
        title: 'Device & IP History',
        desc: 'Historical fingerprint catalog of recognized devices, networks, and autonomous systems.',
      },
      {
        title: 'Account Risk Level Categorization',
        desc: 'Automatic grouping into High, Medium, and Low risk monitoring tiers.',
      },
    ],
  },
  '/security/timeline': {
    title: 'Attack Timeline & Correlation',
    category: 'FORENSIC TIMELINE',
    badge: 'COMING SOON',
    subtitle: 'Chronological attack sequence reconstruction and multi-stage event mapping.',
    icon: GitCommit,
    description: 'Interactive graphical timelines correlating reconnaissance, initial access, credential probing, and lateral movement attempts across the security perimeter.',
    capabilities: [
      {
        title: 'Kill-Chain Mapping',
        desc: 'Align telemetry events against MITRE ATT&CK framework stages.',
      },
      {
        title: 'Visual Sequence Playback',
        desc: 'Interactive step-by-step playback of an attacker’s session interactions.',
      },
      {
        title: 'Cross-Tenant Comparison',
        desc: 'Correlate synchronized multi-website attack campaigns.',
      },
    ],
  },
  '/security/honeypot': {
    title: 'Honeypot Deployment & Deception',
    category: 'DECEPTIVE DEFENSE',
    badge: 'COMING SOON',
    subtitle: 'Deceptive trap endpoints, fake data injection, and attacker isolation environments.',
    icon: Flame,
    description: 'Deceptive cybersecurity defense module allowing client admins to route high-risk actors into isolated decoy environments to observe attack techniques without risking production data.',
    capabilities: [
      {
        title: 'Deceptive Route Traps',
        desc: 'Deploy synthetic admin login portals, hidden backup URLs, and fake API endpoints.',
      },
      {
        title: 'High-Fidelity Engagement Telemetry',
        desc: 'Capture full payload injections, tool fingerprints, and exploitation attempts in real time.',
      },
      {
        title: 'Automated Attacker Containment',
        desc: 'Silently divert suspicious sessions away from real databases without notifying the adversary.',
      },
    ],
  },
  '/security/analyst-flags': {
    title: 'Analyst Flag & Escalation Workflow',
    category: 'SOC COLLABORATION',
    badge: 'COMING SOON',
    subtitle: 'Structured escalation mechanism for security analysts to propose mitigation actions to client admins.',
    icon: Flag,
    description: 'Formalized approval loop where SOC analysts flag suspicious events with recommendations (e.g. Lock Account, Block IP, Require MFA) and client administrators review and authorize execution.',
    capabilities: [
      {
        title: 'Structured Escalation Queue',
        desc: 'Review pending analyst flags with attached forensic evidence and risk recommendations.',
      },
      {
        title: 'Client Admin Authorization',
        desc: 'Authorize, reject, or modify proposed mitigation actions with complete audit logging.',
      },
      {
        title: 'Enforcement Feedback Sync',
        desc: 'Automatic feedback dispatch to model training to suppress confirmed false positives.',
      },
    ],
  },
  '/security/response-actions': {
    title: 'Automated Response & Mitigation',
    category: 'SECURITY MITIGATION',
    badge: 'COMING SOON',
    subtitle: 'Autonomous and administrative containment actions across protected applications.',
    icon: Shield,
    description: 'Active enforcement engine allowing one-click or automated account lockouts, temporary IP blacklisting, mandatory step-up MFA, and session invalidation.',
    capabilities: [
      {
        title: 'Account Locking & Suspension',
        desc: 'Instantly lock compromised user accounts across protected applications.',
      },
      {
        title: 'IP & Subnet Blacklisting',
        desc: 'Push firewall rules and API gateway bans against hostile network addresses.',
      },
      {
        title: 'Step-Up MFA Enforcement',
        desc: 'Trigger immediate secondary authentication challenges on suspicious session activity.',
      },
    ],
  },
  '/security/feedback': {
    title: 'Analyst Feedback & Model Evaluation',
    category: 'ACTIVE LEARNING LOOP',
    badge: 'COMING SOON',
    subtitle: 'Human-in-the-loop validation to adapt detection models and minimize false positive rates.',
    icon: MessageSquareCheck,
    description: 'Continuous feedback mechanism allowing analysts to grade detection accuracy, adjust feature importance weights, and fine-tune threshold sensitivities for their organization.',
    capabilities: [
      {
        title: 'Detection Accuracy Tagging',
        desc: 'Label detections as True Positive, False Positive, or Benign Anomaly.',
      },
      {
        title: 'Adaptive Weight Calibration',
        desc: 'Fine-tune model sensitivities specifically calibrated to your organization’s workload.',
      },
      {
        title: 'Historical Performance Tracking',
        desc: 'Measure precision, recall, and triage efficiency improvements over time.',
      },
    ],
  },
  '/security/reports': {
    title: 'Advanced Security Analytics & Reports',
    category: 'EXECUTIVE & TECHNICAL REPORTING',
    badge: 'COMING SOON',
    subtitle: 'Automated compliance reports, executive threat summaries, and security posture audits.',
    icon: FileText,
    description: 'Comprehensive reporting suite providing PDF/CSV exports of security event volume, top attack vectors, response timelines, and compliance readiness summaries.',
    capabilities: [
      {
        title: 'Executive Security Briefs',
        desc: 'High-level KPI summaries designed for CISOs and client executive stakeholders.',
      },
      {
        title: 'Compliance Audit Readiness',
        desc: 'Exportable audit evidence for ISO 27001, SOC 2, and GDPR security monitoring controls.',
      },
      {
        title: 'Custom Schedule Dispatches',
        desc: 'Automated weekly or monthly report generation dispatched directly to administrative emails.',
      },
    ],
  },
  '/security/notifications': {
    title: 'Threat-Based Email Notifications',
    category: 'ALERTING & AUTOMATION',
    badge: 'COMING SOON',
    subtitle: 'Customizable webhook, email, and SMS alert dispatching for critical security anomalies.',
    icon: Bell,
    description: 'Real-time alert dispatching system delivering instant notifications to security personnel when critical anomalies or high-confidence breaches are detected.',
    capabilities: [
      {
        title: 'Custom Severity Thresholds',
        desc: 'Configure alert dispatches exclusively for Critical or High severity incidents.',
      },
      {
        title: 'Multi-Channel Delivery',
        desc: 'Deliver alerts via SMTP email, Slack webhooks, Microsoft Teams, and SMS.',
      },
      {
        title: 'Digest Frequency Controls',
        desc: 'Select instant push alerts or consolidated hourly/daily security digests.',
      },
    ],
  },
  '/security/policies': {
    title: 'Security Policy Automation',
    category: 'SECURITY GOVERNANCE',
    badge: 'COMING SOON',
    subtitle: 'Custom organizational rules, rate limiting thresholds, and anomaly trigger definitions.',
    icon: Sliders,
    description: 'Governance suite enabling client administrators to tailor threshold rules, authentication policies, and rate limits for their specific web applications.',
    capabilities: [
      {
        title: 'Custom Anomaly Rules',
        desc: 'Define custom thresholds for failed logins, concurrent sessions, and geographic anomalies.',
      },
      {
        title: 'Adaptive Challenge Policies',
        desc: 'Set automated triggers for step-up verification based on calculated trust scores.',
      },
      {
        title: 'Exemption & Whitelist Management',
        desc: 'Manage authorized internal IP ranges, test accounts, and scheduled maintenance windows.',
      },
    ],
  },
};

export default function ComingSoonPage({ moduleKey }) {
  const location = useLocation();
  const currentPath = moduleKey || location.pathname;

  // Find matching config or provide clean default
  const config =
    MODULE_CONFIGS[currentPath] ||
    Object.entries(MODULE_CONFIGS).find(([key]) => currentPath.startsWith(key))?.[1] || {
      title: 'Advanced Security Module',
      category: 'PLANNED CAPABILITY',
      badge: 'COMING SOON',
      subtitle: 'This security module is planned for an upcoming release of SOC CoPilot.',
      icon: Construction,
      description: 'The platform currently collects and displays real-time security events from your protected websites. Advanced AI analysis, threat detection, and mitigation are in active development.',
      capabilities: [
        {
          title: 'Advanced AI Integration',
          desc: 'Continuous machine learning analysis on collected security telemetry.',
        },
        {
          title: 'Automated Response & Mitigation',
          desc: 'Autonomous protection and containment workflows.',
        },
      ],
    };

  return (
    <ClientLayout pageTitle={`${config.title} (Coming Soon)`}>
      <ComingSoonPlaceholder
        title={config.title}
        category={config.category}
        badge={config.badge}
        subtitle={config.subtitle}
        icon={config.icon}
        description={config.description}
        capabilities={config.capabilities}
        technicalRoadmap={config.technicalRoadmap}
      />
    </ClientLayout>
  );
}
