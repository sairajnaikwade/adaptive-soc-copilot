import React from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Sparkles,
  Shield,
  ArrowLeft,
  Radio,
  Layers,
  LayoutDashboard,
  Clock,
  Cpu,
  CheckCircle2,
  AlertCircle,
  Construction,
} from 'lucide-react';

export default function ComingSoonPlaceholder({
  title = 'Feature In Development',
  badge = 'COMING SOON',
  subtitle = 'This capability is part of the SOC CoPilot architectural roadmap and is currently in active development.',
  icon: Icon = Construction,
  category = 'ADVANCED SECURITY MODULE',
  description = 'This feature is not available yet. Real-time security event collection and website integration are currently operational, while advanced AI anomaly detection, trust scoring, and automated mitigation are being developed.',
  capabilities = [],
  technicalRoadmap = [],
}) {
  const navigate = useNavigate();

  return (
    <div className="coming-soon-container" aria-label={`${title} — Coming Soon`}>
      {/* ── Header Banner ── */}
      <div className="coming-soon-hero-card">
        <div className="coming-soon-glow" />
        <div className="coming-soon-header-content">
          <div className="coming-soon-eyebrow">
            <span className="coming-soon-eyebrow-dot" />
            <span className="coming-soon-eyebrow-text">{category}</span>
          </div>

          <div className="coming-soon-title-row">
            <div className="coming-soon-icon-wrap">
              <Icon size={28} className="coming-soon-hero-icon" />
            </div>
            <div>
              <h1 className="coming-soon-title">{title}</h1>
              <p className="coming-soon-subtitle">{subtitle}</p>
            </div>
            <div className="coming-soon-status-badge">
              <span className="cs-badge-dot" />
              <span>{badge}</span>
            </div>
          </div>

          <div className="coming-soon-notice-bar">
            <AlertCircle size={16} className="cs-notice-icon" />
            <span className="cs-notice-text">
              <strong>Implementation Status:</strong> This feature is not available yet. The platform currently ingests and displays live security telemetry. Advanced automation and AI pipelines will be enabled in upcoming releases.
            </span>
          </div>
        </div>
      </div>

      {/* ── Feature Breakdown Grid ── */}
      <div className="coming-soon-grid">
        {/* Planned Capabilities */}
        <div className="coming-soon-panel">
          <div className="cs-panel-header">
            <Cpu size={16} className="text-emerald" />
            <h2 className="cs-panel-title">Planned Capabilities</h2>
          </div>
          <p className="cs-panel-desc">{description}</p>

          {capabilities.length > 0 && (
            <ul className="cs-capabilities-list">
              {capabilities.map((item, idx) => (
                <li key={idx} className="cs-capability-item">
                  <CheckCircle2 size={15} className="cs-check-icon" />
                  <div>
                    <strong className="cs-cap-title">{item.title}</strong>
                    <p className="cs-cap-desc">{item.desc}</p>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Technical Architecture & Roadmap */}
        <div className="coming-soon-panel">
          <div className="cs-panel-header">
            <Shield size={16} className="text-cyan" />
            <h2 className="cs-panel-title">Technical Architecture & Milestones</h2>
          </div>
          <p className="cs-panel-desc">
            The core telemetry ingestion and HMAC signature verification pipeline is active. The following modules are in progress:
          </p>

          <div className="cs-roadmap-timeline">
            {technicalRoadmap.length > 0 ? (
              technicalRoadmap.map((step, idx) => (
                <div key={idx} className={`cs-timeline-item ${step.status || 'planned'}`}>
                  <div className="cs-timeline-dot" />
                  <div className="cs-timeline-content">
                    <div className="cs-timeline-header">
                      <span className="cs-timeline-title">{step.title}</span>
                      <span className={`cs-timeline-badge ${step.status || 'planned'}`}>
                        {step.statusLabel || 'PLANNED'}
                      </span>
                    </div>
                    <p className="cs-timeline-text">{step.desc}</p>
                  </div>
                </div>
              ))
            ) : (
              <>
                <div className="cs-timeline-item completed">
                  <div className="cs-timeline-dot" />
                  <div className="cs-timeline-content">
                    <div className="cs-timeline-header">
                      <span className="cs-timeline-title">Telemetry Ingestion & HMAC Verification</span>
                      <span className="cs-timeline-badge completed">COMPLETED</span>
                    </div>
                    <p className="cs-timeline-text">
                      Real-time security event collection from protected applications with SHA-256 HMAC signature validation and replay protection.
                    </p>
                  </div>
                </div>
                <div className="cs-timeline-item in-progress">
                  <div className="cs-timeline-dot" />
                  <div className="cs-timeline-content">
                    <div className="cs-timeline-header">
                      <span className="cs-timeline-title">Behaviour Analysis & Trust Score Computation</span>
                      <span className="cs-timeline-badge in-progress">IN DEVELOPMENT</span>
                    </div>
                    <p className="cs-timeline-text">
                      Machine learning baseline model evaluating authentication patterns, request frequencies, and IP geolocations.
                    </p>
                  </div>
                </div>
                <div className="cs-timeline-item planned">
                  <div className="cs-timeline-dot" />
                  <div className="cs-timeline-content">
                    <div className="cs-timeline-header">
                      <span className="cs-timeline-title">Automated Mitigation & Honeypot Deception</span>
                      <span className="cs-timeline-badge planned">PLANNED</span>
                    </div>
                    <p className="cs-timeline-text">
                      Autonomous response triggers including IP blacklisting, temporary account locks, step-up MFA, and deceptive trap routing.
                    </p>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </div>

      {/* ── Actions & Navigation ── */}
      <div className="coming-soon-actions-bar">
        <button
          type="button"
          className="sa-btn sa-btn-secondary"
          onClick={() => navigate('/dashboard')}
        >
          <ArrowLeft size={14} />
          <span>Back to Dashboard</span>
        </button>

        <div className="cs-actions-right">
          <Link to="/security/events" className="sa-btn sa-btn-primary">
            <Radio size={14} />
            <span>View Live Security Events</span>
          </Link>
          <Link to="/security/applications" className="sa-btn sa-btn-subtle">
            <Layers size={14} />
            <span>View Protected Websites</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
