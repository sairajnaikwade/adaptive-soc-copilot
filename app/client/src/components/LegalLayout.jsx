/**
 * LegalLayout.jsx
 * Shared, public (no sign-in) layout for the Terms of Service and Privacy Policy pages.
 */
import { Link, useNavigate } from 'react-router-dom';
import { ArrowLeft, ShieldCheck } from 'lucide-react';

const LEGAL_LAST_UPDATED = '19 October 2026';

export default function LegalLayout({ title, intro, sections }) {
  const navigate = useNavigate();

  // Return to whichever sign-in page opened this one; fall back to the client login
  function goBack(e) {
    if (window.history.length > 1) {
      e.preventDefault();
      navigate(-1);
    }
  }

  return (
    <div className="legal-page">
      <div className="legal-card">
        <Link to="/client/login" className="legal-back" onClick={goBack}>
          <ArrowLeft size={14} />
          <span>Back to sign in</span>
        </Link>

        <header className="legal-header">
          <div className="legal-brand">
            <ShieldCheck size={18} />
            <span>SOC CoPilot</span>
          </div>
          <h1>{title}</h1>
          <p className="legal-updated">Last updated: {LEGAL_LAST_UPDATED}</p>
          <p className="legal-notice">
            SOC CoPilot is a final-year B.Tech project (Group 30, Department of Computer Engineering,
            Sanjivani College of Engineering, Kopargaon). This document describes how the platform is
            designed to work. Any organization deploying it for production use should have it reviewed
            by its own legal adviser.
          </p>
          {intro && <p className="legal-intro">{intro}</p>}
        </header>

        <nav className="legal-toc" aria-label="Contents">
          <ol>
            {sections.map((s) => (
              <li key={s.id}><a href={`#${s.id}`}>{s.heading}</a></li>
            ))}
          </ol>
        </nav>

        {sections.map((s) => (
          <section key={s.id} id={s.id} className="legal-section">
            <h2>{s.heading}</h2>
            {s.body}
          </section>
        ))}

        <footer className="legal-footer">
          <Link to="/terms">Terms of Service</Link>
          <span aria-hidden="true">·</span>
          <Link to="/privacy">Privacy Policy</Link>
        </footer>
      </div>
    </div>
  );
}
