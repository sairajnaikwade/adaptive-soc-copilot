/**
 * PrivacyPolicyPage.jsx
 * Route: /privacy (public)
 *
 * Describes the data SOC CoPilot actually processes, as implemented in the server
 * (accounts, sign-in security, audit logs and security telemetry from protected websites).
 */
import LegalLayout from '../components/LegalLayout';

const SECTIONS = [
  {
    id: 'who',
    heading: 'Who this policy covers',
    body: (
      <>
        <p>This policy applies to two groups of people:</p>
        <ul>
          <li>
            <strong>Platform users</strong> — Super Admins, Client Admins and SOC Analysts who sign in to SOC CoPilot.
          </li>
          <li>
            <strong>End users of protected websites</strong> — people who use a website (for example a college ERP)
            whose owner has connected it to SOC CoPilot for security monitoring.
          </li>
        </ul>
        <p>
          For telemetry from a protected website, the organization that owns that website decides what is sent and
          is responsible for informing its own users. SOC CoPilot processes that data on the organization&apos;s behalf.
        </p>
      </>
    ),
  },
  {
    id: 'collect',
    heading: 'Information we collect',
    body: (
      <>
        <h3>Platform accounts</h3>
        <ul>
          <li>Name, work email address, role and the organization the account belongs to.</li>
          <li>Account status and the time of your last successful sign-in.</li>
        </ul>
        <h3>Sign-in security</h3>
        <ul>
          <li>Your password, stored only as a one-way bcrypt hash — never in readable form.</li>
          <li>One-time verification codes sent by email, also stored only as hashes and expired after a few minutes.</li>
          <li>Security audit records of sign-in attempts, verification results and logouts, including the IP address used.</li>
        </ul>
        <h3>Administrative activity</h3>
        <ul>
          <li>Audit records of administrative actions, such as creating clients, registering websites or changing user access.</li>
          <li>Investigation notes, analyst flags and review decisions entered in the platform.</li>
        </ul>
        <h3>Security telemetry from protected websites</h3>
        <ul>
          <li>Event type and outcome (for example a successful or failed login), the time of the event and the website it came from.</li>
          <li>The user identifier, IP address, browser user agent, endpoint and HTTP method associated with the event.</li>
          <li>Additional event details the website chooses to send.</li>
        </ul>
        <p>
          Telemetry is <strong>sanitized before it is stored</strong>: fields that look like passwords, tokens,
          session cookies, API keys, secrets or one-time codes are removed automatically.
        </p>
      </>
    ),
  },
  {
    id: 'use',
    heading: 'How we use information',
    body: (
      <ul>
        <li>To verify your identity and keep your account secure.</li>
        <li>To detect, investigate and respond to suspicious activity on protected websites.</li>
        <li>To show security dashboards, alerts and incident timelines to authorized analysts and administrators.</li>
        <li>To keep an audit trail of who did what, for accountability and incident review.</li>
        <li>To operate, troubleshoot and improve the platform.</li>
      </ul>
    ),
  },
  {
    id: 'not-used',
    heading: 'What we do not do',
    body: (
      <ul>
        <li>We do not sell personal information or use it for advertising.</li>
        <li>We do not share one organization&apos;s data with another organization.</li>
        <li>Detection results such as severity, trust or confidence signals support human review; they are not used on their own to make decisions with legal effect on a person.</li>
      </ul>
    ),
  },
  {
    id: 'sharing',
    heading: 'Who can see your information',
    body: (
      <>
        <ul>
          <li><strong>Your organization:</strong> Client Admins and SOC Analysts see only their own organization&apos;s data. This separation is enforced by the server on every request.</li>
          <li><strong>Platform administrators:</strong> Super Admins manage organizations, websites and accounts and can view the platform audit log.</li>
          <li><strong>Service providers:</strong> an email delivery provider is used to send sign-in verification codes. It receives your email address and the message content only.</li>
          <li><strong>Legal requirements:</strong> information may be disclosed where required by applicable law.</li>
        </ul>
      </>
    ),
  },
  {
    id: 'security',
    heading: 'How we protect information',
    body: (
      <ul>
        <li>Passwords and one-time codes are stored only as bcrypt hashes; website API keys and secrets are stored only as hashes.</li>
        <li>Sign-in requires a password and a one-time email code, with rate limiting and limits on failed attempts.</li>
        <li>Telemetry must be sent with a registered API key and can be signed with HMAC-SHA256 and time-stamped to prevent tampering and replay.</li>
        <li>Role-based access control and per-organization data isolation are enforced on the server.</li>
        <li>Deployments are expected to use HTTPS for all traffic.</li>
      </ul>
    ),
  },
  {
    id: 'retention',
    heading: 'How long we keep information',
    body: (
      <p>
        Security events and audit records are kept for as long as they are needed for security monitoring,
        investigation and audit, according to the retention period configured by the platform operator and the
        organization that owns the data. Expired one-time codes are invalidated automatically. When an account or
        organization is removed, associated data is deleted or anonymized unless it must be kept for an ongoing
        investigation or a legal obligation.
      </p>
    ),
  },
  {
    id: 'rights',
    heading: 'Your choices and rights',
    body: (
      <>
        <p>Depending on applicable law, you may ask to access, correct or delete personal information about you.</p>
        <ul>
          <li><strong>Platform users:</strong> contact your organization&apos;s Client Admin or the platform administrator.</li>
          <li><strong>End users of a protected website:</strong> contact the organization that runs that website; it controls the telemetry it sends.</li>
        </ul>
        <p>Some security and audit records may need to be kept even after a request, where this is necessary to protect systems or meet legal obligations.</p>
      </>
    ),
  },
  {
    id: 'changes',
    heading: 'Changes to this policy',
    body: <p>We may update this policy as the platform changes. The date at the top of this page shows when it was last updated.</p>,
  },
  {
    id: 'contact',
    heading: 'Contact',
    body: (
      <p>
        For privacy questions, contact your organization&apos;s administrator, or the SOC CoPilot project team at the
        Department of Computer Engineering, Sanjivani College of Engineering, Kopargaon, Maharashtra, India.
      </p>
    ),
  },
];

export default function PrivacyPolicyPage() {
  return (
    <LegalLayout
      title="Privacy Policy"
      intro="This policy explains what information SOC CoPilot collects, why, how it is protected, and the choices you have."
      sections={SECTIONS}
    />
  );
}
