/**
 * TermsOfServicePage.jsx
 * Route: /terms (public)
 */
import { Link } from 'react-router-dom';
import LegalLayout from '../components/LegalLayout';

const SECTIONS = [
  {
    id: 'acceptance',
    heading: 'Acceptance of these terms',
    body: (
      <p>
        By signing in to or using SOC CoPilot (the &ldquo;Platform&rdquo;), you agree to these Terms of Service and to
        the <Link to="/privacy">Privacy Policy</Link>. If you use the Platform on behalf of an organization, you
        confirm that you are authorized to do so. If you do not agree, do not use the Platform.
      </p>
    ),
  },
  {
    id: 'service',
    heading: 'The service',
    body: (
      <p>
        SOC CoPilot is a security operations platform that receives security telemetry from websites registered by
        an organization, highlights suspicious activity, and helps authorized analysts and administrators
        investigate it. Some capabilities shown in the interface are marked as demo data and are still in
        development; they must not be relied on for security decisions.
      </p>
    ),
  },
  {
    id: 'accounts',
    heading: 'Accounts and access',
    body: (
      <ul>
        <li>Accounts are created by a platform or organization administrator. Each account is for one named person and must not be shared.</li>
        <li>You are responsible for keeping your password and email-delivered verification codes confidential.</li>
        <li>Use only the access your role grants you. Tell your administrator immediately if you suspect your account has been misused.</li>
        <li>Administrators may disable or remove accounts, for example when someone leaves the organization or misuses the Platform.</li>
      </ul>
    ),
  },
  {
    id: 'acceptable-use',
    heading: 'Acceptable use',
    body: (
      <>
        <p>You must not:</p>
        <ul>
          <li>Try to access data belonging to another organization, or bypass role, tenant or authentication controls.</li>
          <li>Probe, scan or attack the Platform, or use it to attack any other system, without written authorization.</li>
          <li>Send telemetry from a website you are not authorized to monitor, or send passwords, tokens or other secrets as telemetry.</li>
          <li>Share API keys, secrets or sign-in codes, or embed them in public or client-side code.</li>
          <li>Upload unlawful content, or use the Platform in breach of applicable law.</li>
        </ul>
      </>
    ),
  },
  {
    id: 'organizations',
    heading: 'Responsibilities of organizations',
    body: (
      <ul>
        <li>Each organization must have the right to monitor the websites it registers and to send their security telemetry to the Platform.</li>
        <li>Each organization is responsible for informing the users of its websites about this monitoring, as required by applicable law.</li>
        <li>Each organization must keep its integration credentials secret and revoke them promptly if they may have been exposed.</li>
        <li>Security responses, such as blocking an account or IP address, should be reviewed by a person before they affect users.</li>
      </ul>
    ),
  },
  {
    id: 'monitoring',
    heading: 'Monitoring and audit',
    body: (
      <p>
        To keep the Platform secure, sign-in attempts and administrative actions are recorded in an audit log,
        together with the IP address used. These records may be reviewed to investigate incidents or misuse.
      </p>
    ),
  },
  {
    id: 'availability',
    heading: 'Availability and changes',
    body: (
      <p>
        The Platform is an academic project and is provided on an &ldquo;as is&rdquo; and &ldquo;as available&rdquo;
        basis. Features may change, and the service may be interrupted for maintenance or development. Detection
        results are decision support only and may contain false positives or miss real attacks.
      </p>
    ),
  },
  {
    id: 'liability',
    heading: 'Disclaimer and limitation of liability',
    body: (
      <p>
        To the extent permitted by law, the project team provides the Platform without warranties of any kind and is
        not liable for indirect or consequential loss, or for loss caused by relying on detection results, demo data
        or security actions taken without human review.
      </p>
    ),
  },
  {
    id: 'termination',
    heading: 'Suspension and termination',
    body: (
      <p>
        Access may be suspended or ended if these terms are breached, if an account or credential appears to be
        compromised, or if an organization&apos;s use of the Platform ends. Audit records may be kept afterwards as
        described in the Privacy Policy.
      </p>
    ),
  },
  {
    id: 'changes',
    heading: 'Changes to these terms',
    body: <p>These terms may be updated. Continuing to use the Platform after an update means you accept the updated terms.</p>,
  },
  {
    id: 'contact',
    heading: 'Contact',
    body: (
      <p>
        Questions about these terms can be sent to your organization&apos;s administrator, or to the SOC CoPilot
        project team at the Department of Computer Engineering, Sanjivani College of Engineering, Kopargaon,
        Maharashtra, India.
      </p>
    ),
  },
];

export default function TermsOfServicePage() {
  return (
    <LegalLayout
      title="Terms of Service"
      intro="These terms set the rules for using SOC CoPilot, for both platform users and organizations that connect their websites."
      sections={SECTIONS}
    />
  );
}
