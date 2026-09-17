'use strict';
/**
 * emailService.js
 * Sends OTP verification emails via Brevo SMTP using Nodemailer.
 * All credentials come from environment variables — never hard-coded.
 *
 * Exports:
 *   sendOtpEmail({ to, userName, otp, role, purpose })
 *   verifySmtpConnection()
 *
 * Internal template builders:
 *   buildLoginOtpEmail(userName, otp, role)
 *   buildPasswordResetOtpEmail(userName, otp, role)
 */

const path       = require('path');
const nodemailer = require('nodemailer');

// ---------------------------------------------------------------------------
// SMTP transporter (lazy singleton)
// ---------------------------------------------------------------------------
let transporter = null;

function getTransporter() {
  if (transporter) return transporter;

  transporter = nodemailer.createTransport({
    host:   process.env.SMTP_HOST || 'smtp-relay.brevo.com',
    port:   parseInt(process.env.SMTP_PORT || '587', 10),
    secure: false,                // STARTTLS on port 587
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASSWORD,
    },
    tls: {
      rejectUnauthorized: process.env.NODE_ENV === 'production',
    },
  });

  return transporter;
}

// ---------------------------------------------------------------------------
// HTML-escape helper — prevent XSS via dynamic userName / role values
// ---------------------------------------------------------------------------
function escHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

// ---------------------------------------------------------------------------
// OTP digit boxes — four separated table cells, plain HTML text (not an image)
// ---------------------------------------------------------------------------
function buildOtpBoxesHtml(otp) {
  const digits = String(otp).padStart(4, '0').slice(0, 4).split('');
  const cellStyle = [
    'width:56px',
    'height:64px',
    'text-align:center',
    'vertical-align:middle',
    'font-size:36px',
    'font-weight:900',
    'color:#00ff88',
    'background:#050f09',
    'border:2px solid #00cc66',
    'border-radius:10px',
    "font-family:'Courier New',Courier,monospace",
    'letter-spacing:0',
    'padding:0 8px',
  ].join(';');

  const cells = digits
    .map((d) => `<td style="${cellStyle}">${escHtml(d)}</td>`)
    .join('<td style="width:10px;"></td>');

  return `
  <table cellpadding="0" cellspacing="0" border="0" align="center"
         style="margin:0 auto;">
    <tr>${cells}</tr>
  </table>`;
}

// ---------------------------------------------------------------------------
// Shared header — logo (CID embedded) + wordmark + tagline pill
// ---------------------------------------------------------------------------
function buildHeaderHtml() {
  return `
  <!-- HEADER -->
  <tr>
    <td align="center" style="
        padding:28px 32px 20px;
        background:linear-gradient(180deg,#040d08 0%,#030b07 100%);
        border-bottom:1px solid rgba(0,204,102,0.15);
      ">

      <!-- CID-embedded logo; falls back gracefully when image is blocked -->
      <img src="cid:soc-copilot-logo"
           alt="SOC CoPilot"
           width="80"
           height="80"
           style="display:block;margin:0 auto 12px;border-radius:12px;border:0;"
      />

      <p style="
          margin:0 0 2px;
          font-size:22px;
          font-weight:800;
          color:#f0faf5;
          letter-spacing:-0.02em;
          font-family:'Segoe UI',Arial,sans-serif;
        ">SOC CoPilot</p>

      <p style="
          margin:0 0 12px;
          font-size:10px;
          letter-spacing:0.2em;
          font-weight:600;
          color:#2a5a3a;
          text-transform:uppercase;
          font-family:'Segoe UI',Arial,sans-serif;
        ">SECURITY OPERATIONS PLATFORM</p>

      <p style="
          margin:0;
          font-size:9px;
          letter-spacing:0.22em;
          color:#1a4028;
          font-weight:700;
          font-family:'Segoe UI',Arial,sans-serif;
        ">DETECT &nbsp;&#8226;&nbsp; ANALYZE &nbsp;&#8226;&nbsp; RESPOND</p>

    </td>
  </tr>`;
}

// ---------------------------------------------------------------------------
// Shared security notice
// ---------------------------------------------------------------------------
function buildSecurityNoticeHtml(purpose) {
  const headline = purpose === 'PASSWORD_RESET'
    ? 'Didn&#x27;t request a password reset?'
    : 'Didn&#x27;t request this code?';
  const detail = purpose === 'PASSWORD_RESET'
    ? 'If you did not request this password reset, you can safely ignore this email. Your account remains protected.'
    : 'You can safely ignore this email. Your account remains protected.';

  return `
  <!-- Security Notice -->
  <table width="100%" cellpadding="0" cellspacing="0" style="
      background:#030d07;
      border:1px solid rgba(0,204,102,0.12);
      border-radius:10px;
      margin-bottom:20px;
    ">
    <tr>
      <td style="padding:14px 16px 12px;">
        <p style="
            margin:0 0 6px;
            font-size:12px;
            font-weight:700;
            color:#00cc66;
            font-family:'Segoe UI',Arial,sans-serif;
            letter-spacing:0.02em;
          ">${headline}</p>
        <p style="
            margin:0 0 8px;
            font-size:12px;
            color:#4a6a52;
            line-height:1.65;
            font-family:'Segoe UI',Arial,sans-serif;
          ">${detail}</p>
        <p style="
            margin:0;
            font-size:11px;
            color:#2a4030;
            line-height:1.6;
            font-family:'Segoe UI',Arial,sans-serif;
          ">&#128274; SOC CoPilot will <strong style="color:#4a6a52;">never</strong> ask you to share your verification code or password.</p>
      </td>
    </tr>
  </table>`;
}

// ---------------------------------------------------------------------------
// Shared branding strip
// ---------------------------------------------------------------------------
function buildBrandingStripHtml() {
  const pill = (label) => `<span style="
      display:inline-block;
      padding:4px 10px;
      margin:3px;
      font-size:9px;
      font-weight:700;
      letter-spacing:0.15em;
      color:#2a5a3a;
      background:#030e08;
      border:1px solid rgba(0,153,77,0.2);
      border-radius:4px;
      font-family:'Segoe UI',Arial,sans-serif;
    ">${label}</span>`;

  return `
  <!-- Branding Strip -->
  <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
    <tr>
      <td align="center" style="padding:0 4px;">
        ${pill('THREAT INTELLIGENCE')}${pill('AUTOMATION')}${pill('RESILIENCE')}${pill('TRUST')}
      </td>
    </tr>
  </table>`;
}

// ---------------------------------------------------------------------------
// Shared footer
// ---------------------------------------------------------------------------
function buildFooterHtml() {
  return `
  <!-- FOOTER -->
  <tr>
    <td style="
        padding:18px 32px 20px;
        background:#020b06;
        border-top:1px solid rgba(0,204,102,0.08);
        text-align:center;
      ">
      <p style="
          margin:0 0 4px;
          font-size:13px;
          font-weight:700;
          color:#1a4029;
          font-family:'Segoe UI',Arial,sans-serif;
        ">SOC CoPilot</p>
      <p style="
          margin:0 0 2px;
          font-size:10px;
          color:#153020;
          line-height:1.5;
          font-family:'Segoe UI',Arial,sans-serif;
        ">Adaptive AI-Powered<br>Security Operations Platform</p>
      <p style="
          margin:0 0 10px;
          font-size:10px;
          color:#102815;
          font-style:italic;
          font-family:'Segoe UI',Arial,sans-serif;
        ">Turning security data into smarter decisions.</p>
      <p style="
          margin:0 0 10px;
          font-size:9px;
          letter-spacing:0.18em;
          font-weight:700;
          color:#153020;
          font-family:'Segoe UI',Arial,sans-serif;
        ">DETECT &nbsp;&#8226;&nbsp; ANALYZE &nbsp;&#8226;&nbsp; RESPOND</p>
      <p style="
          margin:0 0 5px;
          font-size:10px;
          color:#102015;
          font-family:'Segoe UI',Arial,sans-serif;
        ">&copy; 2026 SOC CoPilot. All rights reserved.</p>
      <p style="
          margin:0;
          font-size:10px;
          color:#102015;
          font-family:'Segoe UI',Arial,sans-serif;
        ">This is an automated security email. Please do not reply.</p>
    </td>
  </tr>`;
}

// ---------------------------------------------------------------------------
// Outer dark wrapper card
// ---------------------------------------------------------------------------
function wrapCard(innerRows) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <meta http-equiv="X-UA-Compatible" content="IE=edge"/>
  <title>SOC CoPilot &#8212; Verification Code</title>
</head>
<body style="margin:0;padding:0;background:#010705;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;">
  <table width="100%" cellpadding="0" cellspacing="0" border="0"
         style="background:#010705;padding:36px 16px;">
    <tr>
      <td align="center" valign="top">
        <table width="560" cellpadding="0" cellspacing="0" border="0"
               style="
                 max-width:560px;
                 width:100%;
                 background:#020d08;
                 border:1px solid rgba(0,204,102,0.2);
                 border-radius:16px;
                 overflow:hidden;
               ">
          ${innerRows}
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`.trim();
}

// ---------------------------------------------------------------------------
// LOGIN OTP Email
// ---------------------------------------------------------------------------
/**
 * Build the premium LOGIN OTP email HTML.
 * @param {string} userName
 * @param {string} otp         Plain 4-digit OTP
 * @param {string} role        SUPER_ADMIN | ADMIN | ANALYST
 * @returns {string}
 */
function buildLoginOtpEmail(userName, otp, role) {
  const safeUserName = escHtml(userName || 'User');
  const safeRole     = escHtml(role     || 'USER');
  const otpBoxes     = buildOtpBoxesHtml(otp);

  const innerRows = `
    ${buildHeaderHtml()}

    <!-- BODY -->
    <tr>
      <td style="padding:28px 32px 20px;">

        <!-- Purpose badge -->
        <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
          <tr>
            <td>
              <span style="
                  display:inline-block;
                  padding:5px 14px;
                  background:rgba(0,204,102,0.08);
                  border:1px solid rgba(0,204,102,0.25);
                  border-radius:20px;
                  font-size:10px;
                  font-weight:700;
                  letter-spacing:0.14em;
                  color:#00cc66;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">&#128274; Sign-In Verification</span>
            </td>
          </tr>
        </table>

        <h1 style="
            margin:0 0 6px;
            font-size:24px;
            font-weight:800;
            color:#e8f8f0;
            letter-spacing:-0.02em;
            line-height:1.2;
            font-family:'Segoe UI',Arial,sans-serif;
          ">Verify Your Sign-In</h1>

        <p style="
            margin:0 0 20px;
            font-size:13px;
            color:#3a6048;
            font-family:'Segoe UI',Arial,sans-serif;
            letter-spacing:0.01em;
          ">A quick step to keep your account secure</p>

        <p style="
            margin:0 0 6px;
            font-size:14px;
            color:#7aaa8a;
            font-family:'Segoe UI',Arial,sans-serif;
          ">Hello, <strong style="color:#c0e8d0;">${safeUserName}</strong></p>

        <p style="
            margin:0 0 24px;
            font-size:14px;
            color:#5a7a62;
            line-height:1.65;
            font-family:'Segoe UI',Arial,sans-serif;
          ">We received a sign-in request for your SOC CoPilot account.<br>
          To continue, please use the verification code below.</p>

        <!-- OTP Container -->
        <table width="100%" cellpadding="0" cellspacing="0" style="
            background:#040f09;
            border:1px solid rgba(0,204,102,0.3);
            border-radius:14px;
            margin-bottom:20px;
          ">
          <tr>
            <td align="center" style="padding:12px 16px 6px;">
              <p style="
                  margin:0;
                  font-size:10px;
                  letter-spacing:0.2em;
                  font-weight:700;
                  color:#1a5030;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">VERIFICATION CODE</p>
            </td>
          </tr>
          <tr>
            <td align="center" style="padding:12px 16px 8px;">
              ${otpBoxes}
            </td>
          </tr>
          <tr>
            <td align="center" style="padding:6px 16px 16px;">
              <p style="
                  margin:0 0 6px;
                  font-size:11px;
                  color:#1a4028;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">Your verification code is <strong style="color:#2a6040;">${escHtml(otp)}</strong></p>
              <p style="
                  margin:0;
                  font-size:11px;
                  color:#1a4028;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">&#8987; This code expires in <strong style="color:#2a6040;">5 minutes</strong></p>
            </td>
          </tr>
        </table>

        <!-- Account info table -->
        <table width="100%" cellpadding="0" cellspacing="0" style="
            background:#030c07;
            border:1px solid rgba(0,153,77,0.15);
            border-radius:10px;
            margin-bottom:20px;
          ">
          <tr>
            <td style="padding:14px 16px 8px;">
              <p style="
                  margin:0 0 2px;
                  font-size:9px;
                  letter-spacing:0.16em;
                  font-weight:700;
                  color:#1a4028;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">ACCOUNT ROLE</p>
              <p style="
                  margin:0;
                  font-size:13px;
                  font-weight:700;
                  color:#4aaa6a;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">${safeRole}</p>
            </td>
          </tr>
          <tr>
            <td style="padding:8px 16px 8px;border-top:1px solid rgba(0,153,77,0.08);">
              <p style="
                  margin:0 0 2px;
                  font-size:9px;
                  letter-spacing:0.16em;
                  font-weight:700;
                  color:#1a4028;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">AUTHENTICATION TYPE</p>
              <p style="
                  margin:0;
                  font-size:13px;
                  font-weight:700;
                  color:#4aaa6a;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">Sign-in Verification</p>
            </td>
          </tr>
          <tr>
            <td style="padding:8px 16px 14px;border-top:1px solid rgba(0,153,77,0.08);">
              <p style="
                  margin:0 0 2px;
                  font-size:9px;
                  letter-spacing:0.16em;
                  font-weight:700;
                  color:#1a4028;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">SECURITY LAYER</p>
              <p style="
                  margin:0;
                  font-size:13px;
                  font-weight:700;
                  color:#4aaa6a;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">Multi-Factor Authentication</p>
            </td>
          </tr>
        </table>

        ${buildSecurityNoticeHtml('LOGIN')}
        ${buildBrandingStripHtml()}

      </td>
    </tr>

    ${buildFooterHtml()}
  `;

  return wrapCard(innerRows);
}

// ---------------------------------------------------------------------------
// PASSWORD_RESET OTP Email
// ---------------------------------------------------------------------------
/**
 * Build the premium PASSWORD_RESET OTP email HTML.
 * @param {string} userName
 * @param {string} otp         Plain 4-digit OTP
 * @param {string} role        SUPER_ADMIN | ADMIN | ANALYST
 * @returns {string}
 */
function buildPasswordResetOtpEmail(userName, otp, role) {
  const safeUserName = escHtml(userName || 'User');
  const safeRole     = escHtml(role     || 'USER');
  const otpBoxes     = buildOtpBoxesHtml(otp);

  const innerRows = `
    ${buildHeaderHtml()}

    <!-- BODY -->
    <tr>
      <td style="padding:28px 32px 20px;">

        <!-- Purpose badge — amber to visually distinguish from LOGIN green -->
        <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
          <tr>
            <td>
              <span style="
                  display:inline-block;
                  padding:5px 14px;
                  background:rgba(255,179,0,0.06);
                  border:1px solid rgba(255,179,0,0.25);
                  border-radius:20px;
                  font-size:10px;
                  font-weight:700;
                  letter-spacing:0.14em;
                  color:#cc8800;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">&#128273; Password Reset Verification</span>
            </td>
          </tr>
        </table>

        <h1 style="
            margin:0 0 6px;
            font-size:24px;
            font-weight:800;
            color:#e8f8f0;
            letter-spacing:-0.02em;
            line-height:1.2;
            font-family:'Segoe UI',Arial,sans-serif;
          ">Verify Password Reset</h1>

        <p style="
            margin:0 0 20px;
            font-size:13px;
            color:#3a6048;
            font-family:'Segoe UI',Arial,sans-serif;
            letter-spacing:0.01em;
          ">Use this code to securely reset your SOC CoPilot password.</p>

        <p style="
            margin:0 0 6px;
            font-size:14px;
            color:#7aaa8a;
            font-family:'Segoe UI',Arial,sans-serif;
          ">Hello, <strong style="color:#c0e8d0;">${safeUserName}</strong></p>

        <p style="
            margin:0 0 24px;
            font-size:14px;
            color:#5a7a62;
            line-height:1.65;
            font-family:'Segoe UI',Arial,sans-serif;
          ">We received a request to reset the password for your SOC CoPilot account.<br>
          Use the verification code below to continue.</p>

        <!-- OTP Container — amber border for password-reset distinction -->
        <table width="100%" cellpadding="0" cellspacing="0" style="
            background:#040f09;
            border:1px solid rgba(255,179,0,0.28);
            border-radius:14px;
            margin-bottom:20px;
          ">
          <tr>
            <td align="center" style="padding:12px 16px 6px;">
              <p style="
                  margin:0;
                  font-size:10px;
                  letter-spacing:0.2em;
                  font-weight:700;
                  color:#664400;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">PASSWORD RESET CODE</p>
            </td>
          </tr>
          <tr>
            <td align="center" style="padding:12px 16px 8px;">
              ${otpBoxes}
            </td>
          </tr>
          <tr>
            <td align="center" style="padding:6px 16px 16px;">
              <p style="
                  margin:0 0 6px;
                  font-size:11px;
                  color:#1a4028;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">Your reset code is <strong style="color:#2a6040;">${escHtml(otp)}</strong></p>
              <p style="
                  margin:0;
                  font-size:11px;
                  color:#1a4028;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">&#8987; This code expires in <strong style="color:#2a6040;">5 minutes</strong></p>
            </td>
          </tr>
        </table>

        <!-- Account info table -->
        <table width="100%" cellpadding="0" cellspacing="0" style="
            background:#030c07;
            border:1px solid rgba(0,153,77,0.15);
            border-radius:10px;
            margin-bottom:20px;
          ">
          <tr>
            <td style="padding:14px 16px 8px;">
              <p style="
                  margin:0 0 2px;
                  font-size:9px;
                  letter-spacing:0.16em;
                  font-weight:700;
                  color:#1a4028;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">ACCOUNT ROLE</p>
              <p style="
                  margin:0;
                  font-size:13px;
                  font-weight:700;
                  color:#4aaa6a;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">${safeRole}</p>
            </td>
          </tr>
          <tr>
            <td style="padding:8px 16px 14px;border-top:1px solid rgba(0,153,77,0.08);">
              <p style="
                  margin:0 0 2px;
                  font-size:9px;
                  letter-spacing:0.16em;
                  font-weight:700;
                  color:#1a4028;
                  text-transform:uppercase;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">ACTION TYPE</p>
              <p style="
                  margin:0;
                  font-size:13px;
                  font-weight:700;
                  color:#4aaa6a;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">Password Reset Verification</p>
            </td>
          </tr>
        </table>

        <!-- Reset-specific caution notice -->
        <table width="100%" cellpadding="0" cellspacing="0" style="
            background:#080600;
            border:1px solid rgba(204,136,0,0.18);
            border-radius:10px;
            margin-bottom:20px;
          ">
          <tr>
            <td style="padding:12px 16px;">
              <p style="
                  margin:0;
                  font-size:12px;
                  color:#664400;
                  line-height:1.65;
                  font-family:'Segoe UI',Arial,sans-serif;
                ">&#9888; The actual password reset is completed through the
                <strong style="color:#886600;">SOC CoPilot application</strong>.
                Do not share this code with anyone.</p>
            </td>
          </tr>
        </table>

        ${buildSecurityNoticeHtml('PASSWORD_RESET')}
        ${buildBrandingStripHtml()}

      </td>
    </tr>

    ${buildFooterHtml()}
  `;

  return wrapCard(innerRows);
}

// ---------------------------------------------------------------------------
// Plain-text fallbacks
// ---------------------------------------------------------------------------
function buildLoginOtpText(userName, otp, role) {
  return [
    'SOC CoPilot -- SECURITY OPERATIONS PLATFORM',
    '=============================================',
    '',
    'VERIFY YOUR SIGN-IN',
    '',
    `Hello, ${userName || 'User'},`,
    '',
    'We received a sign-in request for your SOC CoPilot account.',
    'To continue, please use the verification code below.',
    '',
    `  Verification Code : ${otp}`,
    '',
    'This code expires in 5 minutes.',
    '',
    `  Account Role    : ${role || 'USER'}`,
    '  Auth Type       : Sign-in Verification',
    '  Security Layer  : Multi-Factor Authentication',
    '',
    '---------------------------------------------',
    "Didn't request this code?",
    'You can safely ignore this email. Your account remains protected.',
    'SOC CoPilot will never ask you to share your verification code or password.',
    '---------------------------------------------',
    '',
    'SOC CoPilot -- Adaptive AI-Powered Security Operations Platform',
    'Turning security data into smarter decisions.',
    '',
    '(c) 2026 SOC CoPilot. All rights reserved.',
    'This is an automated security email. Please do not reply.',
  ].join('\n');
}

function buildPasswordResetOtpText(userName, otp, role) {
  return [
    'SOC CoPilot -- SECURITY OPERATIONS PLATFORM',
    '=============================================',
    '',
    'VERIFY PASSWORD RESET',
    '',
    `Hello, ${userName || 'User'},`,
    '',
    'We received a request to reset the password for your SOC CoPilot account.',
    'Use the verification code below to continue.',
    '',
    `  Password Reset Code : ${otp}`,
    '',
    'This code expires in 5 minutes.',
    '',
    `  Account Role : ${role || 'USER'}`,
    '  Action Type  : Password Reset Verification',
    '',
    '---------------------------------------------',
    "Didn't request a password reset?",
    'If you did not request this password reset, you can safely ignore this email.',
    'For security, never share your verification code or password with anyone.',
    'The actual reset happens through the SOC CoPilot application.',
    '---------------------------------------------',
    '',
    'SOC CoPilot -- Adaptive AI-Powered Security Operations Platform',
    'Turning security data into smarter decisions.',
    '',
    '(c) 2026 SOC CoPilot. All rights reserved.',
    'This is an automated security email. Please do not reply.',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// CID logo attachment — embedded inline, no external URL, no filesystem path
// ---------------------------------------------------------------------------
function getLogoAttachment() {
  return {
    filename: 'soc-copilot-logo.png',
    path:     path.join(__dirname, '../assets/soc-copilot-logo.png'),
    cid:      'soc-copilot-logo',   // referenced as src="cid:soc-copilot-logo"
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
/**
 * Send an OTP verification email.
 *
 * Accepts EITHER the legacy positional signature (backwards-compatible):
 *   sendOtpEmail(toEmail, otp, userName, purpose)
 *
 * OR the preferred object signature:
 *   sendOtpEmail({ to, userName, otp, role, purpose })
 */
async function sendOtpEmail(toOrOptions, otp, userName = '', purpose = 'LOGIN') {
  // Normalise: support both call styles
  let to, role;
  if (toOrOptions && typeof toOrOptions === 'object') {
    ({ to, otp, userName = '', role = '', purpose = 'LOGIN' } = toOrOptions);
  } else {
    to   = toOrOptions;
    role = '';
  }

  const transport = getTransporter();

  let subject, htmlBody, textBody;

  if (purpose === 'PASSWORD_RESET') {
    subject  = '\uD83D\uDD11 Your SOC CoPilot Password Reset Code';
    htmlBody = buildPasswordResetOtpEmail(userName, otp, role);
    textBody = buildPasswordResetOtpText(userName, otp, role);
  } else {
    // Default: LOGIN
    subject  = '\uD83D\uDD10 Your SOC CoPilot Verification Code';
    htmlBody = buildLoginOtpEmail(userName, otp, role);
    textBody = buildLoginOtpText(userName, otp, role);
  }

  const mailOptions = {
    from:        process.env.SMTP_FROM || `"SOC CoPilot" <${process.env.SMTP_USER}>`,
    to,
    subject,
    text:        textBody,
    html:        htmlBody,
    attachments: [getLogoAttachment()],
  };

  try {
    const info = await transport.sendMail(mailOptions);
    // Log purpose + recipient only — never log the OTP or credentials
    console.log('[Email] OTP email sent | Purpose:', purpose, '| To:', to, '| MessageId:', info.messageId);
    return { success: true, messageId: info.messageId };
  } catch (err) {
    console.error('[Email] Failed to send OTP email | Purpose:', purpose, '| To:', to, '| Error:', err.message);
    throw new Error('Failed to send verification email. Please try again.');
  }
}

/**
 * Verify the SMTP connection — useful for startup health check.
 */
async function verifySmtpConnection() {
  try {
    await getTransporter().verify();
    console.log('[Email] SMTP connection verified.');
    return true;
  } catch (err) {
    console.warn('[Email] SMTP connection could not be verified:', err.message);
    return false;
  }
}

module.exports = { sendOtpEmail, verifySmtpConnection };
