# SOC CoPilot — Frontend (`soc-client`)

Adaptive AI-Powered Security Operations Platform with Trust-Based Threat Detection, Automated Response, Honeypot Deception, and Analyst Feedback Loop.

---

## 1. Overview

`soc-client` is a high-performance Single Page Application (SPA) built with React 19 and Vite. It serves as the primary visual interface for security operations, tenant administration, and platform management.

The frontend supports two distinct portals:
1. **Client Security Operations Portal** (`/client/login` or `/login`):
   - **`ADMIN`** (Client Administrator): Oversees organizational security posture, reviews analyst findings, executes mitigation actions, and manages team access.
   - **`ANALYST`** (SOC Analyst): Triages incoming security telemetry, investigates detection alerts, inspects AI behaviour & Trust Scores, and submits escalation flags.
2. **Super Admin Command Center** (`/super-admin/login`):
   - **`SUPER_ADMIN`** (Platform Owner): Manages client organizations, provisions monitored websites, generates and rotates HMAC API/Secret credentials, and inspects global system health.

---

## 2. Key Modules & Route Map

### A. Client Organization Portal (Admin & Analyst)
| Route | View | Description |
| :--- | :--- | :--- |
| `/login` / `/client/login` | Login Portal | Dual-role authentication with OTP verification |
| `/dashboard` | Command Center | High-level security KPIs, active alerts, and entity posture |
| `/security/events` | Live Events | Ingested security telemetry feed with event detail drawer |
| `/security/applications` | Protected Apps | Monitored websites and connection telemetry status |
| `/security/alerts` | Threat Alerts | Correlated, burst-deduplicated rule detections |
| `/security/incidents` | Incident Cases | Incident cases overview and lifecycle management |
| `/security/incidents/:id` | Incident Workbench | Detailed case investigation timeline, notes & admin mitigation |
| `/security/analyst-flags` | Analyst Flags | Queue of analyst review and escalation requests |
| `/security/behaviour` | Behaviour Analysis | Entity anomaly profiles and baseline failure rates |
| `/security/trust-scores` | Trust Scores | Dynamic entity trust scoring with positive/negative factors |
| `/security/blocked-entities` | Blocked Entities | Active IP and user containment policies |

### B. Super Admin Portal (Platform Owner)
| Route | View | Description |
| :--- | :--- | :--- |
| `/super-admin/login` | Dedicated Login | Super Admin login with purpose-aware email OTP |
| `/super-admin/dashboard` | Platform KPI Hub | System-wide statistics, tenant counts, and server health |
| `/super-admin/clients` | Organizations | Tenant directory and client organization provisioning |
| `/super-admin/websites` | Monitored Websites | Monitored web apps directory & HMAC credential management |
| `/super-admin/users` | Platform Users | User management (`ADMIN`, `ANALYST`, `SUPER_ADMIN`) |
| `/super-admin/platform-settings` | System Settings | Platform policies, session timeout, and security rules |
| `/super-admin/audit-logs` | Platform Audit Log | System-wide management and security audit trail |

---

## 3. Getting Started

### Prerequisites
- Node.js 18.x or higher
- npm 9.x or higher
- SOC Backend running on `http://localhost:3001`

### Installation & Execution
```bash
# 1. Install dependencies
npm install

# 2. Environment Configuration (Optional - Vite proxies /api to http://localhost:3001 by default)
cp .env.example .env

# 3. Start development server
npm run dev
```

The application will be available at:
👉 **http://localhost:5173**

---

## 4. Technology Stack

- **Runtime & Bundler:** Vite
- **UI Framework:** React 19 (JavaScript / JSX)
- **Routing:** React Router DOM (v7) with nested role-protected route guards
- **Iconography:** Lucide React
- **Design System:** Custom Dark Cybersecurity Command Center Theme (Vanilla CSS, custom tokens, and Canvas HUD background animations)
