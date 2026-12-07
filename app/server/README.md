# SOC CoPilot Server — Backend (`soc-server`)

Adaptive AI-Powered Security Operations Platform with Trust-Based Threat Detection, Automated Response, Honeypot Deception, and Analyst Feedback Loop.

---

## 1. Prerequisites

- **Node.js:** 18.x or 20.x+
- **PostgreSQL:** 14+ running locally (or Supabase / Neon connection)
- **Python (Optional for ML Service):** Python 3.9+ with `scikit-learn`, `pandas`, `numpy`

---

## 2. Setup & Environment Configuration

### A. Clone & Install Dependencies
```bash
cd soc-server
npm install
```

### B. Configure `.env`
```bash
cp .env.example .env
```

Edit `.env` and fill in the required environment variables:
| Variable | Description |
| :--- | :--- |
| `DATABASE_URL` | PostgreSQL connection string (`postgresql://user:pass@localhost:5432/soc_copilot`) |
| `JWT_SECRET` | 64+ char random hexadecimal string |
| `PORT` | API server port (default: `3001`) |
| `CLIENT_ORIGIN` | Allowed CORS frontend origin (default: `http://localhost:5173`) |
| `SMTP_USER` | Gmail address for sending verification OTP emails |
| `SMTP_PASSWORD` | Gmail App Password (16 characters) |

**Generate a secure JWT secret:**
```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

---

## 3. Database Setup & Migrations

### A. Create Database
```sql
-- In psql or pgAdmin:
CREATE DATABASE soc_copilot;
```

### B. Run Schema Migrations
```bash
npm run migrate
```
Creates and verifies all core platform tables:
- `clients` — Client tenant organizations
- `users` — Role-based platform user accounts (`SUPER_ADMIN`, `ADMIN`, `ANALYST`)
- `websites` — Registered protected web applications & HMAC credentials
- `security_events` — Raw security telemetry event store
- `incidents` — Correlated security incident cases and investigation notes
- `analyst_flags` — Analyst escalation requests
- `blocked_entities` — Active containment policies (IP/user blocks)
- `otp_verifications` — Purpose-aware hashed OTP verification codes
- `refresh_tokens` — JWT refresh token store
- `audit_logs` — System-wide management & security audit trail

### C. Seed Development Accounts
```bash
npm run seed
```
Creates default test accounts:
| Role | Email | Password |
| :--- | :--- | :--- |
| `SUPER_ADMIN` | `superadmin@example.com` | `SuperAdmin@Dev2025!` |
| `ADMIN` | `admin@example.com` | `Admin@Dev2025!` |
| `ANALYST` | `analyst@example.com` | `Analyst@Dev2025!` |

> ⚠️ **Notice:** These credentials are for local development only.

---

## 4. Running the Server

```bash
# Development mode (with auto-restart)
npm run dev

# Production mode
npm start
```
Server starts on: **`http://localhost:3001`**

---

## 5. Key API Endpoints

### Authentication (`/api/auth/*`)
- `POST /api/auth/login` — Verify credentials & dispatch purpose-aware OTP
- `POST /api/auth/verify-otp` — Verify OTP & issue signed JWT access token
- `POST /api/auth/resend-otp` — Resend OTP with cooldown enforcement
- `POST /api/auth/forgot-password` — Generate password reset OTP
- `POST /api/auth/reset-password` — Apply new password

### Security Operations (`/api/security/*`) *(Requires Client Admin or Analyst JWT)*
- `GET /api/security/events` — Paginated security telemetry events
- `GET /api/security/alerts` — Correlated threat detection bursts
- `GET /api/security/incidents` — Incident cases list with status & severity filters
- `GET /api/security/incidents/:id` — Incident case workbench with chronological timeline & evidence
- `PATCH /api/security/incidents/:id` — Update case status, resolution notes & admin decisions
- `GET /api/security/analyst-flags` — Analyst escalation review queue
- `POST /api/security/analyst-flags` — Submit new analyst escalation flag
- `GET /api/security/behaviour` — Entity behavioural anomaly profiles
- `GET /api/security/trust-scores` — Dynamic trust score evaluations & positive/negative factors
- `GET /api/security/blocked-entities` — List active IP and user blocks
- `POST /api/security/block-entity` — Enforce IP/user block (*Client Admin only*)

### Platform Administration (`/api/super-admin/*`) *(Requires Super Admin JWT)*
- `GET /api/super-admin/dashboard/stats` — Platform KPI overview
- `GET /api/super-admin/clients` & `POST /api/super-admin/clients` — Client tenant management
- `GET /api/super-admin/websites` & `POST /api/super-admin/websites` — Protected website registration & credential provisioning
- `POST /api/super-admin/websites/:id/regenerate-credentials` — Rotate HMAC credentials
- `GET /api/super-admin/users` & `POST /api/super-admin/users` — User account management
- `GET /api/super-admin/audit-logs` — Platform audit logs

### Ingestion Pipeline (`/api/ingestion/*`)
- `POST /api/ingestion/events` — Ingest telemetry events from registered web applications using HMAC-SHA256 verification and anti-replay timestamps ($\pm 5$ min tolerance).
