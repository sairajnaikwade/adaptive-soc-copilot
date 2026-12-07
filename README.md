# SOC CoPilot

**AI-Powered Security Operations Platform for Web-Application Telemetry, Behavioural Anomaly Detection, Explainable Risk Assessment, and Policy-Governed Response**

![Node.js](https://img.shields.io/badge/Node.js-Express%204-339933?logo=nodedotjs&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Vite](https://img.shields.io/badge/Vite-8-646CFF?logo=vite&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15%2B-4169E1?logo=postgresql&logoColor=white)
![Python](https://img.shields.io/badge/Python-scikit--learn%20%7C%20SHAP-3776AB?logo=python&logoColor=white)

SOC CoPilot centralizes security telemetry from registered web applications, detects suspicious authentication and behavioural patterns using rule-based and machine-learning analysis, surfaces feature-level explanations, and supports policy-governed containment, cyber deception (honeypot diversion), and analyst investigation workflows.

---

## Overview

Modern web applications emit authentication events, access logs, and administrative actions that frequently require analysts to correlate signals, assess severity, decide on containment, and verify outcomes across disconnected tools. SOC CoPilot unifies this workflow into a multi-tenant platform with strict organization (`client_id`) isolation.

### Intended Users

| Role | Scope | Primary Responsibilities |
|---|---|---|
| **`SUPER_ADMIN`** | Platform-wide (`client_id = NULL`) | Manage tenant organizations, register protected websites, issue/revoke HMAC API credentials, manage users, view global audit logs, and monitor platform health. |
| **`ADMIN`** | Tenant-scoped (`client_id`) | Configure tenant security policies and honeypot settings, review escalated analyst flags, approve or execute containment/blocking actions, and manage tenant response workflows. |
| **`ANALYST`** | Tenant-scoped (`client_id`) | Monitor live telemetry and alerts, investigate incidents, inspect entity trust profiles and AI explanations, escalate flags, add investigation notes, and submit feedback. |

---

## Quick Start

1. **Clone `dev` and install Node dependencies:**
   ```bash
   git clone -b dev https://github.com/sairajnaikwade/adaptive-soc-copilot.git
   cd adaptive-soc-copilot
   npm --prefix app/server install
   npm --prefix app/client install
   ```
2. **Configure `app/server/.env`** from `app/server/.env.example` (set `DATABASE_URL` and `JWT_SECRET` at minimum).
3. **Initialize PostgreSQL** from `app/server`:
   ```bash
   cd app/server
   npm run migrate
   ```
4. **Start backend & frontend** in separate terminals:
   ```bash
   # Terminal 1 (Backend on :3001)
   cd app/server && npm run dev

   # Terminal 2 (Frontend on :5173)
   cd app/client && npm run dev
   ```

See [Installation and Setup](#installation-and-setup) below for Python ML virtual environment setup and optional feature migrations.

---

## Core Capabilities

| Capability | Implementation Details | Status |
|---|---|---|
| **Security Event / Log Collection** | HMAC-SHA256 authenticated ingestion endpoint (`POST /api/ingestion/events`), payload normalization, sensitive metadata stripping, and tenant-scoped deduplication. | Implemented |
| **Authentication Monitoring** | Platform auth with `bcryptjs` password hashing, purpose-aware 4-digit OTP (`LOGIN` / `PASSWORD_RESET`), SMTP delivery, rotating HttpOnly refresh tokens, plus monitored app login/session telemetry. | Implemented |
| **User Activity Monitoring** | Rolling 5-minute behavioural aggregations per `(client_id, website_id, ip_address, user_id)` and entity profile/timeline endpoints. | Implemented |
| **AI-Based Behavioural Analysis** | Node.js-to-Python bridge (`mlService.js` → `isolation_forest.py`) running `scikit-learn` `IsolationForest` (100 trees, `random_state=42`, 2,500ms timeout with fallback). | Implemented |
| **Risk Assessment & Trust Scoring** | Rule + ML hybrid scoring in `threatEngine.js` and `riskAssessmentService.js`, computing severity, threat confidence, risk scores, and entity trust profiles. | Implemented |
| **Explainable AI (SHAP)** | `compute_shap_explanations()` uses `shap.TreeExplainer` (`GENUINE_SHAP`) when the `shap` package is installed, with automatic fallback to `HEURISTIC_FEATURE_ATTRIBUTION`. | Implemented (with heuristic fallback) |
| **Decision & Response Engine** | Critical-incident 60-second acknowledgement worker (`criticalIncidentService.js`), automated/manual account & IP blocking, and signed webhook sync (`erpResponseService.js`). | Implemented |
| **Honeypot Functionality** | Decoy endpoints, honeypot session tracking, diversion/release workflows, activity logging, and simulated hit testing (`honeypotService.js`). | Implemented |
| **Security Operations Dashboard** | React 19 SPA with live SSE telemetry stream (`/api/security/stream`), incident investigation, attack timelines, entity profiles, reports, and Super Admin console. | Implemented |
| **Analyst Feedback** | Analyst flag escalation (`POST /api/security/flags`) and detection feedback submission/listing (`POST` / `GET /api/security/feedback`). | Implemented (feedback persistence; automated model retraining pipeline not yet wired) |

---

## System Architecture

```mermaid
flowchart LR
    ClientApp["Protected Web Apps / ERP"] -->|"HMAC-SHA256 Telemetry\nPOST /api/ingestion/events"| Ingestion["Express Ingestion Router"]
    ReactUI["React 19 + Vite Client\n(app/client)"] <-->|"REST API (/api/*) & SSE Stream\n(Vite Proxy in Dev)"| ExpressAPI["Node.js / Express Backend\n(app/server)"]

    Ingestion --> EventSvc["Security Event Service\n& Threat Engine"]
    EventSvc -->|"5m Feature Query"| Postgres[("PostgreSQL\nMulti-Tenant DB")]
    EventSvc -->|"Spawn (2.5s timeout)"| MLBridge["mlService.js"]
    MLBridge <-->|"stdin / stdout JSON"| PythonML["Python ML Engine\nisolation_forest.py\n(IsolationForest + SHAP)"]

    EventSvc --> RiskDecision["Risk Assessment &\nCritical Incident Worker"]
    RiskDecision --> Postgres
    RiskDecision -->|"Signed Containment Webhook"| ClientApp
    RiskDecision -->|"Live Updates"| SSE["Realtime SSE Service"]
    SSE --> ReactUI

    ExpressAPI <--> Postgres
    ExpressAPI -->|"OTP & Alert Emails"| SMTP["Nodemailer / SMTP"]
```

> **Architecture Note:** Redis is **not** currently integrated in the codebase. Rate limiting (`express-rate-limit`) and SSE connection tracking (`realtimeService.js`) run in-memory within the Node.js process, while persistent state is stored in PostgreSQL.

---

## Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Frontend** | React `^19.2.8`, React Router DOM `^7.18.3`, Lucide React `^1.33.0` | Multi-portal SPA (Client SOC Workspace & Super Admin Console) |
| **Frontend Tooling** | Vite `^8.2.0`, `@vitejs/plugin-react` `^6.0.4`, ESLint `^10.8.0` | Dev server with `/api` proxy, bundling, and static linting |
| **Backend** | Node.js (CommonJS), Express `^4.19.2` | REST API, HMAC ingestion, SSE streaming, response orchestration |
| **Security & Auth** | `helmet`, `cors`, `express-rate-limit`, `jsonwebtoken`, `bcryptjs` | Security headers, origin control, rate limiting, JWT & password/OTP hashing |
| **Email** | `nodemailer` `^6.9.14` | SMTP delivery for login/reset OTPs and incident notifications |
| **Database** | PostgreSQL (`pg` `^8.12.0`) | Multi-tenant relational & JSONB storage (`schema.sql` + migration scripts) |
| **Caching / Queue** | *None currently implemented* | Rate limits and SSE registries are in-memory; critical sweep uses `setInterval` |
| **Machine Learning** | Python 3, `numpy`, `scikit-learn` (`IsolationForest`), `joblib` | Unsupervised behavioural anomaly detection (`src/ml/isolation_forest.py`) |
| **Explainability (XAI)** | `shap` (`TreeExplainer`) + calibrated heuristic fallback | Feature-level anomaly attribution |
| **Testing** | `node --test` (built-in Node test runner), `nodemon` `^3.1.4` | Unit/route tests (`app/server/test/`) and stability checks |

---

## Repository Structure

```text
adaptive-soc-copilot/
├── app/
│   ├── client/                         # React + Vite frontend (soc-client)
│   │   ├── docs/                       # Frontend UI testing documentation
│   │   ├── public/                     # Static public icons
│   │   ├── src/
│   │   │   ├── assets/                 # Images and brand assets
│   │   │   ├── components/             # Shared UI, auth guards, client & super-admin layouts
│   │   │   ├── hooks/                  # Custom hooks (useSortableData)
│   │   │   ├── pages/                  # Login, legal, Client SOC, and Super Admin pages
│   │   │   └── services/               # REST & SSE API clients (authApi, securityApi, superAdminApi)
│   │   ├── .env.example                # Frontend environment template
│   │   ├── eslint.config.js            # ESLint flat config
│   │   ├── package.json                # Frontend scripts & dependencies
│   │   ├── package-lock.json
│   │   └── vite.config.js              # Vite dev server & /api proxy to 127.0.0.1:3001
│   │
│   └── server/                         # Node.js / Express backend + Python ML (soc-server)
│       ├── docs/                       # Backend API testing documentation
│       ├── scripts/                    # devLauncher.js (port guard) & test_ingestion.js
│       ├── src/
│       │   ├── db/                     # pool.js, schema.sql, migrate*.js, seed.js
│       │   ├── middleware/             # JWT auth, role checks, domain rate limiters
│       │   ├── ml/                     # isolation_forest.py (Isolation Forest + SHAP)
│       │   ├── routes/                 # auth.js, ingestion.js, security.js, super-admin.js
│       │   ├── services/               # Threat engine, ML bridge, OTP, email, honeypot, ERP sync, SSE
│       │   ├── tests/                  # stability.test.js
│       │   ├── utils/                  # portGuard.js
│       │   └── app.js                  # Express entrypoint & startup probes
│       ├── test/                       # Node test suites (auth, OTP, honeypot, HMAC, policies)
│       ├── .env.example                # Backend environment template
│       ├── nodemon.json                # Nodemon watch config
│       ├── package.json                # Backend scripts & dependencies
│       └── package-lock.json
│
├── docs/                               # Repository-level documentation directory
├── README.md                           # Project documentation (this file)
└── .gitignore                          # Root ignore rules (.env, node_modules, dist, Python/ML, logs)
```

---

## Installation and Setup

### Prerequisites

- **Node.js** `^20.19.0` or `>=22.12.0` (required by Vite `8.2.2` in `app/client`; also includes built-in `node --test` and `fetch`) and **npm**
- **PostgreSQL** 15+ with `pgcrypto` extension support (`CREATE EXTENSION IF NOT EXISTS "pgcrypto"`)
- **Python** 3.9+ (for `app/server/src/ml/isolation_forest.py`; `mlService.js` invokes `python` on Windows, `python3` on POSIX, or `PYTHON_PATH` if set)
- **Git**

### 1. Clone the Repository

```bash
git clone -b dev https://github.com/sairajnaikwade/adaptive-soc-copilot.git
cd adaptive-soc-copilot
```

### 2. Backend Dependencies (`app/server`)

```bash
cd app/server
npm install
```

### 3. Frontend Dependencies (`app/client`)

```bash
cd ../client
npm install
```

### 4. Python Virtual Environment & ML Dependencies

> **Note:** `app/server/` does not currently include a `requirements.txt` file. Based on imports inspected in `app/server/src/ml/isolation_forest.py`, install the required ML packages into a virtual environment inside `app/server`:

```bash
cd ../server
python -m venv .venv
```

Activate the virtual environment:

- **Windows (PowerShell):** `.\.venv\Scripts\Activate.ps1`
- **macOS / Linux:** `source .venv/bin/activate`

Install the inspected Python dependencies:

```bash
pip install numpy scikit-learn joblib shap
```

*(If `shap` is omitted or fails to build on a given platform, `isolation_forest.py` automatically falls back to `HEURISTIC_FEATURE_ATTRIBUTION`.)*

### 5. PostgreSQL Setup & Schema Initialization

Create a PostgreSQL database (for example, `soc_copilot`), configure `app/server/.env`, and run the base schema migration from `app/server/`:

- **Windows (PowerShell):**
  ```powershell
  cd app\server
  Copy-Item .env.example .env
  # Edit .env with your PostgreSQL DATABASE_URL, JWT_SECRET, and SMTP settings
  npm run migrate
  ```
- **macOS / Linux:**
  ```bash
  cd app/server
  cp .env.example .env
  # Edit .env with your PostgreSQL DATABASE_URL, JWT_SECRET, and SMTP settings
  npm run migrate
  ```

`npm run migrate` executes `src/db/schema.sql`, applies idempotent `users` / `otp_verifications` updates, and creates the bootstrap `SUPER_ADMIN` user if `SUPER_ADMIN_EMAIL` and `SUPER_ADMIN_PASSWORD` are configured.

Optional standalone feature migrations (idempotent):

```bash
node src/db/migrate_websites.js
node src/db/migrate_purpose.js
node src/db/migrate_honeypot.js
# Run after the incidents table is initialized:
node src/db/migrate_critical_incidents.js
```

Optionally seed development accounts:

```bash
npm run seed
```

> **Redis:** Not required. No Redis server or client library is used in the current codebase.

### 6. Frontend Environment Configuration (Optional for Dev)

In local development, Vite proxies `/api` requests to `http://127.0.0.1:3001`. To create a local `.env` from the template:

- **Windows (PowerShell):** `Copy-Item app\client\.env.example app\client\.env`
- **macOS / Linux:** `cp app/client/.env.example app/client/.env`

---

## Environment Variables

### Backend (`app/server/.env.example`)

| Variable | Component | Requirement | Purpose | Example Placeholder |
|---|---|---|---|---|
| `PORT` | Server | Optional (default `3001`) | HTTP listen port | `3001` |
| `NODE_ENV` | Server | Required in production | Runtime environment (`development`, `production`) | `development` |
| `FRONTEND_URL` | Server / CORS / Email | Optional (default `http://localhost:5173`) | Allowed CORS origin and base URL for alert links | `http://localhost:5173` |
| `DATABASE_URL` | PostgreSQL | **Required** | PostgreSQL connection URI (`app.js` exits in production if missing) | `postgresql://postgres:yourpassword@localhost:5432/soc_copilot` |
| `JWT_SECRET` | Auth | **Required** | Signing secret for JWT access & refresh tokens | `replace_with_a_long_random_secret_minimum_64_chars` |
| `JWT_ACCESS_EXPIRES` | Auth | Optional | Access token lifetime | `15m` |
| `JWT_REFRESH_EXPIRES` | Auth | Optional | Refresh token lifetime | `7d` |
| `SMTP_HOST` | Email | Required for live OTP/alerts | Outbound SMTP server host | `smtp.gmail.com` |
| `SMTP_PORT` | Email | Optional (default `587`) | Outbound SMTP port | `587` |
| `SMTP_USER` | Email | Required for live OTP/alerts | SMTP account username | `your-gmail-account@gmail.com` |
| `SMTP_PASSWORD` | Email | Required for live OTP/alerts | SMTP password or app password | `your-16-char-app-password` |
| `SMTP_FROM` | Email | Optional | Sender header for OTP and alert emails | `"SOC CoPilot <your-gmail-account@gmail.com>"` |
| `OTP_EXPIRES_MINUTES` | Auth / OTP | Optional (default `5`) | OTP expiration window in minutes | `5` |
| `OTP_MAX_ATTEMPTS` | Auth / OTP | Optional (default `5`) | Max verification attempts per OTP | `5` |
| `OTP_RESEND_COOLDOWN_SECONDS` | Auth / OTP | Optional (default `60`) | Minimum seconds between OTP resends | `60` |
| `DEMO_MODE` | Auth / OTP | **Dev-only** (default `false`) | Enables fixed login OTP (`1234`) **only** when `DEMO_MODE=true` and `NODE_ENV=development` (fails closed otherwise) | `false` |
| `RATE_LIMIT_WINDOW_MS` | Rate Limiter | Optional (default `900000`) | Rate limit sliding window in milliseconds | `900000` |
| `RATE_LIMIT_MAX_LOGIN` | Rate Limiter | Optional | Max `/api/auth/login` & `/forgot-password` requests per window | `10` |
| `RATE_LIMIT_MAX_OTP` | Rate Limiter | Optional | Max OTP verification/resend requests per window | `15` |
| `RATE_LIMIT_MAX_SUPER_ADMIN` | Rate Limiter | Optional | Max `/api/super-admin/*` requests per window | `1000` |
| `RATE_LIMIT_MAX_SECURITY` | Rate Limiter | Optional | Max `/api/security/*` requests per window | `1000` |
| `RATE_LIMIT_MAX_INGESTION` | Rate Limiter | Optional | Max `/api/ingestion/*` requests per window | `1200` |
| `RATE_LIMIT_MAX_HEALTH` | Rate Limiter | Optional | Max health requests per window (`healthLimiter`) | `300` |
| `RATE_LIMIT_MAX_GLOBAL` | Rate Limiter | Optional | Global API request limit per window | `1000` |
| `SOC_PUBLIC_URL` | Ingestion / Docs | Optional | Public tunnel base URL for ingestion endpoint display | `https://your-tunnel-name.trycloudflare.com` |
| `SOC_COPILOT_URL` | Ingestion / Docs | Optional | Alternate public base URL fallback | `https://your-tunnel-name.trycloudflare.com` |
| `SOC_INGESTION_ENDPOINT` | Ingestion | Optional (commented in template) | Explicit full ingestion URL override | `https://your-tunnel-name.trycloudflare.com/api/ingestion/events` |
| `SOC_CLIENT_PUBLIC_URL` | Client Links | Optional (commented in template) | Public tunnel URL for generated client access links | `https://your-client-tunnel.trycloudflare.com` |
| `SUPER_ADMIN_NAME` | Bootstrap | Optional | Initial Super Admin display name (`migrate.js` / `seed.js`) | `"Platform Administrator"` |
| `SUPER_ADMIN_EMAIL` | Bootstrap | Required for initial bootstrap | Initial Super Admin email | `superadmin@soccopilot.local` |
| `SUPER_ADMIN_PASSWORD` | Bootstrap | Required for initial bootstrap | Initial Super Admin password | `Admin@SecurePass123!` |
| `PYTHON_PATH` | ML Bridge (`mlService.js`) | Optional (not in `.env.example`) | Custom Python executable path; defaults to `python` (Windows) or `python3` (POSIX) | `C:\...\app\server\.venv\Scripts\python.exe` |

### Frontend (`app/client/.env.example`)

| Variable | Component | Requirement | Purpose | Example Placeholder |
|---|---|---|---|---|
| `VITE_API_URL` | Frontend | Optional | Intended backend base URL for non-proxy builds *(not currently referenced in `src/services/*.js`; dev uses Vite proxy)* | `http://localhost:3001` |

---

## Running the Application

Run each component from its respective directory:

### 1. Backend (`app/server`)

```bash
cd app/server
npm run dev      # Runs devLauncher.js (portGuard preflight + nodemon)
# or for production mode:
npm start        # Runs node src/app.js
```

### 2. Frontend (`app/client`)

```bash
cd app/client
npm run dev      # Starts Vite dev server on http://localhost:5173 (proxies /api -> 127.0.0.1:3001)
```

### 3. Python ML Component (Standalone Verification)

`mlService.js` spawns `src/ml/isolation_forest.py` automatically during event processing. To test the script directly from `app/server`:

```bash
cd app/server
python src/ml/isolation_forest.py "{\"failed_logins_ip_5m\": 8, \"failed_logins_account_5m\": 5, \"total_requests_ip_5m\": 12, \"distinct_accounts_ip_5m\": 3, \"failure_ratio_ip_5m\": 0.67}"
```

### 4. Tests

```bash
cd app/server
npm test
```

---

## API Documentation

All backend routes are mounted in `app/server/src/app.js`:

| Route Group | Auth / Guard | Responsibility |
|---|---|---|
| `GET /api/health` | Public (`globalLimiter`) | Checks PostgreSQL connectivity (`SELECT 1`) and SSE health; returns `200` or `503`. |
| `/api/auth/*` | Public / Rate-limited (`loginLimiter`, `otpLimiter`) + JWT for `/logout` | Login, OTP verification & resend, refresh token rotation, logout, forgot/reset password. |
| `/api/ingestion/*` | `X-SOC-API-Key`, `X-SOC-Timestamp`, `X-SOC-Signature` (`ingestionLimiter`) | HMAC-SHA256 authenticated security telemetry ingestion (`POST /api/ingestion/events`). |
| `/api/security/*` | Bearer JWT (`ADMIN` / `ANALYST` / `SUPER_ADMIN`) + `securityLimiter` | SSE stream, stats, events, alerts, behaviour, explainability, trust scores, incidents, critical responses, blocks, honeypot, entity profiles, policies, reports, notifications, and analyst flags/feedback. |
| `/api/super-admin/*` | Bearer JWT (`SUPER_ADMIN` only) + `superAdminLimiter` | Client organizations, websites & API credentials, users, security overview, audit logs, platform health, integrations, settings, support requests, and email status. |

For detailed tested endpoints, validation checks, and frontend/backend testing notes, see:
- [Backend API Testing Documentation](app/server/docs/backend-api-testing.md)
- [Frontend UI Testing Documentation](app/client/docs/frontend-ui-testing.md)
- [Ingestion Test Script Guide](app/server/scripts/README_INGESTION_TEST.md)

---

## Security Workflow

1. **Event Collection (`routes/ingestion.js`):** Validates HMAC-SHA256 signature, timestamp replay window, and website API credentials, then normalizes and sanitizes the payload (`securityEventService.js`).
2. **Behaviour Analysis (`services/mlService.js` & `ml/isolation_forest.py`):** Queries rolling 5-minute tenant-scoped metrics from `security_events` and invokes the Python Isolation Forest engine (`2500ms` timeout).
3. **Explainability & Attribution (`isolation_forest.py`):** Computes `GENUINE_SHAP` values via `shap.TreeExplainer` when available, or calibrated `HEURISTIC_FEATURE_ATTRIBUTION` otherwise.
4. **Risk Assessment & Threat Engine (`threatEngine.js`, `riskAssessmentService.js`):** Combines rule-based detections with ML anomaly scores to determine severity, confidence, and entity risk/trust scores.
5. **Decision & Response (`criticalIncidentService.js`, `erpResponseService.js`, `honeypotService.js`):** Creates or escalates incidents, runs a 60-second critical acknowledgement countdown worker, triggers signed containment webhooks (block/unblock/honeypot diversion), and logs outcomes.
6. **Real-Time Delivery & Analyst Review (`realtimeService.js`, `routes/security.js`):** Streams updates via SSE to the React dashboard, where analysts investigate timelines, add notes, escalate flags, trigger or review responses, and submit detection feedback.

---

## Testing

| Target | Command | Scope & Notes |
|---|---|---|
| **Backend Unit & Route Tests** | `cd app/server && npm test` | Runs `node --test` across `app/server/test/*.test.js` (covers OTP/demo-mode fail-closed guards, SSE auth, HMAC contracts, policy/honeypot workflows, and classification tests using in-process stubs). |
| **Backend Stability Suite** | `cd app/server && npm run test:stability` | Executes `src/tests/stability.test.js` (port guard & startup checks). |
| **Ingestion Smoke Script** | `cd app/server && npm run test:ingestion` | Sends sample HMAC-signed events to a running backend (requires active DB & website credentials; see `app/server/scripts/README_INGESTION_TEST.md`). |
| **Frontend Lint & Build** | `cd app/client && npm run lint` / `npm run build` | Static ESLint check and Vite production bundle (`app/client` has no automated unit/E2E test runner configured yet). |

---

## Troubleshooting

| Symptom | Likely Cause | Resolution |
|---|---|---|
| `GET /api/health` returns HTTP `503` (`database: "disconnected"`) | PostgreSQL is not running on the host/port in `DATABASE_URL`, or `app/server/.env` is missing/misconfigured. | Start PostgreSQL, verify `DATABASE_URL` in `app/server/.env`, and run `npm run migrate`. |
| `Refusing to start` on `DEMO_MODE` | `DEMO_MODE` is set to anything other than `false`/empty while `NODE_ENV` is not exact lowercase `development` (or `DEMO_MODE` is `TRUE`). | Set `DEMO_MODE=false` (or use `DEMO_MODE=true` **only** with `NODE_ENV=development`). |
| `Port 3001 is occupied` (`devLauncher.js` / `portGuard.js`) | Another SOC CoPilot instance or unrelated service is listening on `PORT`. | Stop the conflicting process on `3001`, or change `PORT` in `app/server/.env` (and update `vite.config.js` proxy target if needed). |
| `[ML Service] Failed to spawn Python process` or `2.5s` timeout | `python`/`python3` is not on `PATH`, or virtual environment packages are missing. | Set `PYTHON_PATH` in `app/server/.env` to your `.venv` Python executable; `mlService.js` automatically falls back to a deterministic rule-based score if Python fails. |

---

## Development Guidelines

- **Branch Strategy:**
  - `master`: Base branch.
  - `dev`: Integration branch containing the unified `app/client` + `app/server` monorepo layout.
  - `feature/client` & `feature/server`: Component feature branches.
- **Code Organization:** Keep frontend code in `app/client/` and backend + Python ML modules (`src/ml/`) co-located in `app/server/`.
- **Environment Safety:** Never commit `.env` files, database dumps, private keys, or `node_modules/`. Always update `.env.example` with non-secret placeholders when introducing new configuration keys.
- **Database Isolation:** Avoid destructive resets or schema changes without coordinating migration scripts (`src/db/migrate*.js`).
- **Pull Request & Contribution Workflow:**
  1. Branch from `dev` (`git checkout -b feat/<short-topic> dev`).
  2. Make scoped changes and run `npm test` in `app/server` plus `npm run lint` / `npm run build` in `app/client`.
  3. Open a pull request targeting `dev` summarizing tested behaviour, any required migrations, and `.env.example` updates.

---

## Current Limitations and Roadmap

### Implemented
- Multi-tenant PostgreSQL schema, JWT + 4-digit OTP authentication, and role-based access (`SUPER_ADMIN`, `ADMIN`, `ANALYST`).
- HMAC-SHA256 telemetry ingestion, rule + Isolation Forest hybrid scoring, SHAP/heuristic explainability, SSE live updates, critical-incident countdown worker, honeypot workflows, and React 19 SOC/Admin dashboards.

### Partially Implemented / Known Gaps
- **Python Dependency Manifest:** `app/server/` imports `numpy`, `scikit-learn`, `joblib`, and `shap`, but no `requirements.txt` file is committed yet.
- **Database Migrations:** Feature schema updates are split across multiple standalone scripts (`migrate.js`, `migrate_websites.js`, `migrate_purpose.js`, `migrate_critical_incidents.js`, `migrate_honeypot.js`) rather than a unified versioned migration runner.
- **Frontend Production API URL:** `VITE_API_URL` is documented in `app/client/.env.example` but `src/services/*.js` currently use relative `/api/...` paths (relying on Vite proxy in dev or a same-origin reverse proxy in production).
- **Frontend Lint & Automated Tests:** As recorded in `app/client/docs/frontend-ui-testing.md`, ESLint reports existing lint errors and no frontend unit/E2E test suite is configured.
- **No Redis / Containerization:** Rate limiting and SSE state are single-process in-memory; no `Dockerfile` or `docker-compose.yml` is present yet.

### Future Improvements
- Add `app/server/requirements.txt` and containerization (`Dockerfile` / `docker-compose.yml`).
- Consolidate database migrations into a single idempotent migration pipeline.
- Wire `VITE_API_URL` into frontend API services for standalone cross-origin deployments.
- Add Redis-backed rate limiting / pub-sub if horizontal scaling is required.
- Resolve remaining ESLint errors and add automated frontend tests.

---

## License and Acknowledgements

- **License:** No `LICENSE` file is currently present in the repository; licensing terms have not yet been specified.
- **Project Context:** Developed as the **Adaptive SOC CoPilot** platform by the project team (Sairaj Naikwade, Bhushan Korde, Sakshi Khomne, and Priya Kshirsagar).
