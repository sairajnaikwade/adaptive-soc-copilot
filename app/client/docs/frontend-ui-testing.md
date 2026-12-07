# Frontend UI Testing & Documentation — SOC CoPilot (`soc-client`)

- **Project:** SOC CoPilot (`adaptive-soc-copilot`)
- **Repository:** `https://github.com/sairajnaikwade/adaptive-soc-copilot.git`
- **Branch:** `feature/client`
- **Commit Tested:** `2ac6ab5deba4df027e4e1183536537eb394bb6d3` (`feat(client): add honeypot diversion workflow, blocked entities sync UI, explainability and SOC modules`)
- **Tester:** Sakshi (`saakii17`) — Team Member 4 (Frontend UI Testing & Documentation)
- **Date:** 2026-12-02

---

## 1. Frontend Overview

`soc-client` is a React 19 Single Page Application (SPA) bundled with Vite (`vite` `^8.2.0`, `@vitejs/plugin-react` `^6.0.4`, `react` `^19.2.8`, `react-router-dom` `^7.18.3`, `lucide-react` `^1.33.0`).

### Architecture Summary (Inspected from Source)
- **Routing (`src/App.jsx`):** Uses `BrowserRouter` with public authentication/legal routes and role-protected workspace routes.
- **Dual-Portal Model:**
  1. **Client Organization Portal (`ADMIN` and `ANALYST`):** Protected by `RequireClientAuth` (`src/components/client/RequireClientAuth.jsx`), wrapped in `ClientLayout` (`ClientSidebar` + `ClientTopbar`).
  2. **Super Admin Portal (`SUPER_ADMIN`):** Protected by `RequireSuperAdmin` (`src/components/superadmin/RequireSuperAdmin.jsx`), wrapped in `SuperAdminLayout` (`SuperAdminSidebar` + `SuperAdminTopbar`).
- **Authentication & API Communication (`src/services/authApi.js`, `securityApi.js`, `superAdminApi.js`):**
  - Uses JWT Bearer tokens stored in `sessionStorage` (`soc_access_token`, `soc_user`) plus HttpOnly refresh cookies (`credentials: 'include'`).
  - `Remember me` only stores the email address in `localStorage` (`soc_remembered_email`) and does not bypass password or OTP verification.
  - All `/api/*` requests in development are proxied by Vite (`vite.config.js`) to `http://127.0.0.1:3001`. When the backend is unreachable (`ECONNREFUSED` / `ECONNRESET`), Vite returns HTTP `503` with `{"success":false,"error":"Backend temporarily unavailable or restarting."}`.

---

## 2. Testing Scope & Blockers

### What Was Actually Executed
1. **Repository Setup:** Cloned `feature/client` into `soc-client` and verified branch (`feature/client`) and HEAD (`2ac6ab5deba4df027e4e1183536537eb394bb6d3`).
2. **Dependency Installation:** Executed `npm install` cleanly (`141` packages audited).
3. **Dev Server Startup & HTTP Probe:** Started `npm run dev` (Vite `v8.2.2` ready in `429 ms` on `http://localhost:5173/`). Verified `GET http://localhost:5173/` returns `200 OK` (`1158` bytes HTML shell) and `GET http://localhost:5173/api/health` returns `503` from the Vite proxy because no backend server is running on port `3001`.
4. **Static Lint Check:** Executed `npm run lint` (`eslint .`), which exited with code `1` (`377` problems: `364` errors, `13` warnings).
5. **Source Code Inspection:** Reviewed routes, auth guards, form validation logic, navigation definitions, API clients, and responsive CSS media queries across `src/`.

### Why Live Browser UI Tests Are Marked `Not Tested`
- **Chrome DevTools Connection Blocked:** Attempted to run live browser tests against `http://localhost:5173`, but Chrome DevTools failed to connect (`Could not find DevToolsActivePort` at `C:\Users\saksh\AppData\Local\Google\Chrome\User Data\DevToolsActivePort` because Chrome remote debugging was not enabled). Live browser testing was subsequently skipped per user instruction.
- **Backend & Auth Credentials Unavailable:** No backend server was running on `http://127.0.0.1:3001` (confirmed by the `503` proxy response), and no authorized test account or email OTP credentials were available to sign into protected Client or Super Admin portals.
- Per testing integrity rules, **no UI feature is marked `Pass` unless it was actually executed and verified in a browser.**

---

## 3. Core Test Results Table

| Test Case | Expected Result | Actual Result | Status |
|---|---|---|---|
| Login page | Login form loads | Not executed in live Chrome (`DevToolsActivePort` unavailable; live browser testing skipped). Verified `http://localhost:5173/` serves HTTP `200 OK` (`1158` bytes) and inspected `ClientLoginPage.jsx` / `SuperAdminLoginPage.jsx` / `LoginContainer.jsx`. | Not Tested |
| Dashboard | Dashboard loads | Not executed in live Chrome; also blocked by missing backend on port `3001` (`503`) and lack of authorized `ADMIN`/`ANALYST` session/OTP. | Not Tested |
| Security Events | Events display | Not executed in live Chrome; also blocked by `RequireClientAuth` guard and unavailable `/api/security/events` backend endpoint. | Not Tested |
| Protected Apps | Websites display | Not executed in live Chrome; also blocked by `RequireClientAuth` guard and unavailable `/api/security/websites` backend endpoint. | Not Tested |
| Navigation | Pages open correctly | Not executed in live Chrome (`DevToolsActivePort` unavailable; live browser testing skipped). Route definitions and sidebar links were inspected in `App.jsx`, `ClientSidebar.jsx`, `SuperAdminSidebar.jsx`, and `LegalLayout.jsx`. | Not Tested |
| Responsive UI | Layout adapts | Not executed at live browser viewports (`DevToolsActivePort` unavailable; live browser testing skipped). Responsive CSS `@media` rules were inspected in `App.css`, `SuperAdmin.css`, and `ClientSecurity.css`. | Not Tested |

---

## 4. Pages and Modules Coverage (All 11 Target Modules)

| # | Module | Route(s) in `src/App.jsx` | Dependency / Auth | Live Browser Status | Code Inspection Notes |
|---|---|---|---|---|---|
| 1 | Login Page | `/`, `/login`, `/client/login`, `/super-admin/login` | Public (API `/api/auth/*` needed for login/OTP submit) | Not Tested | `ClientLoginPage` renders `LoginContainer` with `mode="client"` (`Admin` / `Analyst` `RoleSelector`); `SuperAdminLoginPage` uses `mode="super-admin"` (badge, no role selector). |
| 2 | Client Dashboard | `/dashboard`, `/client/dashboard` | `RequireClientAuth` + `/api/security/*` | Not Tested | Fetches stats, protected websites, live events (`limit: 10`), critical incident stats, and incidents; polls every `30s` when tab is visible and subscribes to realtime events. |
| 3 | Protected Apps | `/security/applications` | `RequireClientAuth` + `/api/security/websites` | Not Tested | Displays sortable table of registered websites (`website_id`, `name`, `website_url`, `environment`, `integration_status`, `last_event_at`, `event_count`) with loading and empty states. |
| 4 | Security Events | `/security/events` | `RequireClientAuth` + `/api/security/events` | Not Tested | Server-side paginated/sorted live telemetry table with debounced search (`350ms`), website/type/result/severity/status/time-range filters, auto-refresh, and `EventDetailsDrawer`. |
| 5 | Blocked Entities | `/security/blocked-entities` | `RequireClientAuth` + `/api/security/*` | Not Tested | Filter tabs (`ALL`, `ACTIVE`, `EXPIRED`, `UNBLOCKED`, `SYNC_ISSUES`), type/website/search filters, Create Block modal (`ADMIN`), Unblock modal, retry sync, and audit history drawer. |
| 6 | Honeypot Diversion Workflow | `/security/honeypot` | `RequireClientAuth` + `/api/security/*` | Not Tested | Multi-tab workflow (`overview`, `sessions`, `decoy_erp`, `investigation`, `config`) with trap simulation, decoy ERP actions, session termination/release, evidence export, and config updates. |
| 7 | Explainability Module | `/security/explainability` | `RequireClientAuth` + `/api/security/*` | Not Tested | Filters by website, decision, severity, and search term; renders feature attribution records, SHAP availability summary, and `EventDetailsDrawer` inspection. |
| 8 | Super Admin Dashboard | `/super-admin` (`/super-admin/dashboard` redirects to `/super-admin`) | `RequireSuperAdmin` + `/api/super-admin/*` | Not Tested | Fetches dashboard metrics, websites, clients, and audit logs; displays UTC HUD clock, KPI grid, integration breakdown, health checks, and quick actions. |
| 9 | Super Admin Navigation | `/super-admin/*` (`clients`, `websites`, `super-admins`, `support-requests`, `platform-health`, `email-notifications`, `platform-settings`, `management-activity`, `audit-logs`, `security`) | `RequireSuperAdmin` | Not Tested | `SuperAdminSidebar.jsx` defines 4 grouped sections (`Platform`, `Support`, `Platform Management`, `Audit`) with desktop collapse toggle; `SuperAdminTopbar.jsx` provides `Ctrl+K` global search and audit bell shortcut. |
| 10 | Privacy Policy | `/privacy` | Public | Not Tested | `PrivacyPolicyPage.jsx` renders 10 structured sections inside `LegalLayout` with table of contents and back-to-sign-in / Terms links. |
| 11 | Terms of Service | `/terms` | Public | Not Tested | `TermsOfServicePage.jsx` renders 11 structured sections inside `LegalLayout` with link to `/privacy` and back-to-sign-in link. |

---

## 5. Environment & Static Verification Results (Actually Executed)

| Check | Command / Action | Expected Result | Actual Result | Status |
|---|---|---|---|---|
| Git clone & branch check | `git clone --branch feature/client --single-branch ... soc-client` + `git branch` + `git rev-parse HEAD` | Repository cloned on `feature/client` | Cloned into `soc-client`; branch `* feature/client`; HEAD `2ac6ab5deba4df027e4e1183536537eb394bb6d3` | Pass |
| Dependency install | `npm install` in `soc-client` | Dependencies install without error | Exit code `0`; audited `141` packages (`10` audit vulnerabilities reported: 4 moderate, 5 high, 1 critical) | Pass |
| Dev server startup | `npm run dev` in `soc-client` | Vite starts on `http://localhost:5173` | `VITE v8.2.2 ready in 429 ms` at `http://localhost:5173/` | Pass |
| Frontend HTTP probe | `Invoke-WebRequest http://localhost:5173/` | HTTP `200 OK` HTML entry point | Returned `200 OK`, `ContentLength: 1158` | Pass |
| Backend proxy probe | `Invoke-WebRequest http://localhost:5173/api/health` | Backend health response (if running) | Returned HTTP `503`: `{"success":false,"error":"Backend temporarily unavailable or restarting."}` | Blocked (Backend Offline) |
| ESLint check | `npm run lint` (`eslint .`) | Zero lint errors | Exit code `1`: `377 problems (364 errors, 13 warnings)` across `src/` and `vite.config.js` | Fail |

---

## 6. UI Functionality & Form Validation (Source Inspection Only — Live Execution `Not Tested`)

Because live Chrome testing was skipped, runtime DOM interaction was **not** executed. Below is the validation and UI logic verified directly in `src/components/LoginContainer.jsx`:
- **Credentials Phase (`credentials`):**
  - Empty email -> `"Please enter your email address."`
  - Invalid email format (`!/^[^\s@]+@[^\s@]+\.[^\s@]+$/`) -> `"Please enter a valid email address."`
  - Empty password -> `"Please enter your password."`
  - Password visibility toggle (`Eye` / `EyeOff`) switches `#password-input` type between `password` and `text`.
  - Role selection (`RoleSelector`) switches between `admin` and `analyst` in client mode.
- **Multi-Account Disambiguation (`account-select`):** Triggered when `/api/auth/login` returns `requiresAccountSelection: true` with `accounts[]`.
- **OTP Verification (`otp`):** Strips non-digits and requires 4 digits (`"Please enter the complete 4-digit verification code."`), with 60-second resend cooldown.
- **Forgot Password Flow (`forgot-email` -> `forgot-otp` -> `forgot-reset`):**
  - Validates non-empty and regex-valid email on Step 1.
  - Validates 4-digit code on Step 2.
  - Validates non-empty password, minimum length `8` (`"Password must be at least 8 characters."`), and password match (`"Passwords do not match."`) on Step 3.

---

## 7. Navigation & Auth Guard Inspection (Live Execution `Not Tested`)

- **Unauthenticated Route Guards (`RequireClientAuth.jsx`, `RequireSuperAdmin.jsx`):**
  - When no valid non-expired JWT is in `sessionStorage`, guards attempt `refreshAccessToken()` asynchronously while showing `"Verifying session security..."`.
  - If restoration fails: `RequireClientAuth` redirects to `/client/login?session=expired` (or `/super-admin` if `user?.role === 'SUPER_ADMIN'`); `RequireSuperAdmin` redirects to `/super-admin/login` (or `/super-admin/login?session=expired` if a prior session existed, or `/client/login` if user has a non-`SUPER_ADMIN` role).
  - Unknown routes (`path="*"`) in `src/App.jsx` redirect to `/client/login`.
- **Legal Navigation (`LegalLayout.jsx`):**
  - Uses `navigate(-1)` on `"Back to sign in"` when `window.history.length > 1`, falling back to `/client/login`.
  - Footer links navigate between `/terms` and `/privacy`.
- **Sidebar Navigation:**
  - `ClientSidebar.jsx` defines 4 sections (`SECURITY OPERATIONS`, `AI & THREAT INTELLIGENCE`, `COLLABORATION & MITIGATION`, `REPORTS & GOVERNANCE`) covering 18 links.
  - `SuperAdminSidebar.jsx` defines 4 sections (`Platform`, `Support`, `Platform Management`, `Audit`) covering 9 links plus collapse state persisted in `localStorage`.

---

## 8. Responsive UI Inspection (Live Viewport Testing `Not Tested`)

Live viewport rendering (`1440x900`, `768x1024`, `375x812`) was **not executed** due to the skipped browser test phase. Breakpoints present in stylesheets:
- **`src/App.css` (Login & Legal Pages):**
  - `@media (max-width: 900px)`: `.login-container` switches to `flex-direction: column` (`max-width: 520px`), `.left-panel` and `.right-panel` become `100%` width, and `.login-side-deco` is hidden.
  - `@media (max-width: 640px)`: `.legal-toc ol` collapses from 2 columns to 1 column; `.legal-card` padding tightens to `20px 18px`.
  - `@media (max-width: 500px)`: `.right-panel` padding reduces to `20px 18px 16px` and heading scales down.
- **`src/SuperAdmin.css` & `src/components/client/ClientSecurity.css` (Portals):**
  - Breakpoints at `1440px`, `1399px`, `1200px`, `1100px`, `1024px`/`1023px`, `900px`, `768px`, `640px`/`639px`, `600px`, and `480px`.
  - At `<= 900px`, `.sa-sidebar-wrap` becomes a fixed off-canvas drawer (`visibility: hidden` when closed, `.mobile-open` when toggled) with `.sa-mobile-backdrop`, and secondary client topbar telemetry/user text hides cleanly.

---

## 9. Bugs and Observations

1. **ESLint Failures Across Codebase (`npm run lint`):**
   - `eslint .` exited with code `1` reporting **377 problems (364 errors, 13 warnings)**, including:
     - Unused imports in `src/App.jsx` (`React`, `UsersPage`, `ComingSoonPage`), `src/components/LoginContainer.jsx` (`React`, `isTokenExpired`, `getValidAccessToken`, `getSessionUser`), `src/services/securityApi.js` (`clearSession`), `src/services/superAdminApi.js` (`clearSession`), and unused parameter `_options` in `vite.config.js`.
     - Multiple `react-hooks/set-state-in-effect` errors (e.g., `LoginContainer.jsx` line `98`, data-loading effects across pages) and `no-empty` catch blocks (`authApi.js`, `realtimeClient.js`).
2. **Backend Dependency for Protected Modules & Auth Flows:**
   - Because authentication requires backend password verification + 4-digit email OTP (`/api/auth/login`, `/api/auth/verify-otp`) and all Client/Super Admin pages load data from `/api/security/*` or `/api/super-admin/*`, none of the authenticated portal pages can render live data when port `3001` is offline (Vite proxy returns `503`).
3. **Auth Guard Loading & Redirects:**
   - Unauthenticated visits to protected routes trigger an async `refreshAccessToken()` network call before redirecting, so offline backend states depend on `fetch` failing cleanly back to `/client/login?session=expired` or `/super-admin/login`.
4. **Live Browser Connection Blocker:**
   - Chrome remote debugging (`DevToolsActivePort`) was unavailable during this test run, preventing live DOM interaction, computed layout verification, and console/network inspection inside Chrome.

---

## 10. Screenshots

- **No screenshots captured:** Live Chrome DevTools testing was blocked by missing `DevToolsActivePort` and skipped at the user's request, so no runtime browser screenshots were taken or attached.
