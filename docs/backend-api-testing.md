# SOC CoPilot – Backend API Testing Documentation

- **Repository:** `https://github.com/sairajnaikwade/adaptive-soc-copilot.git`
- **Directory:** `soc-server`
- **Branch:** `feature/server`
- **Tested Commit Hash:** `8e739e27936408b339d6e91c813b5631ea9d96a7` (`8e739e2`)
- **Base URL:** `http://localhost:3001`
- **Tested By:** Priya (Team Member 3 – Backend API Testing & Test Documentation)
- **Test Date:** 2026-12-02

---

## 1. Project Backend Overview

`soc-server` is the Node.js / Express (`^4.19.2`, CommonJS) backend for the **SOC CoPilot** platform. It provides:

- **Health Monitoring (`GET /api/health`):** Verifies PostgreSQL connectivity (`SELECT 1`), reports realtime SSE status, and returns HTTP `200` when healthy or HTTP `503` when the database is unreachable.
- **Authentication & Session Management (`/api/auth/*`):** Email + password credential verification (`bcryptjs`), purpose-aware 4-digit OTP generation and verification (`LOGIN` and `PASSWORD_RESET`), Nodemailer SMTP delivery, short-lived JWT access tokens, rotating HttpOnly refresh token cookies (`soc_refresh_token`), session logout, and password reset flows.
- **Security Operations (`/api/security/*`):** JWT-protected SOC telemetry, alerts, incidents, behaviour analytics, trust scores, honeypot diversion, and entity blocking endpoints.
- **Platform Administration (`/api/super-admin/*`):** `SUPER_ADMIN` JWT-protected client, website, user, audit-log, and platform health management endpoints.
- **Telemetry Ingestion (`/api/ingestion/events`):** HMAC-SHA256 authenticated event ingestion pipeline.
- **Security Middleware:** `helmet`, CORS origin validation, `10kb` JSON/URL-encoded body limit, and domain-specific rate limiters (`globalLimiter`, `loginLimiter`, `otpLimiter`, `healthLimiter`, `superAdminLimiter`, `securityLimiter`, `ingestionLimiter`).

### Environment & Setup Limitation Observed

- Dependencies were installed cleanly via `npm install` (`131 packages`).
- `.env.example` specifies `PORT=3001`, `NODE_ENV=development`, `FRONTEND_URL=http://localhost:5173`, `DATABASE_URL`, `JWT_SECRET`, `JWT_ACCESS_EXPIRES`, `JWT_REFRESH_EXPIRES`, SMTP settings, OTP settings, `DEMO_MODE=false`, and rate-limit settings.
- **Database Configuration Unavailable:** No `.env` file is present in `soc-server` (and per project rules, no team member `.env` or credentials were copied and no database migrations/seeds were executed). When started via `npm run dev` (`node scripts/devLauncher.js` → `nodemon` → `node src/app.js`), PostgreSQL connection attempts failed with:
  `SASL: SCRAM-SERVER-FIRST-MESSAGE: client password must be a string`
- Because `src/app.js` intentionally probes the database without aborting HTTP startup in development mode, the HTTP server listened on `http://localhost:3001`, allowing full testing of **health status reporting, request/input validation, cookie/header handling, error handling, auth middleware guards, and 404 routing**, while **database-backed end-to-end flows** remain blocked (`Not Tested`) until a configured PostgreSQL instance and `.env` are available.

---

## 2. API Endpoint Details

### Core & Authentication Endpoints Targeted for Testing

| Endpoint | HTTP Method | Rate Limiter / Middleware | Required Request Body / Headers | Purpose |
|---|---|---|---|---|
| `/api/health` | `GET` | `globalLimiter` | None | Check API and PostgreSQL database health |
| `/api/auth/login` | `POST` | `loginLimiter` (10 req / 15 min) | `{ email, password, loginType?, role?, accountId? }` | Validate credentials, resolve account, send `LOGIN` OTP |
| `/api/auth/verify-otp` | `POST` | `otpLimiter` (15 req / 15 min) | `{ email, otp, accountId?, rememberMe? }` | Verify 4-digit `LOGIN` OTP, issue JWT `accessToken` + refresh cookie |
| `/api/auth/resend-otp` | `POST` | `otpLimiter` (15 req / 15 min) | `{ email, purpose?, accountId? }` | Resend `LOGIN` or `PASSWORD_RESET` OTP (60s cooldown) |
| `/api/auth/logout` | `POST` | `globalLimiter` | Optional `Authorization: Bearer <token>`, `soc_refresh_token` cookie, or `{ refreshToken }` | Revoke refresh token in DB and clear `soc_refresh_token` cookie |
| `/api/auth/forgot-password` | `POST` | `loginLimiter` (10 req / 15 min) | `{ email, accountId? }` | Issue `PASSWORD_RESET` OTP (anti-enumeration generic response) |
| `/api/auth/verify-reset-otp` | `POST` | `otpLimiter` (15 req / 15 min) | `{ email, otp, accountId? }` | Validate 4-digit `PASSWORD_RESET` OTP before password reset |
| `/api/auth/reset-password` | `POST` | `otpLimiter` (15 req / 15 min) | `{ email, otp, newPassword, confirmPassword?, accountId? }` | Verify `PASSWORD_RESET` OTP and update password hash |
| `/api/auth/refresh` | `POST` | `globalLimiter` | `soc_refresh_token` cookie or `{ refreshToken }` | Rotate refresh token and issue new JWT `accessToken` |

### Additional Route Groups Verified for Auth Guarding

| Endpoint | HTTP Method | Middleware | Purpose |
|---|---|---|---|
| `/api/security/events` | `GET` | `authenticateToken`, `requireRole(...)`, `securityLimiter` | Protected security telemetry endpoint (requires valid Bearer JWT) |
| `/api/super-admin/clients` | `GET` | `authenticateToken`, `requireRole('SUPER_ADMIN')`, `superAdminLimiter` | Protected super-admin tenant list (requires `SUPER_ADMIN` JWT) |

---

## 3. Testing Procedure

1. Cloned `feature/server` branch from `https://github.com/sairajnaikwade/adaptive-soc-copilot.git` into `soc-server`.
2. Verified active branch (`feature/server`) and latest commit hash (`8e739e27936408b339d6e91c813b5631ea9d96a7`).
3. Inspected `package.json`, `.env.example`, `src/app.js`, `src/routes/auth.js`, `src/middleware/auth.js`, and `src/middleware/rateLimiter.js`.
4. Installed npm packages via `npm install`.
5. Started the backend server using `npm run dev` on `http://localhost:3001` (without `.env` / database credentials, adhering to project safety rules).
6. Executed HTTP requests against `http://localhost:3001` covering health checks, missing/malformed inputs, OTP format validation, password reset validation, logout behavior, protected route enforcement, and 404 handling using safe placeholder test data (`testuser@example.com`).
7. Recorded actual HTTP status codes, JSON payloads, response headers, and server console logs, then stopped the dev server cleanly.

---

## 4. Summary Testing Results Table

| Test Case | Expected Result | Actual Result | Status |
|---|---|---|---|
| Health API | HTTP 200 when healthy (`database: "connected"`); HTTP 503 when DB disconnected | HTTP 503 `{"status":"error","database":"disconnected"}` (DB unavailable without `.env`) | Pass (Unhealthy Path) / Not Tested (Healthy 200) |
| Valid login | Authentication succeeds (`requiresOtp: true` with valid DB & credentials) | HTTP 500 `{"success":false,"error":"An internal error occurred. Please try again."}` due to missing PostgreSQL connection | Not Tested (Blocked by DB) |
| Invalid login | Authentication rejected (HTTP 400 on missing fields; HTTP 401 on wrong credentials) | Missing email/password rejected with HTTP 400 (`"Email is required."` / `"Password is required."`); wrong credentials against DB blocked (HTTP 500 without DB) | Partial Pass (Input Validation Pass; Credential Check Not Tested) |
| OTP verification | OTP validation works (HTTP 400 on invalid format; HTTP 200 + JWT on valid OTP) | Missing fields & non-4-digit OTP (`"12"`, `"abcd"`) rejected with HTTP 400; DB-backed OTP check blocked (HTTP 500 without DB) | Partial Pass (Format Validation Pass; DB Verification Not Tested) |
| Logout | Session invalidated (`200` + cookie cleared) | Without token/cookie: HTTP 200 `{"success":true,"message":"Signed out successfully."}` + `Set-Cookie` clearing `soc_refresh_token`; with `refreshToken` body (DB delete attempted): HTTP 500 `{"success":false,"error":"Logout failed."}` | Partial Pass (Stateless Clear Pass; DB Revocation Blocked by DB) |

---

## 5. Detailed Endpoint Test Cases & Observed Results

| # | Endpoint | Method | Test Scenario | Expected Response | Actual Observed Response | Status |
|---|---|---|---|---|---|---|
| 1 | `/api/health` | `GET` | Server health check without PostgreSQL `.env` | HTTP `503` when DB disconnected (`{"status":"error","database":"disconnected"}`) | HTTP `503` `{"status":"error","database":"disconnected"}` | Pass |
| 2 | `/api/auth/login` | `POST` | Missing `email` field | HTTP `400` `{"success":false,"error":"Email is required."}` | HTTP `400` `{"success":false,"error":"Email is required."}` | Pass |
| 3 | `/api/auth/login` | `POST` | Missing `password` field | HTTP `400` `{"success":false,"error":"Password is required."}` | HTTP `400` `{"success":false,"error":"Password is required."}` | Pass |
| 4 | `/api/auth/login` | `POST` | Valid payload structure with no DB connection | HTTP `200` (`requiresOtp: true`) or `401` when DB is active | HTTP `500` `{"success":false,"error":"An internal error occurred. Please try again."}` | Not Tested (DB Unavailable) |
| 5 | `/api/auth/verify-otp` | `POST` | Missing `otp` field | HTTP `400` `{"success":false,"error":"Email and OTP are required."}` | HTTP `400` `{"success":false,"error":"Email and OTP are required."}` | Pass |
| 6 | `/api/auth/verify-otp` | `POST` | Short OTP (`"12"`, less than 4 digits) | HTTP `400` `{"success":false,"error":"OTP must be exactly 4 digits."}` | HTTP `400` `{"success":false,"error":"OTP must be exactly 4 digits."}` | Pass |
| 7 | `/api/auth/verify-otp` | `POST` | Non-numeric OTP (`"abcd"`) | HTTP `400` `{"success":false,"error":"OTP must be exactly 4 digits."}` | HTTP `400` `{"success":false,"error":"OTP must be exactly 4 digits."}` | Pass |
| 8 | `/api/auth/verify-otp` | `POST` | Valid 4-digit OTP format with no DB connection | HTTP `200` with `accessToken` or `401` invalid OTP when DB is active | HTTP `500` `{"success":false,"error":"An internal error occurred. Please try again."}` | Not Tested (DB Unavailable) |
| 9 | `/api/auth/resend-otp` | `POST` | Missing `email` field | HTTP `400` `{"success":false,"error":"Email is required."}` | HTTP `400` `{"success":false,"error":"Email is required."}` | Pass |
| 10 | `/api/auth/resend-otp` | `POST` | Valid payload (`email`, `purpose: "LOGIN"`) with no DB connection | HTTP `200` or `429` cooldown when DB is active | HTTP `500` `{"success":false,"error":"Failed to resend verification code. Please try again."}` | Not Tested (DB Unavailable) |
| 11 | `/api/auth/logout` | `POST` | Logout without token or cookie | HTTP `200` `{"success":true,"message":"Signed out successfully."}` and cookie cleared | HTTP `200` `{"success":true,"message":"Signed out successfully."}` (`Set-Cookie: soc_refresh_token=; ...`) | Pass |
| 12 | `/api/auth/logout` | `POST` | Logout with `refreshToken` in body (triggers DB `DELETE`) without DB | HTTP `200` `{"success":true,"message":"Signed out successfully."}` when DB is active | HTTP `500` `{"success":false,"error":"Logout failed."}` (and `Set-Cookie` header still sent) | Fail (Blocked by DB; Cookie Warning Noted) |
| 13 | `/api/auth/forgot-password` | `POST` | Missing `email` field | HTTP `400` `{"success":false,"error":"Email is required."}` | HTTP `400` `{"success":false,"error":"Email is required."}` | Pass |
| 14 | `/api/auth/forgot-password` | `POST` | Valid `email` payload with no DB connection | HTTP `200` generic anti-enumeration message | HTTP `200` `{"success":true,"message":"If an account exists for this email, a verification code has been sent."}` (DB error logged server-side, swallowed in response) | Pass (Anti-Enumeration) / Not Tested (Email Dispatch) |
| 15 | `/api/auth/verify-reset-otp` | `POST` | Missing `otp` field | HTTP `400` `{"success":false,"error":"Email and OTP are required."}` | HTTP `400` `{"success":false,"error":"Email and OTP are required."}` | Pass |
| 16 | `/api/auth/verify-reset-otp` | `POST` | Invalid OTP format (`"99"`) | HTTP `400` `{"success":false,"error":"OTP must be exactly 4 digits."}` | HTTP `400` `{"success":false,"error":"OTP must be exactly 4 digits."}` | Pass |
| 17 | `/api/auth/reset-password` | `POST` | Missing `newPassword` field | HTTP `400` `{"success":false,"error":"Email, OTP, and new password are required."}` | HTTP `400` `{"success":false,"error":"Email, OTP, and new password are required."}` | Pass |
| 18 | `/api/auth/reset-password` | `POST` | Password shorter than 8 characters (`"short"`) | HTTP `400` `{"success":false,"error":"Password must be at least 8 characters."}` | HTTP `400` `{"success":false,"error":"Password must be at least 8 characters."}` | Pass |
| 19 | `/api/auth/reset-password` | `POST` | Mismatched `newPassword` and `confirmPassword` | HTTP `400` `{"success":false,"error":"Passwords do not match."}` | HTTP `400` `{"success":false,"error":"Passwords do not match."}` | Pass |
| 20 | `/api/auth/reset-password` | `POST` | Invalid non-4-digit OTP (`"12a4"`) | HTTP `400` `{"success":false,"error":"OTP must be exactly 4 digits."}` | HTTP `400` `{"success":false,"error":"OTP must be exactly 4 digits."}` | Pass |
| 21 | `/api/auth/reset-password` | `POST` | Valid payload format with no DB connection | HTTP `200` or `400` invalid/expired OTP when DB is active | HTTP `500` `{"success":false,"error":"Password reset failed. Please try again."}` | Not Tested (DB Unavailable) |
| 22 | `/api/auth/refresh` | `POST` | Missing refresh token cookie and body | HTTP `401` `{"success":false,"error":"Authentication required. No refresh token provided."}` | HTTP `401` `{"success":false,"error":"Authentication required. No refresh token provided."}` | Pass |
| 23 | `/api/security/events` | `GET` | Unauthenticated request (no Bearer JWT) | HTTP `401` `{"success":false,"error":"Authentication required. Please sign in."}` | HTTP `401` `{"success":false,"error":"Authentication required. Please sign in."}` | Pass |
| 24 | `/api/super-admin/clients` | `GET` | Unauthenticated request (no Bearer JWT) | HTTP `401` `{"success":false,"error":"Authentication required. Please sign in."}` | HTTP `401` `{"success":false,"error":"Authentication required. Please sign in."}` | Pass |
| 25 | `/api/nonexistent` | `GET` | Unknown route fallback | HTTP `404` `{"success":false,"error":"Endpoint not found."}` | HTTP `404` `{"success":false,"error":"Endpoint not found."}` | Pass |

---

## 6. Errors and Issues Identified

1. **Missing `.env` / PostgreSQL Connection Configuration (Environment Blocker):**
   - Without `.env` (`DATABASE_URL` and `JWT_SECRET`), `pg` fails with `SASL: SCRAM-SERVER-FIRST-MESSAGE: client password must be a string`.
   - `/api/health` gracefully reports HTTP `503` (`database: "disconnected"`), and all pre-DB input validation endpoints work properly, but end-to-end authentication, OTP issuance/verification, refresh token rotation, and password persistence could not be executed.
2. **Express `res.clearCookie` Deprecation Warning (`src/routes/auth.js:716` & `725`):**
   - During `POST /api/auth/logout`, Express logged:
     `express deprecated res.clearCookie: Passing "options.maxAge" is deprecated. In v5.0.0 of Express, this option will be ignored, as res.clearCookie will automatically set cookies to expire immediately.`
   - Observed `Set-Cookie` header in response:
     `soc_refresh_token=; Max-Age=604800; Path=/; Expires=Wed, 09 Dec 2026 06:52:30 GMT; HttpOnly; SameSite=Lax`
   - Passing `maxAge` from `getRefreshCookieOptions(true)` into `res.clearCookie(...)` causes a future `Expires` / `Max-Age=604800` attribute instead of omitting `maxAge` so the cookie expires immediately.
3. **Silent DB Failure on `POST /api/auth/forgot-password` (`src/routes/auth.js:791-794`):**
   - When the database query failed (`SASL` error), `/api/auth/forgot-password` caught the error and still returned HTTP `200` with `{"success":true,"message":"If an account exists for this email, a verification code has been sent."}`. While intentional for anti-enumeration on missing emails, infrastructure/DB outages are masked as `200 OK` to API clients.
4. **Redundant Client Active Check in `POST /api/auth/verify-otp` (`src/routes/auth.js:385-391`):**
   - Line 385 already checks `!user.is_active || (user.client_id && user.client_is_active === false)` and returns `'Your account has been disabled.'`, making the subsequent check on line 389 (`CLIENT_INACTIVE_MSG`) unreachable.

---

## 7. Sanitized Testing Evidence

### Server Startup Output (`npm run dev`)

```text
> soc-server@1.0.0 dev
> node scripts/devLauncher.js

[DevLauncher] Port 3001 is free. Launching Nodemon development server...
[nodemon] 3.1.14
[nodemon] starting `node src/app.js`
[Server] ❌ Database connection unavailable during startup: SASL: SCRAM-SERVER-FIRST-MESSAGE: client password must be a string
[Server] /api/health will report HTTP 503 (database: disconnected) until PostgreSQL is reachable.
[CriticalIncidentService] 🚀 Critical Incident 60-Second Honeypot Response Worker initialized (10s sweep active).

══════════════════════════════════════════════
  SOC CoPilot Authentication Server
  Port    : 3001
  Env     : development
  Frontend: http://localhost:5173
══════════════════════════════════════════════
```

### Sample Sanitized HTTP Request & Response Evidence

```http
GET /api/health HTTP/1.1
Host: localhost:3001

HTTP/1.1 503 Service Unavailable
Content-Type: application/json

{"status":"error","database":"disconnected"}
```

```http
POST /api/auth/login HTTP/1.1
Host: localhost:3001
Content-Type: application/json

{"email":"testuser@example.com"}

HTTP/1.1 400 Bad Request
Content-Type: application/json

{"success":false,"error":"Password is required."}
```

```http
POST /api/auth/verify-otp HTTP/1.1
Host: localhost:3001
Content-Type: application/json

{"email":"testuser@example.com","otp":"abcd"}

HTTP/1.1 400 Bad Request
Content-Type: application/json

{"success":false,"error":"OTP must be exactly 4 digits."}
```

```http
POST /api/auth/logout HTTP/1.1
Host: localhost:3001
Content-Type: application/json

{}

HTTP/1.1 200 OK
Content-Type: application/json
Set-Cookie: soc_refresh_token=; Max-Age=604800; Path=/; Expires=Wed, 09 Dec 2026 06:52:29 GMT; HttpOnly; SameSite=Lax

{"success":true,"message":"Signed out successfully."}
```

```http
POST /api/auth/reset-password HTTP/1.1
Host: localhost:3001
Content-Type: application/json

{"email":"testuser@example.com","otp":"0000","newPassword":"NewPassword123!","confirmPassword":"DifferentPassword123!"}

HTTP/1.1 400 Bad Request
Content-Type: application/json

{"success":false,"error":"Passwords do not match."}
```
