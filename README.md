# SOC CoPilot Server — Quick Start

## Prerequisites

- Node.js 18+
- PostgreSQL 14+ running locally

## 1. Configure environment

```bash
cp .env.example .env
```

Edit `.env` and fill in:

| Variable | Description |
|----------|-------------|
| `DATABASE_URL` | PostgreSQL connection string |
| `JWT_SECRET` | 64+ char random string |
| `SMTP_USER` | Your Gmail address |
| `SMTP_PASSWORD` | Gmail App Password (16 chars) |

**Generate a JWT secret:**
```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```

**Gmail App Password setup:**
1. Enable 2-Step Verification at https://myaccount.google.com/security
2. Go to https://myaccount.google.com/apppasswords
3. Create a new app password → copy the 16-character code
4. Paste into `SMTP_PASSWORD` in `.env`

## 2. Create PostgreSQL database

```sql
-- In psql or pgAdmin:
CREATE DATABASE soc_copilot;
```

## 3. Run database migration

```bash
npm run migrate
```

This creates all 6 tables:
- `clients` — organizations using SOC CoPilot
- `users` — platform users with roles
- `websites` — client websites being monitored
- `otp_verifications` — OTP hashes + expiry tracking
- `refresh_tokens` — JWT refresh token store
- `audit_logs` — security event audit trail

## 4. Seed development accounts

```bash
npm run seed
```

Creates:

| Role | Email | Password |
|------|-------|----------|
| SUPER_ADMIN | superadmin@example.com | SuperAdmin@Dev2025! |
| ADMIN | admin@example.com | Admin@Dev2025! |
| ANALYST | analyst@example.com | Analyst@Dev2025! |

⚠️ **These are DEV-ONLY credentials. Change before any production use.**

## 5. Start the server

```bash
npm run dev       # Development (auto-restart)
npm start         # Production
```

Server starts on: http://localhost:3001

## API Endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/api/health` | None | Database + server health |
| POST | `/api/auth/login` | None | Verify credentials, send OTP |
| POST | `/api/auth/verify-otp` | None | Verify OTP, issue JWT |
| POST | `/api/auth/resend-otp` | None | Resend OTP (60s cooldown) |
| POST | `/api/auth/logout` | JWT | Logout |
| POST | `/api/auth/forgot-password` | None | Request password reset |
| POST | `/api/auth/reset-password` | None | Apply new password |

## Authentication Flow

```
POST /api/auth/login
  { email, password, loginType }
      ↓
  Verify credentials against PostgreSQL
      ↓
  Generate 6-digit OTP via crypto.randomBytes
      ↓
  Hash OTP with bcrypt → store in otp_verifications
      ↓
  Send OTP via Gmail SMTP
      ↓
  { success: true, requiresOtp: true }

POST /api/auth/verify-otp
  { email, otp }
      ↓
  Find unexpired, unverified OTP record
      ↓
  bcrypt.compare(otp, otp_hash)
      ↓
  Mark OTP verified, update last_login_at
      ↓
  Issue JWT access token (15 min)
      ↓
  { accessToken, user: { id, name, email, role, clientId } }
```

## Security

- Passwords hashed with bcrypt (cost factor 12)
- OTPs hashed with bcrypt (cost factor 10)
- OTPs expire after 5 minutes
- Max 5 incorrect OTP attempts before invalidation
- 60-second cooldown between OTP resend requests
- Login rate limit: 10 req / 15 min / IP
- OTP rate limit: 5 req / 15 min / IP
- JWT access tokens: 15 min expiry
- CORS restricted to configured frontend origin
- Helmet security headers applied
- No credentials in source code
- Full audit log of all auth events
