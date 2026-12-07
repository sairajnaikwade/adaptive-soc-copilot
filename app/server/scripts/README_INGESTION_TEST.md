# SOC Ingestion API Local Testing Guide

This guide explains how to use the development test utility [`test_ingestion.js`](file:///c:/Users/saideep/Desktop/SOC/soc-server/scripts/test_ingestion.js) to test the SOC Ingestion API (`POST /api/ingestion/events`) locally before deploying Cloudflare tunnels or connecting the external College ERP.

---

## 1. Authentication & HMAC Verification Architecture

When a website is registered:
1. Super Admin receives:
   - **Website ID**: e.g., `WEB-002`
   - **API Key**: `sk_live_<hex>` (Stored in database as `SHA-256(API Key)`)
   - **Secret Key**: `<64-char hex>` (Stored in database as `SHA-256(Secret Key)`)
2. For every ingested event:
   - **Header `X-SOC-API-Key`**: Raw API Key (`sk_live_...`)
   - **Header `X-SOC-Timestamp`**: Current timestamp (Unix epoch in milliseconds or ISO format, verified within $\pm 5$ minute window)
   - **Header `X-SOC-Signature`**: HMAC-SHA256 signature calculated over `${timestamp}.${JSON.stringify(payload)}` using `SHA-256(Secret Key)` as the HMAC secret key.

---

## 2. Configuration & Usage

Set the environment variables for your registered website and run the test script.

### PowerShell (Windows) — With Cloudflare Tunnel
```powershell
$env:SOC_TEST_BASE_URL="https://harold-src-mixed-controllers.trycloudflare.com"
$env:SOC_TEST_API_KEY="sk_live_YOUR_ACTUAL_API_KEY"
$env:SOC_TEST_SECRET="YOUR_ACTUAL_SECRET_KEY"
$env:SOC_TEST_WEBSITE_ID="WEB-002"

node scripts/test_ingestion.js
```

### PowerShell (Windows) — Local Server
```powershell
$env:SOC_TEST_API_KEY="sk_live_YOUR_ACTUAL_API_KEY"
$env:SOC_TEST_SECRET="YOUR_ACTUAL_SECRET_KEY"
$env:SOC_TEST_WEBSITE_ID="WEB-002"

node scripts/test_ingestion.js
```

### Command Prompt (cmd) — With Cloudflare Tunnel
```cmd
set SOC_TEST_BASE_URL=https://harold-src-mixed-controllers.trycloudflare.com
set SOC_TEST_API_KEY=sk_live_YOUR_ACTUAL_API_KEY
set SOC_TEST_SECRET=YOUR_ACTUAL_SECRET_KEY
set SOC_TEST_WEBSITE_ID=WEB-002

node scripts/test_ingestion.js
```

### Git Bash / Linux / macOS
```bash
export SOC_TEST_API_KEY="sk_live_YOUR_ACTUAL_API_KEY"
export SOC_TEST_SECRET="YOUR_ACTUAL_SECRET_KEY"
export SOC_TEST_WEBSITE_ID="WEB-002"

node scripts/test_ingestion.js
```

---

## 3. Expected Output

When run against the running server, the output strictly shows safe metadata (no credentials or signatures are printed):

```text
SOC ingestion test
Website: WEB-002
Event: LOGIN_FAILURE
HTTP Status: 200
Response: {
  "success": true,
  "message": "Event ingested successfully.",
  "event_id": "test-login-failure-001",
  "website_id": "WEB-002",
  "timestamp": "2026-09-30T15:20:00.000Z"
}
```

---

## 4. Verification Checkpoints

1. **HTTP 200 Response**: The ingestion endpoint accepted the request.
2. **Status Update**: In `websites` table, `integration_status` transitions to `CONNECTED` and `last_event_at` is updated to current time.
3. **Audit Log**: The telemetry event is stored in the `audit_logs` table.
