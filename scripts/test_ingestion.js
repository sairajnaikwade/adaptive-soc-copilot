'use strict';
/**
 * test_ingestion.js
 *
 * DEVELOPMENT-ONLY test utility for verifying the SOC Telemetry Ingestion API.
 *
 * Requirements:
 *   - Reads credentials & configuration from environment variables:
 *       SOC_TEST_API_KEY      (Required)
 *       SOC_TEST_SECRET       (Required)
 *       SOC_TEST_WEBSITE_ID   (Optional, defaults to WEB-002)
 *       SOC_TEST_BASE_URL     (Optional, e.g. https://harold-src-mixed-controllers.trycloudflare.com)
 *   - Uses exact same HMAC-SHA256 calculation and canonical format as ingestion.js
 *   - Sends event to POST ${SOC_TEST_BASE_URL}/api/ingestion/events
 *     (defaults to http://localhost:3001/api/ingestion/events)
 *   - Prints only safe diagnostic information (never secrets or signatures)
 *
 * Usage (PowerShell - Local):
 *   $env:SOC_TEST_API_KEY="sk_live_..."
 *   $env:SOC_TEST_SECRET="..."
 *   $env:SOC_TEST_WEBSITE_ID="WEB-002"
 *   node scripts/test_ingestion.js
 *
 * Usage (PowerShell - Cloudflare Tunnel):
 *   $env:SOC_TEST_BASE_URL="https://harold-src-mixed-controllers.trycloudflare.com"
 *   $env:SOC_TEST_API_KEY="sk_live_..."
 *   $env:SOC_TEST_SECRET="..."
 *   $env:SOC_TEST_WEBSITE_ID="WEB-002"
 *   node scripts/test_ingestion.js
 *
 * Usage (cmd - Cloudflare Tunnel):
 *   set SOC_TEST_BASE_URL=https://harold-src-mixed-controllers.trycloudflare.com
 *   set SOC_TEST_API_KEY=sk_live_...
 *   set SOC_TEST_SECRET=...
 *   set SOC_TEST_WEBSITE_ID=WEB-002
 *   node scripts/test_ingestion.js
 */

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });

async function runIngestionTest() {
  const apiKey = process.env.SOC_TEST_API_KEY;
  const secretKey = process.env.SOC_TEST_SECRET;
  const websiteId = process.env.SOC_TEST_WEBSITE_ID || 'WEB-002';

  // Configurable base URL: if SOC_TEST_BASE_URL is provided, use ${SOC_TEST_BASE_URL}/api/ingestion/events
  let endpointUrl = 'http://localhost:3001/api/ingestion/events';
  if (process.env.SOC_TEST_BASE_URL) {
    const cleanBase = process.env.SOC_TEST_BASE_URL.trim().replace(/\/+$/, '');
    endpointUrl = `${cleanBase}/api/ingestion/events`;
  } else if (process.env.SOC_INGESTION_ENDPOINT || process.env.SOC_TEST_ENDPOINT) {
    endpointUrl = process.env.SOC_INGESTION_ENDPOINT || process.env.SOC_TEST_ENDPOINT;
  }

  if (!apiKey || !secretKey) {
    console.error('❌ Missing required environment variables.\n');
    console.error('Please configure the following environment variables:');
    console.error('  SOC_TEST_API_KEY      - The API Key returned upon website registration');
    console.error('  SOC_TEST_SECRET       - The Secret Key returned upon website registration');
    console.error('  SOC_TEST_WEBSITE_ID   - Website ID (defaults to WEB-002)');
    console.error('  SOC_TEST_BASE_URL     - Optional Base URL (e.g. https://harold-src-mixed-controllers.trycloudflare.com)\n');
    console.error('Example (PowerShell):');
    console.error('  $env:SOC_TEST_BASE_URL="https://harold-src-mixed-controllers.trycloudflare.com"');
    console.error('  $env:SOC_TEST_API_KEY="sk_live_your_api_key"');
    console.error('  $env:SOC_TEST_SECRET="your_secret_key"');
    console.error('  $env:SOC_TEST_WEBSITE_ID="WEB-002"');
    console.error('  node scripts/test_ingestion.js\n');
    process.exit(1);
  }

  const burstCount = Math.max(1, parseInt(process.env.SOC_TEST_BURST_COUNT || '1', 10));
  const hmacSecretKey = crypto.createHash('sha256').update(secretKey.trim()).digest('hex');

  console.log(`\n══════════════════════════════════════════════════════════`);
  console.log(`  SOC Ingestion Test — Sending ${burstCount} Event(s)`);
  console.log(`  Target Endpoint : ${endpointUrl}`);
  console.log(`  Website ID      : ${websiteId}`);
  console.log(`  Source IP       : ${process.env.SOC_TEST_CLIENT_IP || '203.0.113.195'}`);
  console.log(`  Target User     : ${process.env.SOC_TEST_USER_ID || 'TEST-STUDENT-001'}`);
  console.log(`══════════════════════════════════════════════════════════\n`);

  for (let i = 1; i <= burstCount; i++) {
    const timestamp = (Date.now() + (i - 1) * 100).toString();
    const eventId = process.env.SOC_TEST_EVENT_ID
      ? `${process.env.SOC_TEST_EVENT_ID}-${i}`
      : `test-login-failure-${Date.now()}-${i}-${Math.random().toString(36).slice(2, 6)}`;

    const sampleEvent = {
      event_id: eventId,
      website_id: websiteId,
      event_type: process.env.SOC_TEST_EVENT_TYPE || 'LOGIN_FAILURE',
      user_id: process.env.SOC_TEST_USER_ID || 'TEST-STUDENT-001',
      ip_address: process.env.SOC_TEST_CLIENT_IP || '203.0.113.195',
      role: 'STUDENT',
      resource_type: 'AUTHENTICATION',
      endpoint: '/api/auth/login',
      method: 'POST',
      result: process.env.SOC_TEST_RESULT || 'FAILURE',
      timestamp: new Date().toISOString(),
    };

    const payloadString = JSON.stringify(sampleEvent);
    const canonicalMessage = `${timestamp}.${payloadString}`;
    const signature = crypto
      .createHmac('sha256', hmacSecretKey)
      .update(canonicalMessage)
      .digest('hex');

    const url = new URL(endpointUrl);
    const isHttps = url.protocol === 'https:';
    const clientModule = isHttps ? https : http;

    const headers = {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(payloadString),
      'X-SOC-API-Key': apiKey.trim(),
      'X-SOC-Timestamp': timestamp,
      'X-SOC-Signature': signature,
    };

    const reqOptions = {
      hostname: url.hostname,
      port: url.port || (isHttps ? 443 : 80),
      path: url.pathname + (url.search || ''),
      method: 'POST',
      headers,
    };

    await new Promise((resolve) => {
      const req = clientModule.request(reqOptions, (res) => {
        let responseBody = '';
        res.on('data', (chunk) => { responseBody += chunk; });
        res.on('end', () => {
          console.log(`[${i}/${burstCount}] Event: ${eventId} -> HTTP ${res.statusCode}`);
          try {
            const parsed = JSON.parse(responseBody);
            if (parsed.success) {
              console.log(`      ✅ Status: Ingested (${parsed.event_id || eventId})`);
            } else {
              console.log(`      ❌ Status: ${parsed.error || 'Failed'}`);
            }
          } catch {
            console.log(`      Response: ${responseBody.slice(0, 80)}`);
          }
          resolve();
        });
      });

      req.on('error', (err) => {
        console.error(`[${i}/${burstCount}] Request Error: ${err.message}`);
        resolve();
      });

      req.write(payloadString);
      req.end();
    });

    if (i < burstCount) {
      await new Promise(r => setTimeout(r, 200));
    }
  }

  console.log(`\n✨ Finished dispatching ${burstCount} telemetry events.`);
}

runIngestionTest();
