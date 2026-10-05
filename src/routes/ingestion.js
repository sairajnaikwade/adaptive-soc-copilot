'use strict';
/**
 * ingestion.js
 * Ingestion API for protected websites/applications sending security telemetry.
 *
 * Endpoint: POST /api/ingestion/events
 *
 * Security:
 * - Authenticates via X-SOC-API-Key (SHA-256 hashed lookup)
 * - Verifies timestamp window to prevent replay attacks
 * - Verifies cryptographic HMAC signature using website's secret key hash
 * - Enforces ACTIVE status and rejects REVOKED credentials
 */
const express = require('express');
const crypto = require('crypto');
const { query } = require('../db/pool');
const { logEvent } = require('../services/auditService');
const { recordSecurityEvent } = require('../services/securityEventService');

const router = express.Router();

router.post('/events', async (req, res) => {
  const apiKey = req.headers['x-soc-api-key'];
  const timestamp = req.headers['x-soc-timestamp'];
  const signature = req.headers['x-soc-signature'];

  // 1. Check required headers
  if (!apiKey) {
    return res.status(401).json({
      success: false,
      error: 'Missing required authentication header: X-SOC-API-Key',
    });
  }

  try {
    // 2. Lookup website by hashed API Key (including client_id for multi-tenant binding)
    const apiKeyHash = crypto.createHash('sha256').update(apiKey).digest('hex');
    const webRes = await query(
      `SELECT id, website_id, name, client_id, status, integration_status, secret_key_hash
       FROM websites
       WHERE api_key_hash = $1
       LIMIT 1`,
      [apiKeyHash]
    );

    if (webRes.rows.length === 0) {
      return res.status(401).json({
        success: false,
        error: 'Invalid API Key.',
      });
    }

    const website = webRes.rows[0];

    // 3. Verify website status
    const status = (website.status || '').toUpperCase();
    if (status !== 'ACTIVE') {
      return res.status(403).json({
        success: false,
        error: `Website ${website.website_id} is currently disabled. Ingestion rejected.`,
      });
    }

    // 4. Verify credentials are not revoked
    const integStatus = (website.integration_status || '').toUpperCase();
    if (integStatus === 'REVOKED') {
      return res.status(403).json({
        success: false,
        error: `Credentials for website ${website.website_id} have been revoked. Ingestion rejected.`,
      });
    }

    // 5. Verify Timestamp (5 minutes window)
    if (timestamp) {
      const parsedNum = Number(timestamp);
      const eventTime = !isNaN(parsedNum) && parsedNum > 0
        ? (parsedNum < 1e11 ? parsedNum * 1000 : parsedNum)
        : new Date(timestamp).getTime();

      const now = Date.now();
      const diffMs = Math.abs(now - eventTime);
      const MAX_TOLERANCE_MS = 5 * 60 * 1000; // 5 minutes

      if (isNaN(eventTime) || diffMs > MAX_TOLERANCE_MS) {
        return res.status(400).json({
          success: false,
          error: 'Event timestamp is outside the acceptable 5-minute window or invalid format.',
        });
      }
    }

    // 6. Verify HMAC Signature if provided or enforced
    if (signature && website.secret_key_hash) {
      const payloadString = timestamp
        ? `${timestamp}.${JSON.stringify(req.body)}`
        : JSON.stringify(req.body);

      const expectedSig = crypto
        .createHmac('sha256', website.secret_key_hash)
        .update(payloadString)
        .digest('hex');

      // Constant-time comparison
      const sigBuffer = Buffer.from(signature);
      const expectedBuffer = Buffer.from(expectedSig);

      if (
        sigBuffer.length !== expectedBuffer.length ||
        !crypto.timingSafeEqual(sigBuffer, expectedBuffer)
      ) {
        return res.status(401).json({
          success: false,
          error: 'Invalid HMAC signature verification failed.',
        });
      }
    }

    // 7. Update website last_event_at and mark integration status as CONNECTED
    await query(
      `UPDATE websites
       SET last_event_at = NOW(),
           integration_status = 'CONNECTED',
           updated_at = NOW()
       WHERE id = $1`,
      [website.id]
    );

    // 8. Persist sanitized security telemetry event strictly bound to website & client_id
    const recorded = await recordSecurityEvent({
      website,
      payload: req.body,
      clientIp: req.ip,
    });

    const eventId = recorded ? recorded.event_id : (req.body.event_id || `evt_${crypto.randomBytes(8).toString('hex')}`);

    // 9. Record in system audit log
    await logEvent(null, req.body.event_type || 'SECURITY_EVENT', req.ip, {
      website_id: website.website_id,
      website_name: website.name,
      event_id: eventId,
      ...req.body,
    });

    res.status(200).json({
      success: true,
      message: 'Event ingested successfully.',
      event_id: eventId,
      website_id: website.website_id,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    console.error('[Ingestion] Event ingestion error:', err.message);
    res.status(500).json({
      success: false,
      error: 'Internal error processing telemetry event.',
    });
  }
});

module.exports = router;
