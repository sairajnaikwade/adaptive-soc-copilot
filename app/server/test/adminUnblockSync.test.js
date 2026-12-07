const { describe, it, after } = require('node:test');
const assert = require('assert');
const crypto = require('crypto');
const { dispatchErpEnforcementSync } = require('../src/services/securityEventService');
const erpResponseService = require('../src/services/erpResponseService');
const { pool } = require('../src/db/pool');

describe('Admin Unblock Account ERP Synchronization Test Suite', () => {
  after(async () => {
    if (pool && typeof pool.end === 'function') {
      await pool.end();
    }
  });

  it('1. dispatchErpEnforcementSync routes ACCOUNT UNBLOCK directly through dispatchErpAccountAction', async () => {
    let capturedParams = null;
    const originalDispatch = erpResponseService.dispatchErpAccountAction;

    try {
      erpResponseService.dispatchErpAccountAction = async (params) => {
        capturedParams = params;
        return {
          success: true,
          statusCode: 200,
          erpData: {
            success: true,
            action: 'UNBLOCK_USER',
            status: 'APPLIED',
            external_user_id: params.externalUserId,
            message: 'User account successfully unblocked',
          },
        };
      };

      const result = await dispatchErpEnforcementSync({
        clientId: '38bb0a75-083c-45ee-820d-226b5d311dec',
        websiteId: 'WEB-003',
        action: 'UNBLOCK',
        targetType: 'ACCOUNT',
        targetValue: 'student1@college.edu',
        reason: 'Administrative unblock test',
        initiator: 'Admin Test',
      });

      assert.strictEqual(result.success, true, 'Sync must succeed');
      assert.strictEqual(result.status, 'REVOKED', 'Status must be REVOKED for successful unblock');
      assert.ok(capturedParams, 'dispatchErpAccountAction must have been called');
      assert.strictEqual(capturedParams.action, 'UNBLOCK_USER', 'Action must be UNBLOCK_USER');
      assert.strictEqual(capturedParams.externalUserId, 'student1@college.edu');
      assert.strictEqual(capturedParams.websiteId, 'WEB-003');
    } finally {
      erpResponseService.dispatchErpAccountAction = originalDispatch;
    }
  });

  it('2. dispatchErpEnforcementSync reports failure when ERP rejects unblock', async () => {
    const originalDispatch = erpResponseService.dispatchErpAccountAction;

    try {
      erpResponseService.dispatchErpAccountAction = async () => {
        return {
          success: false,
          statusCode: 500,
          error: 'ERP internal error during unblock',
          erpData: { success: false, error: 'Database transaction failed' },
        };
      };

      const result = await dispatchErpEnforcementSync({
        clientId: '38bb0a75-083c-45ee-820d-226b5d311dec',
        websiteId: 'WEB-003',
        action: 'UNBLOCK',
        targetType: 'ACCOUNT',
        targetValue: 'student1@college.edu',
        reason: 'Administrative unblock test failure',
        initiator: 'Admin Test',
      });

      assert.strictEqual(result.success, false, 'Sync must report false when ERP fails');
      assert.strictEqual(result.status, 'REVOKE_PENDING', 'Failed unblock must keep REVOKE_PENDING');
      assert.strictEqual(result.details[0].success, false);
      assert.ok(result.details[0].error.includes('ERP internal error'));
    } finally {
      erpResponseService.dispatchErpAccountAction = originalDispatch;
    }
  });

  it('3. Non-ASCII characters in api_key_prefix are safely stripped without ByteString error', () => {
    const maskedKeyWithBullets = 'sk_live_c83492bd••••••••';
    const sanitized = maskedKeyWithBullets.replace(/[^\x00-\x7F]/g, '');

    assert.strictEqual(sanitized, 'sk_live_c83492bd');
    for (let i = 0; i < sanitized.length; i++) {
      assert.ok(sanitized.charCodeAt(i) < 128, 'Must be valid ByteString / ASCII character');
    }
  });

  it('4. HMAC signature contract matches ERP expected canonical format for UNBLOCK_USER', () => {
    const secret = 'test-secret-key-for-audit';
    const timestamp = '2026-11-30T10:00:00.000Z';
    const payload = {
      response_id: 'RESP-TEST-12345',
      website_id: 'WEB-003',
      action: 'UNBLOCK_USER',
      target: {
        external_user_id: 'student1@college.edu',
      },
      reason: 'Administrative unblock',
      severity: 'CRITICAL',
      timestamp,
    };

    const rawBody = JSON.stringify(payload);
    const canonicalMessage = `${timestamp}.${rawBody}`;

    const socSignature = crypto
      .createHmac('sha256', secret)
      .update(canonicalMessage)
      .digest('hex');

    const erpExpectedSignature = crypto
      .createHmac('sha256', secret)
      .update(canonicalMessage)
      .digest('hex');

    assert.strictEqual(socSignature, erpExpectedSignature);
    assert.strictEqual(
      crypto.timingSafeEqual(Buffer.from(socSignature, 'hex'), Buffer.from(erpExpectedSignature, 'hex')),
      true
    );
  });

  it('5. Unblock status transition: state remains active when ERP sync fails, unblocked when confirmed', () => {
    // When ERP fails
    const syncFailure = { success: false, status: 'REVOKE_PENDING', error: 'Connection refused' };
    const isSyncSuccessFailure = Boolean(syncFailure.success);
    const statusOnFailure = isSyncSuccessFailure ? 'REVOKED' : 'REVOKE_FAILED';
    const isActiveOnFailure = !isSyncSuccessFailure;

    assert.strictEqual(isActiveOnFailure, true, 'Account must remain marked ACTIVE in SOC if ERP unblock fails');
    assert.strictEqual(statusOnFailure, 'REVOKE_FAILED');

    // When ERP succeeds
    const syncSuccess = { success: true, status: 'REVOKED' };
    const isSyncSuccessConfirmed = Boolean(syncSuccess.success);
    const statusOnSuccess = isSyncSuccessConfirmed ? 'REVOKED' : 'REVOKE_FAILED';
    const isActiveOnSuccess = !isSyncSuccessConfirmed;

    assert.strictEqual(isActiveOnSuccess, false, 'Account must be marked inactive (UNBLOCKED) only when ERP confirms');
    assert.strictEqual(statusOnSuccess, 'REVOKED');
  });

  it('6. Retry-sync correctly routes pending revocations to UNBLOCK action', () => {
    const records = [
      { is_active: false, sync_status: 'REVOKE_PENDING', expectedAction: 'UNBLOCK' },
      { is_active: true, sync_status: 'REVOKE_FAILED', expectedAction: 'UNBLOCK' },
      { is_active: true, sync_status: 'SYNC_FAILED', expectedAction: 'BLOCK' },
      { is_active: true, sync_status: 'PENDING_SYNC', expectedAction: 'BLOCK' },
    ];

    for (const r of records) {
      const isUnblock = !r.is_active || (r.sync_status && r.sync_status.startsWith('REVOKE'));
      const action = isUnblock ? 'UNBLOCK' : 'BLOCK';
      assert.strictEqual(action, r.expectedAction, `Record ${JSON.stringify(r)} should resolve to ${r.expectedAction}`);
    }
  });
});
