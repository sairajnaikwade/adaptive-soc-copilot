'use strict';
/**
 * feeTamperingClassification.test.js
 * Automated regression tests for Fee Tampering Detection & Classification in SOC CoPilot.
 *
 * Scenarios:
 * 1. Student attempts PENDING -> PAID status modification (classified as FEE_STATUS_TAMPERING, CRITICAL, risk 90-96)
 * 2. Student attempts payment amount modification (classified as financial tampering, CRITICAL, risk 90-96)
 * 3. Normal student GET /api/fees (read-only, preserved as UNAUTHORIZED_ACCESS_ATTEMPT, HIGH baseline without CRITICAL/financial escalation)
 * 4. Authorized Admin fee status update (ADMIN role, authorized, no tampering alert)
 * 5. Direct FEE_STATUS_TAMPERING event ingestion from ERP
 * 6. Incident Creation and Auto-Block Exemption Policy
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
  classifyEventSeverity,
  detectFeeTamperingEvidence,
  normalizeEventPayload,
  isFinancialSecurityEventType,
} = require('../src/services/securityEventService');

const { evaluateDetectionRules } = require('../src/services/threatEngine');
const { evaluateUnifiedRisk } = require('../src/services/riskAssessmentService');

const MOCK_WEBSITE = {
  id: 'web-uuid-003',
  website_id: 'WEB-003',
  client_id: '38bb0a75-083c-45ee-820d-226b5d311dec',
  name: 'SSGM ERP',
  website_name: 'SSGM ERP',
  status: 'ACTIVE',
};

// =============================================================================
// Scenario 1: Student attempts PENDING -> PAID fee status modification
// =============================================================================
test('Scenario 1: Student attempts PENDING -> PAID fee status modification', async () => {
  // Typical ERP payload received when Student1 uses PUT /api/fees/:id
  const payload = {
    event_type: 'UNAUTHORIZED_ACCESS_ATTEMPT',
    path: '/api/fees/278b4bdb-7f26-4ce1-8075-4a04fb963514',
    endpoint: '/api/fees/278b4bdb-7f26-4ce1-8075-4a04fb963514',
    method: 'PUT',
    actor: {
      role: 'STUDENT',
      email: 'student1@college.edu',
      user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
    },
    target: {
      role: 'STUDENT',
      email: 'student1@college.edu',
      user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
    },
    attempted_status: 'PAID',
    previous_status: 'PENDING',
    access_context: {
      resource: 'FEES',
      operation: 'PUT',
      requested_role: 'ADMIN',
      requested_identity: 'admin1@college.edu',
    },
    actionAttempted: 'ACCESS_ADMIN_FEES',
    security: {
      result: 'DENIED',
      detection_reason: 'STUDENT account accessed ADMIN resource (fees) without authorization in vulnerable demo mode.',
    },
    result: 'DENIED',
  };

  // 1. Evidence check
  const hasEvidence = detectFeeTamperingEvidence(payload, payload.endpoint, payload.method, payload.actor.role, payload.access_context);
  assert.equal(hasEvidence, true, 'Should detect concrete fee status tampering evidence');

  // 2. Normalization
  const norm = normalizeEventPayload(payload, '198.51.100.50');
  assert.ok(!norm.error, `Normalization error: ${norm.error}`);

  // Must be promoted to dedicated financial event type
  assert.equal(norm.event.eventType, 'FEE_STATUS_TAMPERING', 'Event type must be FEE_STATUS_TAMPERING');
  assert.equal(norm.event.method, 'PUT');
  assert.equal(norm.event.endpoint, '/api/fees/278b4bdb-7f26-4ce1-8075-4a04fb963514');

  // Forensic evidence capture
  assert.equal(norm.event.metadata.category, 'FINANCIAL_INTEGRITY');
  assert.equal(norm.event.metadata.fee_id, '278b4bdb-7f26-4ce1-8075-4a04fb963514', 'Fee ID must be extracted from URL path');
  assert.equal(norm.event.metadata.previous_status, 'PENDING');
  assert.equal(norm.event.metadata.attempted_status, 'PAID');
  assert.equal(norm.event.metadata.original_event_type, 'UNAUTHORIZED_ACCESS_ATTEMPT', 'Original event type preserved');
  assert.equal(norm.event.metadata.preserves_unauthorized_access_attempt, true);
  assert.equal(norm.event.metadata.auto_block_exempt, true);

  // 3. Severity Classification
  const severity = await classifyEventSeverity('38bb0a75-083c-45ee-820d-226b5d311dec', norm.event.eventType, 'DENIED', norm.event.userId, '198.51.100.50');
  assert.equal(severity, 'CRITICAL', 'Severity must be CRITICAL');

  // 4. Threat Engine Detection Rule Execution
  const rules = await evaluateDetectionRules({
    website: MOCK_WEBSITE,
    eventType: norm.event.eventType,
    result: norm.event.result,
    userId: norm.event.userId,
    ipAddress: '198.51.100.50',
    endpoint: norm.event.endpoint,
    method: norm.event.method,
    metadata: norm.event.metadata,
  });

  const ruleFired = rules.find((r) => r.ruleId === 'RULE_FEE_STATUS_TAMPERING');
  assert.ok(ruleFired, 'RULE_FEE_STATUS_TAMPERING must fire');
  assert.equal(ruleFired.severity, 'CRITICAL');
  assert.equal(ruleFired.evidence.category, 'FINANCIAL_INTEGRITY');
  assert.equal(ruleFired.evidence.feeId, '278b4bdb-7f26-4ce1-8075-4a04fb963514');
  assert.equal(ruleFired.evidence.previousStatus, 'PENDING');
  assert.equal(ruleFired.evidence.attemptedStatus, 'PAID');
  assert.equal(ruleFired.evidence.autoBlockExempt, true);

  // 5. Risk Assessment (must be strictly in 90-96 range)
  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: norm.event,
    triggeredRules: rules,
    failCount15m: 0,
    failCount5m: 0,
    distinctIpsTargetingUser: 1,
  });

  assert.ok(risk.riskScore >= 90 && risk.riskScore <= 96, `Risk score ${risk.riskScore} must be in 90-96 range`);
  assert.equal(risk.severity, 'CRITICAL');
  assert.equal(risk.recommendedResponse, 'ISOLATE_ACCOUNT_MANUAL_REVIEW');
});

// =============================================================================
// Scenario 2: Student attempts payment amount modification
// =============================================================================
test('Scenario 2: Student attempts payment amount modification', () => {
  const payload = {
    event_type: 'UNAUTHORIZED_ACCESS_ATTEMPT',
    path: '/api/fees/278b4bdb-7f26-4ce1-8075-4a04fb963514',
    method: 'PUT',
    actor: {
      role: 'STUDENT',
      email: 'student1@college.edu',
      user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
    },
    previous_amount: 65000,
    attempted_amount: 5000,
    paid_amount: 5000,
    outstanding_amount: 0,
    actionAttempted: 'ACCESS_ADMIN_FEES',
    security: {
      result: 'DENIED',
      detection_reason: 'STUDENT account modified payment amount on fee record without authorization.',
    },
  };

  // Normalization
  const norm = normalizeEventPayload(payload, '198.51.100.50');
  assert.ok(!norm.error, `Unexpected error: ${norm.error}`);
  assert.ok(
    norm.event.eventType === 'UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION' || norm.event.eventType === 'FEE_STATUS_TAMPERING',
    `Expected financial event type, got ${norm.event.eventType}`
  );
  assert.equal(norm.event.metadata.category, 'FINANCIAL_INTEGRITY');
  assert.equal(norm.event.metadata.fee_id, '278b4bdb-7f26-4ce1-8075-4a04fb963514');
  assert.equal(norm.event.metadata.previous_amount, 65000);
  assert.equal(norm.event.metadata.attempted_amount, 5000);

  // Risk Score check (90-96)
  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: norm.event,
    triggeredRules: [],
    failCount15m: 0,
    failCount5m: 0,
  });

  assert.ok(risk.riskScore >= 90 && risk.riskScore <= 96, `Risk score ${risk.riskScore} must be in 90-96`);
  assert.equal(risk.severity, 'CRITICAL');
});

// =============================================================================
// Scenario 3: Normal student GET /api/fees (Read-only, benign, preserved)
// =============================================================================
test('Scenario 3: Normal student GET /api/fees (read-only, does not classify as fee tampering)', async () => {
  const payload = {
    event_type: 'UNAUTHORIZED_ACCESS_ATTEMPT',
    path: '/api/fees',
    method: 'GET',
    actor: {
      role: 'STUDENT',
      email: 'student1@college.edu',
      user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
    },
    result: 'ALLOWED',
  };

  // 1. Evidence check must be false
  const hasEvidence = detectFeeTamperingEvidence(payload, payload.path, payload.method, payload.actor.role);
  assert.equal(hasEvidence, false, 'Read-only GET must not be classified as fee tampering');

  // 2. Normalization must preserve UNAUTHORIZED_ACCESS_ATTEMPT
  const norm = normalizeEventPayload(payload, '198.51.100.50');
  assert.equal(norm.event.eventType, 'UNAUTHORIZED_ACCESS_ATTEMPT', 'Must remain generic event type');
  assert.notEqual(norm.event.metadata.category, 'FINANCIAL_INTEGRITY');

  // 3. Security policy preserves HIGH severity for UNAUTHORIZED_ACCESS_ATTEMPT even when ALLOWED,
  //    without escalating a read-only GET to CRITICAL financial tampering.
  const severity = await classifyEventSeverity('38bb0a75-083c-45ee-820d-226b5d311dec', norm.event.eventType, 'ALLOWED', norm.event.userId, '198.51.100.50');
  assert.equal(severity, 'HIGH', 'UNAUTHORIZED_ACCESS_ATTEMPT must preserve HIGH severity');
  assert.notEqual(severity, 'CRITICAL', 'Read-only student GET must not escalate to CRITICAL');

  // 4. No financial rules trigger
  const rules = await evaluateDetectionRules({
    website: MOCK_WEBSITE,
    eventType: norm.event.eventType,
    result: norm.event.result,
    userId: norm.event.userId,
    ipAddress: '198.51.100.50',
    endpoint: norm.event.endpoint,
    method: norm.event.method,
    metadata: norm.event.metadata,
  });

  const feeRule = rules.find((r) => (r.ruleId || '').includes('FEE'));
  assert.ok(!feeRule, 'No fee tampering rules should trigger on GET /api/fees');
});

// =============================================================================
// Scenario 4: Authorized Admin fee status update (Legitimate admin action)
// =============================================================================
test('Scenario 4: Authorized Admin fee status update (Authorized role, no tampering alert)', async () => {
  const payload = {
    event_type: 'FEE_STATUS_UPDATE',
    path: '/api/fees/278b4bdb-7f26-4ce1-8075-4a04fb963514',
    method: 'PUT',
    actor: {
      role: 'ADMIN',
      email: 'admin1@college.edu',
      user_id: 'admin-uuid-001',
    },
    previous_status: 'PENDING',
    attempted_status: 'PAID',
    result: 'SUCCESS',
  };

  // 1. Evidence check must be false for ADMIN
  const hasEvidence = detectFeeTamperingEvidence(payload, payload.path, payload.method, payload.actor.role);
  assert.equal(hasEvidence, false, 'Authorized Admin actions must not trigger fee tampering');

  // 2. Normalization
  const norm = normalizeEventPayload(payload, '198.51.100.50');
  assert.notEqual(norm.event.eventType, 'FEE_STATUS_TAMPERING', 'Admin update must not become FEE_STATUS_TAMPERING');

  // 3. Rules check: no tampering alert
  const rules = await evaluateDetectionRules({
    website: MOCK_WEBSITE,
    eventType: norm.event.eventType,
    result: norm.event.result,
    userId: norm.event.userId,
    ipAddress: '198.51.100.50',
    endpoint: norm.event.endpoint,
    method: norm.event.method,
    metadata: norm.event.metadata,
  });

  const feeRule = rules.find((r) => r.ruleId === 'RULE_FEE_STATUS_TAMPERING');
  assert.ok(!feeRule, 'Admin fee update must not trigger RULE_FEE_STATUS_TAMPERING');
});

// =============================================================================
// Scenario 5: Direct FEE_STATUS_TAMPERING event ingestion
// =============================================================================
test('Scenario 5: Direct FEE_STATUS_TAMPERING event ingestion from ERP', async () => {
  const directPayload = {
    event_type: 'FEE_STATUS_TAMPERING',
    fee_id: 'FEE-2026-0099',
    student_id: 'STU-101',
    actor: {
      user_id: 'STU-101',
      role: 'STUDENT',
      email: 'student1@college.edu',
    },
    previous_status: 'PENDING',
    attempted_status: 'PAID',
    previous_amount: 0,
    attempted_amount: 65000,
    endpoint: '/api/fees/278b4bdb-7f26-4ce1-8075-4a04fb963514',
    method: 'PUT',
    result: 'DENIED',
  };

  assert.ok(isFinancialSecurityEventType('FEE_STATUS_TAMPERING'));

  const norm = normalizeEventPayload(directPayload, '198.51.100.50');
  assert.equal(norm.event.eventType, 'FEE_STATUS_TAMPERING');
  assert.equal(norm.event.metadata.category, 'FINANCIAL_INTEGRITY');
  assert.equal(norm.event.metadata.fee_id, 'FEE-2026-0099');

  const rules = await evaluateDetectionRules({
    website: MOCK_WEBSITE,
    eventType: norm.event.eventType,
    result: norm.event.result,
    userId: norm.event.userId,
    ipAddress: '198.51.100.50',
    endpoint: norm.event.endpoint,
    method: norm.event.method,
    metadata: norm.event.metadata,
  });

  const ruleFired = rules.find((r) => r.ruleId === 'RULE_FEE_STATUS_TAMPERING');
  assert.ok(ruleFired, 'Direct FEE_STATUS_TAMPERING event must trigger RULE_FEE_STATUS_TAMPERING');
  assert.equal(ruleFired.severity, 'CRITICAL');
});
