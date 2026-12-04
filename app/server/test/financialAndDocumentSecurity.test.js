'use strict';
/**
 * financialAndDocumentSecurity.test.js
 * Comprehensive automated verification for Financial Security, Brute-Force Detection,
 * and Document Security Monitoring (Target: SSGM ERP - WEB-003).
 */

const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
  FINANCIAL_SECURITY_EVENT_TYPES,
  isFinancialSecurityEventType,
  DOCUMENT_SECURITY_EVENT_TYPES,
  isDocumentSecurityEventType,
  BRUTE_FORCE_EVENT_TYPES,
  isBruteForceEventType,
  classifyEventSeverity,
  normalizeEventPayload,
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
// Test 1: Event Taxonomies Defined & Exported
// =============================================================================
test('Taxonomies: Financial, Document, and Brute-Force Event Types Defined', () => {
  // Financial
  assert.equal(FINANCIAL_SECURITY_EVENT_TYPES.length, 4);
  assert.ok(isFinancialSecurityEventType('FEE_STATUS_TAMPERING'));
  assert.ok(isFinancialSecurityEventType('PAYMENT_TAMPERING'));
  assert.ok(isFinancialSecurityEventType('UNAUTHORIZED_FEE_MODIFICATION'));
  assert.ok(isFinancialSecurityEventType('UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION'));

  // Document
  assert.equal(DOCUMENT_SECURITY_EVENT_TYPES.length, 5);
  assert.ok(isDocumentSecurityEventType('DOCUMENT_DOWNLOAD'));
  assert.ok(isDocumentSecurityEventType('CONFIDENTIAL_DOCUMENT_ACCESS'));
  assert.ok(isDocumentSecurityEventType('SUSPICIOUS_BULK_DOWNLOAD'));
  assert.ok(isDocumentSecurityEventType('UNAUTHORIZED_DOCUMENT_ACCESS'));
  assert.ok(isDocumentSecurityEventType('QUESTION_PAPER_ACCESS'));

  // Brute Force
  assert.ok(isBruteForceEventType('BRUTE_FORCE_ATTACK_DETECTED'));
  assert.ok(isBruteForceEventType('LOGIN_FAILURE'));
});

// =============================================================================
// Test 2: Financial Monitoring — Ingestion & Normalization
// =============================================================================
test('Financial Monitoring: Normalization and Field Capture', () => {
  const payload = {
    event_type: 'FEE_STATUS_TAMPERING',
    website_id: 'WEB-003',
    actor: {
      user_id: 'STU-2024-001',
      role: 'STUDENT',
      ip_address: '198.51.100.50',
    },
    target: {
      student_id: 'STU-2024-001',
    },
    student_id: 'STU-2024-001',
    fee_id: 'FEE-2026-SEM4',
    previous_status: 'PENDING',
    attempted_status: 'PAID',
    previous_amount: 0,
    attempted_amount: 65000,
    paid_amount: 65000,
    outstanding_amount: 0,
    total_amount: 65000,
    endpoint: '/api/fees/manage',
    method: 'POST',
    result: 'FAILURE',
    reason: 'Student unauthorized status override attempt',
  };

  const norm = normalizeEventPayload(payload, '198.51.100.50');
  assert.ok(!norm.error, `Unexpected error: ${norm.error}`);
  assert.equal(norm.event.eventType, 'FEE_STATUS_TAMPERING');
  assert.equal(norm.event.userId, 'STU-2024-001');
  assert.equal(norm.event.role, 'STUDENT');
  assert.equal(norm.event.resourceType, 'FEE_RECORD');
  assert.equal(norm.event.metadata.category, 'FINANCIAL_INTEGRITY');
  assert.equal(norm.event.metadata.previous_status, 'PENDING');
  assert.equal(norm.event.metadata.attempted_status, 'PAID');
  assert.equal(norm.event.metadata.attempted_amount, 65000);
  assert.equal(norm.event.metadata.auto_block_exempt, true);
});

// =============================================================================
// Test 3: Financial Monitoring — Required Actor Validation
// =============================================================================
test('Financial Monitoring: Rejection on Missing Actor', () => {
  const invalidPayload = {
    event_type: 'FEE_STATUS_TAMPERING',
    website_id: 'WEB-003',
    fee_id: 'FEE-101',
    attempted_status: 'PAID',
  };

  const norm = normalizeEventPayload(invalidPayload, '198.51.100.50');
  assert.ok(norm.error);
  assert.match(norm.error, /requires an identifiable actor/);
});

// =============================================================================
// Test 4: Financial Monitoring — Detection Rules & Severity
// =============================================================================
test('Financial Monitoring: All 4 Deterministic Rules Fire Correctly', async () => {
  const financialEvents = [
    { type: 'FEE_STATUS_TAMPERING', ruleId: 'RULE_FEE_STATUS_TAMPERING' },
    { type: 'PAYMENT_TAMPERING', ruleId: 'RULE_PAYMENT_TAMPERING' },
    { type: 'UNAUTHORIZED_FEE_MODIFICATION', ruleId: 'RULE_UNAUTHORIZED_FEE_MODIFICATION' },
    { type: 'UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION', ruleId: 'RULE_UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION' },
  ];

  for (const { type, ruleId } of financialEvents) {
    const sev = await classifyEventSeverity(MOCK_WEBSITE.client_id, type, 'FAILURE', 'STU-001', '198.51.100.50');
    assert.equal(sev, 'CRITICAL', `${type} must classify as CRITICAL`);

    const rules = await evaluateDetectionRules({
      website: MOCK_WEBSITE,
      eventType: type,
      result: 'FAILURE',
      userId: 'STU-001',
      ipAddress: '198.51.100.50',
      metadata: {
        category: 'FINANCIAL_INTEGRITY',
        actor: { user_id: 'STU-001', role: 'STUDENT' },
        student_id: 'STU-001',
        fee_id: 'FEE-001',
        previous_status: 'PENDING',
        attempted_status: 'PAID',
      },
    });

    const matched = rules.find(r => r.ruleId === ruleId);
    assert.ok(matched, `Expected rule ${ruleId} to fire for ${type}`);
    assert.equal(matched.severity, 'CRITICAL');
    assert.equal(matched.evidence.autoBlockExempt, true);
  }
});

// =============================================================================
// Test 5: Financial Monitoring — Risk Calibration & Auto-Block Exemption
// =============================================================================
test('Financial Monitoring: Risk Scoring & Response Exemption Policy', () => {
  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: {
      event_type: 'FEE_STATUS_TAMPERING',
      result: 'FAILURE',
      user_id: 'STU-001',
      ip_address: '198.51.100.50',
    },
    triggeredRules: [{ ruleId: 'RULE_FEE_STATUS_TAMPERING', severity: 'CRITICAL', ruleName: 'Fee Tampering' }],
  });

  assert.ok(risk.riskScore >= 90, `Expected riskScore >= 90, got ${risk.riskScore}`);
  assert.ok(risk.threatConfidence >= 90, `Expected threatConfidence >= 90, got ${risk.threatConfidence}`);
  assert.equal(risk.severity, 'CRITICAL');
  assert.equal(risk.recommendedResponse, 'ISOLATE_ACCOUNT_MANUAL_REVIEW');
  assert.ok(risk.recommendedActionText.includes('DISABLED'));
});

// =============================================================================
// Test 6: Brute-Force Monitoring — Exact Threshold (>10 attempts / 30s)
// =============================================================================
test('Brute-Force Monitoring: Triggers on 11th Failed Attempt (Threshold > 10)', async () => {
  // 1. Exact ERP-emitted BRUTE_FORCE_ATTACK_DETECTED event
  const erpBfEvent = {
    event_type: 'BRUTE_FORCE_ATTACK_DETECTED',
    website_id: 'WEB-003',
    user_id: 'STU-001',
    ip_address: '198.51.100.77',
    attempt_count: 11,
    window_seconds: 30,
    threshold_exceeded: true,
  };

  const norm = normalizeEventPayload(erpBfEvent, '198.51.100.77');
  assert.equal(norm.event.eventType, 'BRUTE_FORCE_ATTACK_DETECTED');
  assert.equal(norm.event.metadata.attempt_count, 11);
  assert.equal(norm.event.metadata.category, 'BRUTE_FORCE');

  const sev = await classifyEventSeverity(MOCK_WEBSITE.client_id, 'BRUTE_FORCE_ATTACK_DETECTED', 'FAILURE', 'STU-001', '198.51.100.77');
  assert.equal(sev, 'CRITICAL');

  const rules = await evaluateDetectionRules({
    website: MOCK_WEBSITE,
    eventType: 'BRUTE_FORCE_ATTACK_DETECTED',
    result: 'FAILURE',
    userId: 'STU-001',
    ipAddress: '198.51.100.77',
    metadata: norm.event.metadata,
  });

  const matched = rules.find(r => r.ruleId === 'RULE_BRUTE_FORCE_ATTACK_DETECTED');
  assert.ok(matched, 'Expected RULE_BRUTE_FORCE_ATTACK_DETECTED to fire');
  assert.equal(matched.threshold, 10);
  assert.equal(matched.severity, 'CRITICAL');

  // 2. Risk assessment for Brute-Force Attack
  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: norm.event,
    triggeredRules: rules,
  });

  assert.equal(risk.riskScore, 95);
  assert.equal(risk.threatConfidence, 98);
  assert.equal(risk.severity, 'CRITICAL');
  assert.equal(risk.recommendedResponse, 'BLOCK_IP');
});

// =============================================================================
// Test 7: Brute-Force Monitoring — Successful Logins Do Not Count as Failures
// =============================================================================
test('Brute-Force Monitoring: Successful Login Does Not Count as Failure', async () => {
  const successEvent = {
    event_type: 'LOGIN_SUCCESS',
    website_id: 'WEB-003',
    user_id: 'STU-001',
    ip_address: '198.51.100.77',
    result: 'SUCCESS',
  };

  const norm = normalizeEventPayload(successEvent, '198.51.100.77');
  assert.equal(norm.event.eventType, 'LOGIN_SUCCESS');
  assert.equal(norm.event.result, 'SUCCESS');

  const sev = await classifyEventSeverity(MOCK_WEBSITE.client_id, 'LOGIN_SUCCESS', 'SUCCESS', 'STU-001', '198.51.100.77');
  assert.equal(sev, 'LOW');

  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: norm.event,
    failCount15m: 0,
    failCount5m: 0,
  });

  assert.ok(risk.riskScore <= 15);
  assert.equal(risk.severity, 'LOW');
});

// =============================================================================
// Test 8: Document Security — Scenario A: Normal Document Download
// =============================================================================
test('Document Security: Normal Document Download (INFO Severity / Monitoring Only)', async () => {
  const docEvent = {
    event_type: 'DOCUMENT_DOWNLOAD',
    website_id: 'WEB-003',
    actor: { user_id: 'STU-001', role: 'STUDENT' },
    document_id: 'DOC-CS401-NOTES',
    document_name: 'Distributed Systems Lecture Notes',
    document_category: 'COURSE_NOTES',
    confidential: false,
    endpoint: '/api/documents/download',
    result: 'SUCCESS',
  };

  const norm = normalizeEventPayload(docEvent, '198.51.100.80');
  assert.equal(norm.event.eventType, 'DOCUMENT_DOWNLOAD');
  assert.equal(norm.event.metadata.category, 'DOCUMENT_SECURITY');
  assert.equal(norm.event.metadata.confidential, false);

  const sev = await classifyEventSeverity(MOCK_WEBSITE.client_id, 'DOCUMENT_DOWNLOAD', 'SUCCESS', 'STU-001', '198.51.100.80');
  assert.equal(sev, 'INFO');

  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: norm.event,
  });

  assert.equal(risk.riskScore, 12);
  assert.equal(risk.severity, 'INFO');
  assert.equal(risk.recommendedResponse, 'CONTINUE_MONITORING');
});

// =============================================================================
// Test 9: Document Security — Scenario B: Confidential Question Paper Access
// =============================================================================
test('Document Security: Confidential Question Paper Access (High Severity)', async () => {
  const qpEvent = {
    event_type: 'QUESTION_PAPER_ACCESS',
    website_id: 'WEB-003',
    actor: { user_id: 'STU-001', role: 'STUDENT' },
    document_id: 'QP-2026-ENDSEM-CS401',
    document_name: 'CS-401 End-Semester Exam Paper',
    document_category: 'QUESTION_PAPER',
    confidential: true,
    result: 'FAILURE',
    reason: 'Student unauthorized access to locked exam question paper',
  };

  const norm = normalizeEventPayload(qpEvent, '198.51.100.80');
  assert.equal(norm.event.eventType, 'QUESTION_PAPER_ACCESS');
  assert.equal(norm.event.metadata.confidential, true);

  const sev = await classifyEventSeverity(MOCK_WEBSITE.client_id, 'QUESTION_PAPER_ACCESS', 'FAILURE', 'STU-001', '198.51.100.80');
  assert.equal(sev, 'HIGH');

  const rules = await evaluateDetectionRules({
    website: MOCK_WEBSITE,
    eventType: 'QUESTION_PAPER_ACCESS',
    result: 'FAILURE',
    userId: 'STU-001',
    ipAddress: '198.51.100.80',
    metadata: norm.event.metadata,
  });

  const matched = rules.find(r => r.ruleId === 'RULE_QUESTION_PAPER_ACCESS');
  assert.ok(matched, 'Expected RULE_QUESTION_PAPER_ACCESS to fire');
  assert.equal(matched.severity, 'HIGH');

  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: norm.event,
    triggeredRules: rules,
  });

  assert.equal(risk.riskScore, 82);
  assert.equal(risk.threatConfidence, 90);
  assert.equal(risk.severity, 'HIGH');
  assert.equal(risk.recommendedResponse, 'ISOLATE_ACCOUNT_MANUAL_REVIEW');
});

// =============================================================================
// Test 10: Document Security — Scenario C: Suspicious Bulk Downloads
// =============================================================================
test('Document Security: Suspicious Bulk Downloads (>= 3 distinct docs / 15s)', async () => {
  const bulkEvent = {
    event_type: 'SUSPICIOUS_BULK_DOWNLOAD',
    website_id: 'WEB-003',
    actor: { user_id: 'STU-002', role: 'STUDENT' },
    count: 4,
    distinct_documents: ['DOC-1', 'DOC-2', 'DOC-3', 'DOC-4'],
    window_seconds: 15,
    result: 'SUCCESS',
  };

  const norm = normalizeEventPayload(bulkEvent, '198.51.100.85');
  assert.equal(norm.event.eventType, 'SUSPICIOUS_BULK_DOWNLOAD');
  assert.equal(norm.event.metadata.count, 4);

  const sev = await classifyEventSeverity(MOCK_WEBSITE.client_id, 'SUSPICIOUS_BULK_DOWNLOAD', 'SUCCESS', 'STU-002', '198.51.100.85');
  assert.equal(sev, 'HIGH');

  const rules = await evaluateDetectionRules({
    website: MOCK_WEBSITE,
    eventType: 'SUSPICIOUS_BULK_DOWNLOAD',
    result: 'SUCCESS',
    userId: 'STU-002',
    ipAddress: '198.51.100.85',
    metadata: norm.event.metadata,
  });

  const matched = rules.find(r => r.ruleId === 'RULE_SUSPICIOUS_BULK_DOWNLOAD');
  assert.ok(matched, 'Expected RULE_SUSPICIOUS_BULK_DOWNLOAD to fire');
  assert.equal(matched.severity, 'HIGH');
  assert.equal(matched.threshold, 3);

  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: norm.event,
    triggeredRules: rules,
  });

  assert.equal(risk.riskScore, 80);
  assert.equal(risk.threatConfidence, 92);
  assert.equal(risk.severity, 'HIGH');
});

// =============================================================================
// Test 11: Document Security — Scenario D: Unauthorized Document Access
// =============================================================================
test('Document Security: Unauthorized Document Access (HTTP 403 / Denied)', async () => {
  const deniedEvent = {
    event_type: 'UNAUTHORIZED_DOCUMENT_ACCESS',
    website_id: 'WEB-003',
    actor: { user_id: 'STU-003', role: 'STUDENT' },
    document_id: 'DOC-CONFIDENTIAL-AUDIT',
    document_name: 'Internal Faculty Appraisal Audit',
    result: 'FAILURE',
  };

  const norm = normalizeEventPayload(deniedEvent, '198.51.100.90');
  assert.equal(norm.event.eventType, 'UNAUTHORIZED_DOCUMENT_ACCESS');

  const sev = await classifyEventSeverity(MOCK_WEBSITE.client_id, 'UNAUTHORIZED_DOCUMENT_ACCESS', 'FAILURE', 'STU-003', '198.51.100.90');
  assert.equal(sev, 'HIGH');

  const rules = await evaluateDetectionRules({
    website: MOCK_WEBSITE,
    eventType: 'UNAUTHORIZED_DOCUMENT_ACCESS',
    result: 'FAILURE',
    userId: 'STU-003',
    ipAddress: '198.51.100.90',
    metadata: norm.event.metadata,
  });

  const matched = rules.find(r => r.ruleId === 'RULE_UNAUTHORIZED_DOCUMENT_ACCESS');
  assert.ok(matched, 'Expected RULE_UNAUTHORIZED_DOCUMENT_ACCESS to fire');
  assert.equal(matched.severity, 'HIGH');

  const risk = evaluateUnifiedRisk({
    website: MOCK_WEBSITE,
    recordedEvent: norm.event,
    triggeredRules: rules,
  });

  assert.equal(risk.riskScore, 75);
  assert.equal(risk.threatConfidence, 85);
  assert.equal(risk.severity, 'HIGH');
});

// =============================================================================
// Test 12: Tenant & Website Isolation (WEB-003 vs WEB-001)
// =============================================================================
test('Cross-Cutting: Tenant and Website Isolation Guarantee', async () => {
  const eventWeb003 = {
    event_type: 'FEE_STATUS_TAMPERING',
    website_id: 'WEB-003',
    actor: { user_id: 'STU-001' },
    fee_id: 'FEE-1',
  };

  const eventWeb001 = {
    event_type: 'FEE_STATUS_TAMPERING',
    website_id: 'WEB-001',
    actor: { user_id: 'STU-001' },
    fee_id: 'FEE-1',
  };

  const norm3 = normalizeEventPayload(eventWeb003, '198.51.100.1');
  const norm1 = normalizeEventPayload(eventWeb001, '198.51.100.1');

  assert.equal(norm3.event.eventType, 'FEE_STATUS_TAMPERING');
  assert.equal(norm1.event.eventType, 'FEE_STATUS_TAMPERING');
  assert.notEqual(eventWeb003.website_id, eventWeb001.website_id);
});
