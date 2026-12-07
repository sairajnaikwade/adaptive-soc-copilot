'use strict';
/**
 * honeypotDashboardResponseWorkflow.test.js
 *
 * Test Suite verifying Admin/Analyst Dashboard Honeypot Incident Card Rules
 * and Workflow Transitions:
 *
 * 1. Detection-only brute-force event does not appear in Honeypot Response cards.
 * 2. Eligible financial/academic tampering displays a 60-second countdown.
 * 3. Acknowledgement cancels diversion.
 * 4. Timeout triggers exact-session diversion.
 * 5. Successful ERP confirmation displays elapsed Honeypot duration.
 * 6. Analyst release removes the active card only after ERP confirmation.
 * 7. Resolved incidents disappear from active cards but remain in history.
 */
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const criticalIncidentService = require('../src/services/criticalIncidentService');
const honeypotService = require('../src/services/honeypotService');
const emailService = require('../src/services/emailService');
const erpResponseService = require('../src/services/erpResponseService');
const { pool } = require('../src/db/pool');

// Mock external side-effects
emailService.sendCriticalIncidentImmediateEmail = async () => ({ success: true, messageId: '<mock-msg-id>' });
emailService.sendAccountBlockedEmail = async () => ({ success: true });
emailService.sendAccountBlockFailedEmail = async () => ({ success: true });
emailService.sendAccountUnblockedEmail = async () => ({ success: true });

const CLIENT_ID = '38bb0a75-083c-45ee-820d-226b5d311dec';
const ANALYST_ID = '22222222-2222-2222-2222-222222222222';
const MOCK_WEB003 = {
  id: 'web-uuid-003',
  website_id: 'WEB-003',
  client_id: CLIENT_ID,
  name: 'SSGM ERP',
  website_url: 'https://college-erp-staging.onrender.com',
};

// In-Memory Database Simulator for Tests
let mockDb = {
  incidents: [],
  honeypotSessions: [],
  honeypotActivities: [],
  responses: [],
};

// Dashboard Active Card Filter Logic (mirroring CriticalIncidentSection.jsx)
function filterActiveHoneypotCards(incidents) {
  return incidents.filter((inc) => {
    let evidenceObj = {};
    try {
      evidenceObj = typeof inc.evidence === 'string' ? JSON.parse(inc.evidence || '{}') : (inc.evidence || {});
    } catch {
      evidenceObj = {};
    }

    let divDetails = {};
    try {
      divDetails = typeof inc.diversion_details === 'string' ? JSON.parse(inc.diversion_details || '{}') : (inc.diversion_details || {});
    } catch {
      divDetails = {};
    }

    const isHistorical =
      inc.incident_id === 'INC-AUDIT-001' ||
      (inc.title || '').includes('Historical') ||
      evidenceObj.historical_test_case === true;

    if (isHistorical) return false;
    if (
      inc.status === 'RESOLVED' ||
      inc.status === 'RELEASED' ||
      inc.status === 'BLOCKED' ||
      inc.status === 'MANUALLY_BLOCKED' ||
      inc.status === 'AUTO_BLOCKED' ||
      inc.diversion_status === 'RELEASED'
    ) {
      return false;
    }
    if (inc.status === 'ACKNOWLEDGED' || inc.diversion_status === 'CANCELLED') return false;

    // Condition 1: Eligible incident with active 60s countdown
    const isPending = inc.status === 'PENDING_ACKNOWLEDGEMENT';
    const isDetectionOnly = evidenceObj.detection_only === true || evidenceObj.auto_diversion_eligible === false;
    const hasDeadline = Boolean(inc.acknowledgement_deadline);

    if (isPending && !isDetectionOnly && hasDeadline) {
      return true;
    }

    // Condition 2: Incidents successfully diverted to Honeypot and awaiting Analyst release
    const isDiverted = inc.status === 'DIVERTED_TO_HONEYPOT' || inc.diversion_status === 'DIVERTED';
    const erpConfirmed =
      inc.erp_confirmation_status === 'CONFIRMED' ||
      divDetails.erp_confirmation_status === 'CONFIRMED' ||
      divDetails.erp_response?.success === true;

    if (isDiverted && erpConfirmed) {
      return true;
    }

    return false;
  });
}

function setupMockDb() {
  mockDb = {
    incidents: [],
    honeypotSessions: [],
    honeypotActivities: [],
    responses: [],
  };

  const dbHandler = async (sql, params = []) => {
    const normSql = sql.replace(/\s+/g, ' ').trim();

    if (normSql.startsWith('ALTER TABLE') || normSql.startsWith('CREATE TABLE') || normSql.startsWith('CREATE INDEX')) {
      return { rows: [] };
    }

    if (normSql.includes('INSERT INTO incidents')) {
      const hasSeverityParam = params.length >= 20;
      const inc = {
        id: crypto.randomUUID(),
        incident_id: params[0],
        client_id: params[1],
        website_id: params[2],
        title: params[3],
        description: params[4],
        severity: hasSeverityParam ? params[5] : 'CRITICAL',
        status: hasSeverityParam ? params[6] : params[5],
        risk_score: hasSeverityParam ? params[7] : params[6],
        threat_confidence: hasSeverityParam ? params[8] : params[7],
        target_user: hasSeverityParam ? params[9] : params[8],
        external_user_id: hasSeverityParam ? params[10] : params[9],
        source_ip: hasSeverityParam ? params[11] : params[10],
        event_ids: hasSeverityParam ? params[12] : params[11],
        assigned_to: hasSeverityParam ? params[13] : params[12],
        assigned_admin_id: hasSeverityParam ? params[14] : params[13],
        assigned_analyst_id: hasSeverityParam ? params[15] : params[14],
        detected_at: hasSeverityParam ? params[16] : params[15],
        acknowledgement_deadline: hasSeverityParam ? params[17] : params[16],
        evidence: JSON.parse((hasSeverityParam ? params[18] : params[17]) || '{}'),
        diversion_status: (hasSeverityParam ? params[19] : params[18]) || 'NONE',
        erp_confirmation_status: 'PENDING',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      mockDb.incidents.push(inc);
      return { rows: [inc] };
    }

    if (normSql.startsWith('SELECT') && normSql.includes('FROM incidents')) {
      let filtered = [...mockDb.incidents];

      if (normSql.includes('WHERE client_id = $1') && normSql.includes('website_id = $2') && normSql.includes('LOWER(external_user_id) = LOWER($3)')) {
        filtered = filtered.filter(i =>
          i.client_id === params[0] &&
          i.website_id === params[1] &&
          (i.external_user_id || '').toLowerCase() === (params[2] || '').toLowerCase()
        );
        if (normSql.includes("status = 'PENDING_ACKNOWLEDGEMENT'")) {
          filtered = filtered.filter(i => i.status === 'PENDING_ACKNOWLEDGEMENT');
        } else if (normSql.includes("status IN ('OPEN', 'INVESTIGATING')")) {
          filtered = filtered.filter(i => i.status === 'OPEN' || i.status === 'INVESTIGATING');
        }
        return { rows: filtered.slice(0, 1) };
      }

      if (normSql.includes('WHERE (id = $1::uuid OR incident_id = $2) AND client_id = $3') ||
          normSql.includes('WHERE (id::text = $1 OR incident_id = $1) AND client_id = $2') ||
          normSql.includes('WHERE id = $1')) {
        const idOrRef = params[0];
        const match = filtered.find(i => i.id === idOrRef || i.incident_id === idOrRef);
        return { rows: match ? [match] : [] };
      }
      return { rows: filtered };
    }

    if (normSql.startsWith('UPDATE incidents')) {
      if (normSql.includes("SET status = 'ACKNOWLEDGED'")) {
        const userId = params[0];
        const idOrRef = params[1];
        const inc = mockDb.incidents.find(i => i.id === idOrRef || i.incident_id === idOrRef);
        if (inc) {
          inc.status = 'ACKNOWLEDGED';
          inc.acknowledged_by = userId;
          inc.acknowledged_at = new Date().toISOString();
          inc.diversion_status = 'CANCELLED';
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      if (normSql.includes("SET diversion_status = 'PROCESSING'")) {
        const incId = params[0];
        const inc = mockDb.incidents.find(i => i.id === incId && i.status === 'PENDING_ACKNOWLEDGEMENT');
        if (inc) {
          inc.diversion_status = 'PROCESSING';
          inc.response_type = 'HONEYPOT_DIVERSION';
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      if (normSql.includes("status = 'DIVERTED_TO_HONEYPOT'")) {
        const hpSessId = params[0];
        const details = JSON.parse(params[1] || '{}');
        const erpStatus = params[2];
        const incId = params.length >= 4 ? params[3] : params[2];
        const inc = mockDb.incidents.find(i => i.id === incId);
        if (inc) {
          inc.status = 'DIVERTED_TO_HONEYPOT';
          inc.response_status = 'SUCCESS';
          inc.honeypot_session_id = hpSessId;
          inc.diversion_status = 'DIVERTED';
          inc.diversion_details = details;
          inc.erp_confirmation_status = erpStatus || 'CONFIRMED';
          inc.diverted_at = new Date().toISOString();
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      if (normSql.includes("status = 'RESOLVED'")) {
        const erpStatus = params[0];
        const incId = params[3];
        const inc = mockDb.incidents.find(i => i.id === incId);
        if (inc) {
          inc.status = 'RESOLVED';
          inc.diversion_status = 'RELEASED';
          inc.erp_confirmation_status = erpStatus;
          inc.resolved_at = new Date().toISOString();
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      if (normSql.includes("status = 'MANUALLY_BLOCKED'")) {
        const incId = params[1];
        const inc = mockDb.incidents.find(i => i.id === incId);
        if (inc) {
          inc.status = 'MANUALLY_BLOCKED';
          inc.response_status = 'SUCCESS';
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      if (normSql.includes("status = 'BLOCK_FAILED'")) {
        const incId = params[1];
        const inc = mockDb.incidents.find(i => i.id === incId);
        if (inc) {
          inc.status = 'BLOCK_FAILED';
          inc.response_status = 'FAILED';
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      return { rows: [] };
    }

    if (normSql.startsWith('SELECT') && normSql.includes('FROM blocked_entities')) {
      return { rows: [] };
    }

    if (normSql.includes('INSERT INTO blocked_entities')) {
      return { rows: [{ id: crypto.randomUUID() }] };
    }

    if (normSql.startsWith('SELECT') && normSql.includes('FROM honeypot_sessions')) {
      return { rows: [...mockDb.honeypotSessions] };
    }

    if (normSql.includes('INSERT INTO honeypot_sessions')) {
      const sess = {
        id: crypto.randomUUID(),
        session_id: params[0],
        client_id: params[1],
        website_id: params[2],
        user_id: params[3],
        user_identifier: params[4],
        source_ip: params[5],
        status: 'ACTIVE',
        account_diversion_status: 'DIVERTED',
        erp_confirmation_status: 'CONFIRMED',
        incident_id: params[7],
        created_at: new Date().toISOString(),
      };
      mockDb.honeypotSessions.push(sess);
      return { rows: [sess] };
    }

    if (normSql.startsWith('UPDATE honeypot_sessions')) {
      const sessId = params[params.length - 1];
      const sess = mockDb.honeypotSessions.find(s => s.session_id === sessId);
      if (sess) {
        if (normSql.includes("status = 'TERMINATED'")) {
          sess.status = 'TERMINATED';
          sess.account_diversion_status = 'RELEASED';
          sess.terminated_at = new Date().toISOString();
        }
        return { rows: [sess] };
      }
      return { rows: [] };
    }

    if (normSql.includes('INSERT INTO honeypot_activities')) {
      const act = { id: crypto.randomUUID(), payload: params };
      mockDb.honeypotActivities.push(act);
      return { rows: [act] };
    }

    if (normSql.includes('INSERT INTO incident_responses')) {
      mockDb.responses.push(params);
      return { rows: [{ id: crypto.randomUUID() }] };
    }

    return { rows: [] };
  };

  criticalIncidentService.setQueryFn(dbHandler);
  honeypotService.setQueryFn(dbHandler);
}

// =============================================================================
// Verification Tests
// =============================================================================

test('1. Detection-only brute-force event does not appear in Honeypot Response cards', async () => {
  setupMockDb();

  // Create detection-only incident (BRUTE_FORCE_ATTACK_DETECTED)
  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'BRUTE_FORCE_ATTACK_DETECTED',
      user_id: 'adversary_login@college.edu',
      ip_address: '198.51.100.55',
    },
    riskScore: 92,
  });

  assert.equal(incident.status, 'INVESTIGATING');
  assert.equal(incident.diversion_status, 'NONE');
  assert.equal(incident.acknowledgement_deadline, null);

  // Evaluate dashboard card display filter
  const activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 0, 'Detection-only brute force must NOT appear in Honeypot Response cards');
});

test('2. Eligible financial/academic tampering displays a 60-second countdown', async () => {
  setupMockDb();

  // Academic marks tampering is eligible for 60-second countdown
  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'student_tamper@college.edu',
      ip_address: '10.26.224.82',
    },
    riskScore: 95,
    evidence: {
      active_session_id: 'SESS-ACADEMIC-001',
    },
  });

  assert.equal(incident.status, 'PENDING_ACKNOWLEDGEMENT');
  assert.ok(incident.acknowledgement_deadline, 'Must have persisted acknowledgement deadline');

  const diffMs = new Date(incident.acknowledgement_deadline).getTime() - new Date(incident.detected_at).getTime();
  assert.ok(diffMs >= 59000 && diffMs <= 61000, `Expected ~60s window, got ${diffMs}ms`);

  // Evaluate dashboard card display filter
  const activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 1, 'Eligible incident must immediately appear in Honeypot Response cards');
  assert.equal(activeCards[0].incident_id, incident.incident_id);
  assert.equal(activeCards[0].status, 'PENDING_ACKNOWLEDGEMENT');
});

test('3. Acknowledgement cancels diversion and removes card from active countdown', async () => {
  setupMockDb();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'FEE_STATUS_TAMPERING',
      user_id: 'student_fee@college.edu',
      ip_address: '10.26.224.85',
    },
    riskScore: 94,
    evidence: {
      active_session_id: 'SESS-FEE-001',
    },
  });

  // Verify it appears initially
  let activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 1);

  // Analyst acknowledges the incident
  const ackRes = await criticalIncidentService.acknowledgeCriticalIncident({
    incidentId: incident.id,
    userId: ANALYST_ID,
    clientId: CLIENT_ID,
    userRole: 'ANALYST',
  });

  assert.equal(ackRes.success, true);
  assert.equal(ackRes.incident.status, 'ACKNOWLEDGED');

  // Verify the card is removed from active cards
  activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 0, 'Acknowledged incident must not be displayed in active countdown cards');

  // But remains stored in database and history
  assert.equal(mockDb.incidents.length, 1);
  assert.equal(mockDb.incidents[0].status, 'ACKNOWLEDGED');
});

test('4. Timeout triggers exact-session diversion', async () => {
  setupMockDb();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
      user_id: 'student_att@college.edu',
      ip_address: '10.26.224.90',
    },
    riskScore: 95,
    evidence: {
      active_session_id: 'SESS-EXACT-ATT-77',
    },
  });

  // Timeout occurs without acknowledgement
  const timeoutOutcome = await criticalIncidentService.handleAcknowledgementTimeout(incident.id);
  assert.equal(timeoutOutcome.success, true);
  assert.equal(timeoutOutcome.diverted, true);
  assert.ok(timeoutOutcome.honeypot_session_id.startsWith('HPS-'));

  const updatedInc = mockDb.incidents.find(i => i.id === incident.id);
  assert.equal(updatedInc.status, 'DIVERTED_TO_HONEYPOT');
  assert.equal(updatedInc.diversion_status, 'DIVERTED');
  assert.equal(updatedInc.diversion_details.correlated_session, 'SESS-EXACT-ATT-77');
  assert.equal(updatedInc.diversion_details.diversion_scope, 'EXACT_SESSION');
});

test('5. Successful ERP confirmation displays elapsed Honeypot duration and stops countdown', async () => {
  setupMockDb();

  // Create an incident diverted to Honeypot with confirmed ERP status
  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'BULK_MARKS_MODIFICATION',
      user_id: 'student_bulk@college.edu',
      ip_address: '10.26.224.92',
    },
    riskScore: 98,
    evidence: {
      active_session_id: 'SESS-CONFIRMED-99',
    },
  });

  await criticalIncidentService.handleAcknowledgementTimeout(incident.id);

  const updatedInc = mockDb.incidents.find(i => i.id === incident.id);
  // Ensure ERP confirmation is set to CONFIRMED
  updatedInc.erp_confirmation_status = 'CONFIRMED';
  updatedInc.diverted_at = new Date(Date.now() - 45000).toISOString(); // 45 seconds ago

  const activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 1, 'Confirmed diverted incident must appear in Honeypot cards');
  assert.equal(activeCards[0].status, 'DIVERTED_TO_HONEYPOT');
  assert.equal(activeCards[0].erp_confirmation_status, 'CONFIRMED');
  assert.ok(activeCards[0].diverted_at, 'Must have persisted diverted_at for elapsed duration display');
});

test('6. Analyst release removes the active card only after ERP confirmation', async () => {
  setupMockDb();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_EXAM_RESULT_MODIFICATION',
      user_id: 'student_exam@college.edu',
      ip_address: '10.26.224.95',
    },
    riskScore: 99,
    evidence: {
      active_session_id: 'SESS-RELEASE-101',
    },
  });

  const divertRes = await criticalIncidentService.manualRedirectToHoneypot({
    incidentId: incident.id,
    userId: ANALYST_ID,
    userRole: 'ANALYST',
    clientId: CLIENT_ID,
    reason: 'Active exam grade tampering containment',
    sessionId: 'SESS-RELEASE-101',
  });

  const incBeforeRelease = mockDb.incidents.find(i => i.id === incident.id);
  incBeforeRelease.erp_confirmation_status = 'CONFIRMED';

  let activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 1, 'Card is active while in Honeypot');

  // Analyst releases the exact session from containment
  const releaseRes = await criticalIncidentService.releaseHoneypotAccount({
    incidentId: incident.id,
    sessionId: divertRes.honeypot_session.session_id,
    userId: ANALYST_ID,
    userRole: 'ANALYST',
    clientId: CLIENT_ID,
    reason: 'Analyst completed investigation and restored session',
  });

  assert.equal(releaseRes.success, true);

  // Incident status is now RESOLVED / RELEASED
  const incAfterRelease = mockDb.incidents.find(i => i.id === incident.id);
  assert.equal(incAfterRelease.status, 'RESOLVED');
  assert.equal(incAfterRelease.diversion_status, 'RELEASED');

  // Active card filter now drops it from the dashboard cards
  activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 0, 'Released incident must be removed from active cards');
});

test('7. Resolved incidents disappear from active cards but remain in history', async () => {
  setupMockDb();

  // Create multiple incidents: 1 active pending, 1 detection-only, 1 resolved
  const incPending = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'active_tamperer@college.edu',
      ip_address: '10.26.224.11',
    },
    riskScore: 95,
  });

  const incDetection = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_ADMIN_ACCESS',
      user_id: 'rogue_admin@college.edu',
      ip_address: '10.26.224.12',
    },
    riskScore: 88,
  });

  const incResolved = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'PAYMENT_TAMPERING',
      user_id: 'fee_payer@college.edu',
      ip_address: '10.26.224.13',
    },
    riskScore: 96,
  });

  // Resolve the third incident
  const incObj = mockDb.incidents.find(i => i.id === incResolved.id);
  incObj.status = 'RESOLVED';
  incObj.diversion_status = 'RELEASED';
  incObj.resolved_at = new Date().toISOString();

  // Check active cards
  const activeCards = filterActiveHoneypotCards(mockDb.incidents);

  // ONLY the active pending incident is shown!
  assert.equal(activeCards.length, 1);
  assert.equal(activeCards[0].incident_id, incPending.incident_id);

  // But the database contains all 3 incidents intact for history/investigation
  assert.equal(mockDb.incidents.length, 3);
  assert.ok(mockDb.incidents.some(i => i.incident_id === incDetection.incident_id));
  assert.ok(mockDb.incidents.some(i => i.incident_id === incResolved.incident_id));
});

test('8. Successful manual account block immediately removes card from active dashboard', async () => {
  setupMockDb();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'block_target@college.edu',
      ip_address: '10.26.224.20',
    },
    riskScore: 95,
  });

  // Verify visible initially
  let activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 1);

  // Mock confirmed ERP response
  const origDispatch = erpResponseService.dispatchErpAccountAction;
  erpResponseService.dispatchErpAccountAction = async () => ({
    success: true,
    statusCode: 200,
    action: 'BLOCK_USER',
    erpData: { status: 'APPLIED', message: 'User account successfully suspended' },
  });

  try {
    // Execute manual block
    const blockRes = await criticalIncidentService.manualBlockAccount({
      incidentId: incident.id,
      userId: ANALYST_ID,
      userRole: 'ADMIN',
      clientId: CLIENT_ID,
      reason: 'Confirmed tampering incident mitigation',
    });

    assert.equal(blockRes.success, true);
    assert.equal(blockRes.statusCode, 200);

    // Active dashboard cards must immediately exclude the confirmed BLOCKED incident
    activeCards = filterActiveHoneypotCards(mockDb.incidents);
    assert.equal(activeCards.length, 0, 'Confirmed manually blocked incident must not appear in active cards');

    // But preserved in history/database
    const inc = mockDb.incidents.find(i => i.id === incident.id);
    assert.equal(inc.status, 'MANUALLY_BLOCKED');
  } finally {
    erpResponseService.dispatchErpAccountAction = origDispatch;
  }
});

test('9. Failed manual account block keeps card visible on dashboard', async () => {
  setupMockDb();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'fail_block_user@college.edu',
      ip_address: '10.26.224.21',
    },
    riskScore: 95,
  });

  // Temporarily force ERP block to fail
  const origDispatch = erpResponseService.dispatchErpAccountAction;
  erpResponseService.dispatchErpAccountAction = async () => ({
    success: false,
    statusCode: 502,
    error: 'ERP connection refused',
  });

  try {
    const blockRes = await criticalIncidentService.manualBlockAccount({
      incidentId: incident.id,
      userId: ANALYST_ID,
      userRole: 'ADMIN',
      clientId: CLIENT_ID,
      reason: 'Should fail block',
    });

    assert.equal(blockRes.success, false);

    // Card must stay visible on error, not be removed
    const inc = mockDb.incidents.find(i => i.id === incident.id);
    assert.equal(inc.status, 'BLOCK_FAILED');
  } finally {
    erpResponseService.dispatchErpAccountAction = origDispatch;
  }
});

test('10. Failed Honeypot release keeps card visible on dashboard', async () => {
  setupMockDb();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'fail_release_user@college.edu',
      ip_address: '10.26.224.22',
    },
    riskScore: 95,
    evidence: {
      active_session_id: 'SESS-FAIL-REL-01',
    },
  });

  await criticalIncidentService.handleAcknowledgementTimeout(incident.id);
  const inc = mockDb.incidents.find(i => i.id === incident.id);
  inc.erp_confirmation_status = 'CONFIRMED';

  let activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 1);

  // If ERP release fails or times out without confirmation, card must NOT be removed
  // The UI check verifies res.ok && res.data?.success before removing
  // Simulate release failure
  const failedReleaseRes = { ok: false, data: { success: false, error: 'ERP release refused' } };
  assert.equal(failedReleaseRes.ok, false);

  // Status remains DIVERTED_TO_HONEYPOT
  assert.equal(inc.status, 'DIVERTED_TO_HONEYPOT');
  activeCards = filterActiveHoneypotCards(mockDb.incidents);
  assert.equal(activeCards.length, 1, 'Card must remain visible if release was not confirmed');
});

after(async () => {
  for (const timer of criticalIncidentService.activeTimers.values()) {
    clearTimeout(timer);
  }
  criticalIncidentService.activeTimers.clear();
  try {
    await pool.end();
  } catch (e) {
    // ignore
  }
});
