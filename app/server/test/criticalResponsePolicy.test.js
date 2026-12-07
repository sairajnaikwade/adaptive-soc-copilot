'use strict';
/**
 * criticalResponsePolicy.test.js
 *
 * Automated Test Suite for SOC CoPilot Critical Alert Response Policy & Honeypot Integration
 * Target: SSGM ERP (WEB-003) & SOC CoPilot
 *
 * Test Scenarios:
 * 1. Admin unauthorized access never triggers Honeypot diversion.
 * 2. Staff unauthorized access never triggers Honeypot diversion.
 * 3. Marks tampering starts the 60-second workflow.
 * 4. Attendance tampering starts the 60-second workflow.
 * 5. Fee tampering starts the 60-second workflow.
 * 6. Analyst acknowledgement cancels Honeypot diversion.
 * 7. Manual blocking works independently (manual Block User capability preserved).
 * 8. Manual Honeypot diversion works (analyst-initiated diversion).
 * 9. Inactive / missing sessions never produce false success (records DIVERSION_FAILED).
 * 10. Active session diversion executes on 60-second timeout.
 * 11. Server restart preserves deadlines and recovers overdue/pending incidents.
 * 12. Tenant & website isolation guarantees WEB-001 and WEB-002 remain untouched.
 */
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const criticalIncidentService = require('../src/services/criticalIncidentService');
const honeypotService = require('../src/services/honeypotService');
const emailService = require('../src/services/emailService');
const erpResponseService = require('../src/services/erpResponseService');
const { pool } = require('../src/db/pool');

// Mock email service to prevent network transmission delays during tests
emailService.sendCriticalIncidentImmediateEmail = async () => ({ success: true, messageId: '<mock-msg-id>' });
emailService.sendAccountBlockedEmail = async () => ({ success: true });
emailService.sendAccountBlockFailedEmail = async () => ({ success: true });
emailService.sendAccountUnblockedEmail = async () => ({ success: true });

// Mock ERP block dispatch to prevent external HTTP delays in unit tests
erpResponseService.dispatchBlockUser = async () => ({
  success: true,
  statusCode: 200,
  erpData: { status: 'BLOCKED', message: 'Account blocked in ERP' },
});

// Test Constants & Context
const CLIENT_WEB003_ID = '38bb0a75-083c-45ee-820d-226b5d311dec';
const MOCK_WEB003 = {
  id: 'web-uuid-003',
  website_id: 'WEB-003',
  client_id: CLIENT_WEB003_ID,
  name: 'SSGM ERP',
  website_url: 'https://college-erp-staging.onrender.com',
};

const CLIENT_WEB001_ID = '11111111-1111-1111-1111-111111111111';
const MOCK_WEB001 = {
  id: 'web-uuid-001',
  website_id: 'WEB-001',
  client_id: CLIENT_WEB001_ID,
  name: 'Campus Portal',
  website_url: 'https://campus.college.edu',
};

const ANALYST_USER_ID = '22222222-2222-2222-2222-222222222222';
const ADMIN_USER_ID = '33333333-3333-3333-3333-333333333333';

// In-Memory Database Store for Deterministic Unit Testing
let mockDb = {
  incidents: [],
  honeypotSessions: [],
  honeypotActivities: [],
  blockedEntities: [],
  users: [
    { id: ADMIN_USER_ID, client_id: CLIENT_WEB003_ID, name: 'Client Admin', email: 'admin@college.edu', role: 'ADMIN', is_active: true },
    { id: ANALYST_USER_ID, client_id: CLIENT_WEB003_ID, name: 'Security Analyst', email: 'analyst@college.edu', role: 'ANALYST', is_active: true },
  ],
};

function setupMockDatabase() {
  for (const timer of criticalIncidentService.activeTimers.values()) {
    clearTimeout(timer);
  }
  criticalIncidentService.activeTimers.clear();

  mockDb.incidents = [];
  mockDb.honeypotSessions = [];
  mockDb.honeypotActivities = [];
  mockDb.blockedEntities = [];

  const dbHandler = async (sql, params = []) => {
    const normSql = sql.replace(/\s+/g, ' ').trim();

    // 1. Schema or DDL migrations
    if (normSql.startsWith('ALTER TABLE') || normSql.startsWith('CREATE TABLE') || normSql.startsWith('CREATE INDEX')) {
      return { rows: [] };
    }

    // 2. Insert into incidents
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
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      mockDb.incidents.push(inc);
      return { rows: [inc] };
    }

    // 3. Select from incidents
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

      if (normSql.includes('WHERE (id = $1::uuid OR incident_id = $2) AND client_id = $3') || normSql.includes('WHERE (id::text = $1 OR incident_id = $1) AND client_id = $2')) {
        const idOrRef = params[0];
        const cId = params[2] || params[1];
        const match = filtered.find(i => (i.id === idOrRef || i.incident_id === idOrRef) && i.client_id === cId);
        return { rows: match ? [match] : [] };
      }

      if (normSql.includes("WHERE status = 'PENDING_ACKNOWLEDGEMENT' AND acknowledgement_deadline <= NOW()")) {
        const now = new Date().getTime();
        const overdue = filtered.filter(i => i.status === 'PENDING_ACKNOWLEDGEMENT' && i.acknowledgement_deadline && new Date(i.acknowledgement_deadline).getTime() <= now);
        return { rows: overdue };
      }

      if (normSql.includes("WHERE status = 'PENDING_ACKNOWLEDGEMENT' AND acknowledgement_deadline > NOW()")) {
        const now = new Date().getTime();
        const future = filtered.filter(i => i.status === 'PENDING_ACKNOWLEDGEMENT' && i.acknowledgement_deadline && new Date(i.acknowledgement_deadline).getTime() > now);
        return { rows: future };
      }

      return { rows: filtered };
    }

    // 4. Update incidents
    if (normSql.startsWith('UPDATE incidents')) {
      if (normSql.includes("SET status = 'ACKNOWLEDGED'")) {
        const userId = params[0];
        const idOrRef = params[1];
        const cId = params[3] || params[2];
        const inc = mockDb.incidents.find(i => (i.id === idOrRef || i.incident_id === idOrRef) && i.client_id === cId && i.status === 'PENDING_ACKNOWLEDGEMENT');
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
        const incId = params.length >= 4 ? params[3] : params[2];
        const inc = mockDb.incidents.find(i => i.id === incId);
        if (inc) {
          inc.status = 'DIVERTED_TO_HONEYPOT';
          inc.response_status = 'SUCCESS';
          inc.honeypot_session_id = hpSessId;
          inc.diversion_status = 'DIVERTED';
          inc.diversion_details = details;
          if (params.length >= 4) {
            inc.erp_confirmation_status = params[2];
          }
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      if (normSql.includes("status = 'DIVERSION_FAILED'")) {
        const details = JSON.parse(params[0] || '{}');
        const incId = params[1];
        const inc = mockDb.incidents.find(i => i.id === incId);
        if (inc) {
          inc.status = 'DIVERSION_FAILED';
          inc.response_status = 'FAILED';
          inc.diversion_status = 'FAILED';
          inc.diversion_details = details;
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

      if (normSql.includes("status = 'RESOLVED'")) {
        const incId = params[3] || params[2];
        const inc = mockDb.incidents.find(i => i.id === incId);
        if (inc) {
          inc.status = 'RESOLVED';
          inc.diversion_status = 'RELEASED';
          inc.resolution_notes = params[1];
          inc.resolved_by = params[2];
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      return { rows: [] };
    }

    // 4b. Update honeypot_sessions
    if (normSql.startsWith('UPDATE honeypot_sessions')) {
      const sessId = params[params.length - 1];
      const sess = mockDb.honeypotSessions.find(s => s.session_id === sessId);
      if (sess) {
        if (normSql.includes("status = 'TERMINATED'")) {
          sess.status = 'TERMINATED';
          sess.account_diversion_status = 'RELEASED';
          sess.release_reason = params[2];
        } else {
          sess.account_diversion_status = 'DIVERTED';
          sess.diversion_scope = params[1];
        }
        return { rows: [sess] };
      }
      return { rows: [] };
    }

    // 5. Select from users
    if (normSql.includes('FROM users')) {
      const cId = params[0];
      const match = mockDb.users.filter(u => u.client_id === cId);
      return { rows: match };
    }

    // 6. Select from websites
    if (normSql.includes('FROM websites')) {
      return { rows: [MOCK_WEB003] };
    }

    // 7. Insert / Select honeypot_sessions
    if (normSql.includes('INSERT INTO honeypot_sessions')) {
      const sess = {
        id: `hp-uuid-${Date.now()}`,
        session_id: params[0],
        client_id: params[1],
        website_id: params[2],
        user_id: params[3],
        user_identifier: params[4],
        source_ip: params[5],
        user_agent: params[6],
        incident_id: params[7],
        status: 'ACTIVE',
        created_at: new Date().toISOString(),
        metadata: JSON.parse(params[8] || '{}'),
      };
      mockDb.honeypotSessions.push(sess);
      return { rows: [sess] };
    }

    if (normSql.includes('FROM honeypot_sessions')) {
      if (normSql.includes('session_id = $2')) {
        const sess = mockDb.honeypotSessions.find(s => s.client_id === params[0] && s.session_id === params[1]);
        return { rows: sess ? [sess] : [] };
      }
      const cId = params[0];
      const wId = params[1];
      const uId = (params[2] || '').toLowerCase();
      const match = mockDb.honeypotSessions.filter(s =>
        s.client_id === cId &&
        s.website_id === wId &&
        (s.user_id.toLowerCase() === uId || s.user_identifier.toLowerCase() === uId) &&
        s.status === 'ACTIVE'
      );
      return { rows: match };
    }

    // 8. Insert into honeypot_activities
    if (normSql.includes('INSERT INTO honeypot_activities')) {
      const act = {
        id: `act-uuid-${Date.now()}`,
        session_id: params[0],
        client_id: params[1],
        activity_type: params[4],
        created_at: new Date().toISOString(),
      };
      mockDb.honeypotActivities.push(act);
      return { rows: [act] };
    }

    // 9. Blocked entities
    if (normSql.includes('INSERT INTO blocked_entities')) {
      mockDb.blockedEntities.push({
        client_id: params[0],
        website_id: params[1],
        target_value: params[2],
        reason: params[3],
        is_active: true,
      });
      return { rows: [] };
    }

    if (normSql.includes('FROM blocked_entities')) {
      return { rows: [] };
    }

    return { rows: [] };
  };

  criticalIncidentService.setQueryFn(dbHandler);
  honeypotService.setQueryFn(dbHandler);
}

// =============================================================================
// Test 1: Admin Unauthorized Access NEVER Triggers Honeypot Diversion
// =============================================================================
test('1. Admin Unauthorized Access: Never triggers automatic Honeypot diversion', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_ADMIN_ACCESS',
      user_id: 'admin_compromised@college.edu',
      role: 'ADMIN',
      endpoint: '/api/admin/roles/elevate',
      ip_address: '198.51.100.99',
    },
    detectionReason: 'Unauthorized administrative route probing attempt',
    riskScore: 92,
  });

  assert.ok(incident, 'Incident must be created');
  assert.equal(incident.status, 'INVESTIGATING', 'Must be INVESTIGATING without auto-diversion status');
  assert.equal(incident.acknowledgement_deadline, null, 'Acknowledgement deadline must be NULL');
  assert.equal(incident.diversion_status, 'NONE', 'Diversion status must be NONE');
  assert.equal(incident.evidence.auto_diversion_eligible, false);
  assert.equal(incident.evidence.detection_only, true);
  assert.equal(criticalIncidentService.activeTimers.has(incident.id), false, 'No timer scheduled in memory');
});

// =============================================================================
// Test 2: Staff Unauthorized Access NEVER Triggers Honeypot Diversion
// =============================================================================
test('2. Staff Unauthorized Access: Never triggers automatic Honeypot diversion', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_STAFF_ACCESS',
      user_id: 'staff_guest@college.edu',
      role: 'STAFF',
      endpoint: '/api/staff/payroll',
      ip_address: '198.51.100.88',
    },
    detectionReason: 'Staff account attempting unauthorized resource inspection',
    riskScore: 88,
  });

  assert.ok(incident);
  assert.equal(incident.status, 'INVESTIGATING');
  assert.equal(incident.acknowledgement_deadline, null);
  assert.equal(incident.diversion_status, 'NONE');
  assert.equal(criticalIncidentService.activeTimers.has(incident.id), false);
});

// =============================================================================
// Test 3: Marks Tampering Starts 60-Second Workflow
// =============================================================================
test('3. Academic Security: Marks tampering starts the 60-second Honeypot response countdown', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'student1@college.edu',
      role: 'STUDENT',
      endpoint: '/api/marks/SYN-MRK-303',
      ip_address: '10.26.224.82',
    },
    detectionReason: 'Attempted grade modification from 46 to 98',
    riskScore: 95,
  });

  assert.ok(incident);
  assert.equal(incident.status, 'PENDING_ACKNOWLEDGEMENT', 'Status must be PENDING_ACKNOWLEDGEMENT');
  assert.ok(incident.acknowledgement_deadline, 'Deadline must be set');
  assert.equal(incident.diversion_status, 'PENDING');
  assert.equal(incident.evidence.auto_diversion_eligible, true);

  // Exact 60-second window verification
  const delaySec = Math.round((new Date(incident.acknowledgement_deadline).getTime() - new Date(incident.detected_at).getTime()) / 1000);
  assert.equal(delaySec, 60, 'Acknowledgement deadline must be exactly 60 seconds from detection');

  // Verify timer is active in memory
  assert.equal(criticalIncidentService.activeTimers.has(incident.id), true, 'Active in-memory timer scheduled');
});

// =============================================================================
// Test 4: Attendance Tampering Starts 60-Second Workflow
// =============================================================================
test('4. Academic Security: Attendance tampering starts the 60-second Honeypot response countdown', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
      user_id: 'student1@college.edu',
      role: 'STUDENT',
      endpoint: '/api/attendance/mark',
      ip_address: '10.26.224.82',
    },
    detectionReason: 'Student attempting attendance override from ABSENT to PRESENT',
    riskScore: 90,
  });

  assert.ok(incident);
  assert.equal(incident.status, 'PENDING_ACKNOWLEDGEMENT');
  assert.ok(incident.acknowledgement_deadline);
  assert.equal(incident.diversion_status, 'PENDING');
});

// =============================================================================
// Test 5: Fee Tampering Starts 60-Second Workflow
// =============================================================================
test('5. Financial Security: Fee tampering starts the 60-second Honeypot response countdown', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'FEE_STATUS_TAMPERING',
      user_id: 'student1@college.edu',
      role: 'STUDENT',
      endpoint: '/api/fees/FEE-1002',
      ip_address: '10.26.224.82',
    },
    detectionReason: 'Unauthorized PUT /api/fees/FEE-1002 attempting PENDING -> PAID modification',
    riskScore: 94,
  });

  assert.ok(incident);
  assert.equal(incident.status, 'PENDING_ACKNOWLEDGEMENT');
  assert.ok(incident.acknowledgement_deadline);
  assert.equal(incident.diversion_status, 'PENDING');
});

// =============================================================================
// Test 6: Analyst Acknowledgement Cancels Honeypot Diversion
// =============================================================================
test('6. Analyst Acknowledgement: Cancels automatic Honeypot diversion and keeps case open', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'student1@college.edu',
      role: 'STUDENT',
      ip_address: '10.26.224.82',
    },
    riskScore: 95,
  });

  assert.equal(criticalIncidentService.activeTimers.has(incident.id), true);

  // Security Analyst acknowledges incident within the 60-second window
  const ackResult = await criticalIncidentService.acknowledgeCriticalIncident({
    incidentId: incident.id,
    userId: ANALYST_USER_ID,
    userRole: 'ANALYST',
    clientId: CLIENT_WEB003_ID,
  });

  assert.equal(ackResult.success, true);
  assert.equal(ackResult.incident.status, 'ACKNOWLEDGED');
  assert.equal(ackResult.incident.diversion_status, 'CANCELLED');
  assert.equal(criticalIncidentService.activeTimers.has(incident.id), false, 'Timer must be cancelled in memory');
});

// =============================================================================
// Test 7: Manual Account Blocking Works Independently
// =============================================================================
test('7. Manual Blocking: Client Admin can manually block user without automatic interference', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'FEE_STATUS_TAMPERING',
      user_id: 'student1@college.edu',
      ip_address: '10.26.224.82',
    },
    riskScore: 94,
  });

  const blockRes = await criticalIncidentService.manualBlockAccount({
    incidentId: incident.id,
    userId: ADMIN_USER_ID,
    userRole: 'ADMIN',
    clientId: CLIENT_WEB003_ID,
    reason: 'Manual containment of confirmed financial tampering',
  });

  assert.equal(blockRes.success, true);
  assert.equal(blockRes.statusCode, 200);

  const updated = mockDb.incidents.find(i => i.id === incident.id);
  assert.equal(updated.status, 'MANUALLY_BLOCKED');
  assert.equal(mockDb.blockedEntities.length, 1);
  assert.equal(mockDb.blockedEntities[0].target_value, 'student1@college.edu');
});

// =============================================================================
// Test 8: Manual Honeypot Diversion
// =============================================================================
test('8. Manual Honeypot Diversion: Analyst can immediately divert session from investigation', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'student1@college.edu',
      ip_address: '10.26.224.82',
    },
    riskScore: 95,
  });

  const divertRes = await criticalIncidentService.manualRedirectToHoneypot({
    incidentId: incident.id,
    userId: ANALYST_USER_ID,
    userRole: 'ANALYST',
    clientId: CLIENT_WEB003_ID,
    reason: 'Active IDOR grade exploitation confirmed by telemetry',
    sessionId: 'SESS-MANUAL-772',
  });

  assert.equal(divertRes.success, true);
  assert.ok(divertRes.honeypot_session.session_id.startsWith('HPS-'));
  assert.equal(divertRes.incident.status, 'DIVERTED_TO_HONEYPOT');
  assert.equal(divertRes.incident.diversion_status, 'DIVERTED');
  assert.equal(divertRes.incident.diversion_details?.diversion_scope, 'EXACT_SESSION');
  assert.equal(mockDb.honeypotSessions.length, 1);
  assert.equal(mockDb.honeypotActivities.length, 2);
  assert.equal(criticalIncidentService.activeTimers.has(incident.id), false, 'Cancelled countdown timer');
});

// =============================================================================
// Test 9: Inactive Sessions Never Produce False Success
// =============================================================================
test('9. Missing/Inactive Session: Records DIVERSION_FAILED when no active session exists', async () => {
  setupMockDatabase();

  // Create incident with NO active session in evidence or database
  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'student_offline@college.edu',
      ip_address: '10.26.224.82',
    },
    riskScore: 95,
    evidence: {}, // No active session
  });

  assert.equal(incident.status, 'PENDING_ACKNOWLEDGEMENT');

  // Trigger timeout handler directly
  const outcome = await criticalIncidentService.handleAcknowledgementTimeout(incident.id);

  assert.equal(outcome.success, false);
  assert.equal(outcome.diverted, false);
  assert.equal(outcome.error, 'No active suspicious session identified for account to divert');

  const updated = mockDb.incidents.find(i => i.id === incident.id);
  assert.equal(updated.status, 'DIVERSION_FAILED');
  assert.equal(updated.diversion_status, 'FAILED');
  assert.equal(mockDb.honeypotSessions.length, 0, 'No honeypot session falsely created');
});

// =============================================================================
// Test 10: Active Session Diversion on Timeout
// =============================================================================
test('10. Active Session Correlated: Diverts to Honeypot when 60s timeout elapses', async () => {
  setupMockDatabase();

  // Pre-register active session in database or evidence
  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'student1@college.edu',
      ip_address: '10.26.224.82',
    },
    riskScore: 95,
    evidence: {
      active_session_id: 'SESS-LIVE-ACTIVE-8821',
    },
  });

  const outcome = await criticalIncidentService.handleAcknowledgementTimeout(incident.id);

  assert.equal(outcome.success, true);
  assert.equal(outcome.diverted, true);
  assert.ok(outcome.honeypot_session_id.startsWith('HPS-'));

  const updated = mockDb.incidents.find(i => i.id === incident.id);
  assert.equal(updated.status, 'DIVERTED_TO_HONEYPOT');
  assert.equal(updated.diversion_status, 'DIVERTED');
  assert.equal(updated.honeypot_session_id, outcome.honeypot_session_id);
  assert.equal(mockDb.honeypotSessions.length, 1);
  assert.equal(mockDb.honeypotActivities.length, 2);
});

// =============================================================================
// Test 11: Server Restart Preserves Deadlines & Recovers Incidents
// =============================================================================
test('11. Server Restart Recovery: Preserves deadlines and executes overdue Honeypot diversions', async () => {
  setupMockDatabase();

  // Create an incident whose deadline already expired in the past (e.g. server was down)
  const pastDeadline = new Date(Date.now() - 30 * 1000).toISOString();
  mockDb.incidents.push({
    id: 'inc-overdue-1',
    incident_id: 'INC-OVERDUE-01',
    client_id: CLIENT_WEB003_ID,
    website_id: 'WEB-003',
    external_user_id: 'student1@college.edu',
    source_ip: '10.26.224.82',
    status: 'PENDING_ACKNOWLEDGEMENT',
    acknowledgement_deadline: pastDeadline,
    evidence: { active_session_id: 'SESS-OVERDUE-991' },
    diversion_status: 'PENDING',
  });

  // Create an incident whose deadline is still in the future
  const futureDeadline = new Date(Date.now() + 45 * 1000).toISOString();
  mockDb.incidents.push({
    id: 'inc-future-1',
    incident_id: 'INC-FUTURE-01',
    client_id: CLIENT_WEB003_ID,
    website_id: 'WEB-003',
    external_user_id: 'student2@college.edu',
    source_ip: '10.26.224.83',
    status: 'PENDING_ACKNOWLEDGEMENT',
    acknowledgement_deadline: futureDeadline,
    evidence: { active_session_id: 'SESS-FUTURE-112' },
    diversion_status: 'PENDING',
  });

  // Run restart recovery sweep
  await criticalIncidentService.recoverOverduePendingIncidents();

  // Overdue incident must have been claimed and diverted
  const overdueInc = mockDb.incidents.find(i => i.id === 'inc-overdue-1');
  assert.equal(overdueInc.status, 'DIVERTED_TO_HONEYPOT');
  assert.equal(overdueInc.diversion_status, 'DIVERTED');

  // Future incident must have its in-memory timer rescheduled
  assert.equal(criticalIncidentService.activeTimers.has('inc-future-1'), true, 'Timer rescheduled in memory');
  clearTimeout(criticalIncidentService.activeTimers.get('inc-future-1'));
  criticalIncidentService.activeTimers.delete('inc-future-1');
});

// =============================================================================
// Test 12: Tenant & Website Isolation (WEB-001 & WEB-002 Remain Untouched)
// =============================================================================
test('12. Multi-Tenant Isolation: WEB-003 incidents and diversions never affect WEB-001/WEB-002', async () => {
  setupMockDatabase();

  assert.notEqual(MOCK_WEB003.client_id, MOCK_WEB001.client_id);
  assert.notEqual(MOCK_WEB003.website_id, MOCK_WEB001.website_id);

  // Create incident for WEB-003
  const incWeb003 = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'FEE_STATUS_TAMPERING',
      user_id: 'student1@college.edu',
      ip_address: '10.26.224.82',
    },
    riskScore: 94,
  });

  // Attempt to acknowledge using WEB-001's client ID
  const crossTenantAck = await criticalIncidentService.acknowledgeCriticalIncident({
    incidentId: incWeb003.id,
    userId: ANALYST_USER_ID,
    userRole: 'ANALYST',
    clientId: CLIENT_WEB001_ID, // Mismatched tenant
  });

  assert.equal(crossTenantAck.success, false);
  assert.equal(crossTenantAck.statusCode, 404, 'Mismatched tenant cannot access or acknowledge incident');

  // Verify incident for WEB-003 remained PENDING_ACKNOWLEDGEMENT
  const freshInc = mockDb.incidents.find(i => i.id === incWeb003.id);
  assert.equal(freshInc.status, 'PENDING_ACKNOWLEDGEMENT');
});

// =============================================================================
// Test 13: Exact Session Release: Releases only the exact diverted session
// =============================================================================
test('13. Exact Session Release: Releases only the exact diverted session', async () => {
  setupMockDatabase();

  const incident = await criticalIncidentService.processCriticalIncidentCreation({
    website: MOCK_WEB003,
    recordedEvent: {
      event_type: 'UNAUTHORIZED_MARKS_MODIFICATION',
      user_id: 'student1@college.edu',
      ip_address: '10.26.224.82',
    },
    riskScore: 95,
  });

  // Divert exact session
  const divertRes = await criticalIncidentService.manualRedirectToHoneypot({
    incidentId: incident.id,
    userId: ANALYST_USER_ID,
    userRole: 'ANALYST',
    clientId: CLIENT_WEB003_ID,
    reason: 'Active tampering',
    sessionId: 'SESS-EXACT-771',
  });
  assert.equal(divertRes.success, true);
  assert.equal(divertRes.incident.diversion_details.diversion_scope, 'EXACT_SESSION');

  // Analyst releases the exact session
  const releaseRes = await criticalIncidentService.releaseHoneypotAccount({
    incidentId: incident.id,
    sessionId: divertRes.honeypot_session.session_id,
    userId: ANALYST_USER_ID,
    userRole: 'ANALYST',
    clientId: CLIENT_WEB003_ID,
    reason: 'Analyst verified remediation for session SESS-EXACT-771',
  });

  assert.equal(releaseRes.success, true);
  assert.equal(releaseRes.statusCode, 200);

  const updatedInc = mockDb.incidents.find(i => i.id === incident.id);
  assert.equal(updatedInc.status, 'RESOLVED');

  const hpSess = mockDb.honeypotSessions.find(s => s.session_id === divertRes.honeypot_session.session_id);
  assert.equal(hpSess.status, 'TERMINATED');
  assert.equal(hpSess.account_diversion_status, 'RELEASED');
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
