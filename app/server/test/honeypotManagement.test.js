'use strict';
/**
 * honeypotManagement.test.js
 * Automated test suite for Honeypot Management & Decoy Deception module in SOC CoPilot.
 *
 * Covers:
 * 1. Decoy Synthetic Data Models (100% synthetic, pure isolation from real ERP)
 * 2. Decoy ERP Simulation & High-Fidelity Forensic Activity Generation
 * 3. Honeypot Session Lifecycle (Creation, Status Filtering, Containment Termination)
 * 4. Tamper-evident Evidence Export with SHA-256 Checksums
 * 5. Strict Multi-Tenant Isolation Guarantees (Client A vs Client B separation)
 * 6. Persistent Configuration Controls & Bounds Enforcement
 */

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');

const honeypotService = require('../src/services/honeypotService');

// Mock Tenants
const CLIENT_A_ID = '38bb0a75-083c-45ee-820d-226b5d311dec'; // SSGM ERP Client
const CLIENT_B_ID = '99999999-9999-9999-9999-999999999999'; // Independent Tenant

// In-Memory Database Mock for Isolated & Deterministic Execution
const inMemoryDb = {
  sessions: [],
  activities: [],
  configs: new Map(),
  investigations: [],
};

function setupMockDatabase() {
  honeypotService.setQueryFn(async (sql, params = []) => {
    const normSql = sql.replace(/\s+/g, ' ').trim();

    // 1. Insert into honeypot_sessions
    if (normSql.includes('INSERT INTO honeypot_sessions')) {
      const session = {
        id: `sess-uuid-${Date.now()}-${Math.random()}`,
        session_id: params[0],
        client_id: params[1],
        website_id: params[2],
        user_id: params[3],
        user_identifier: params[4],
        source_ip: params[5],
        user_agent: params[6],
        incident_id: params[7] || null,
        status: 'ACTIVE',
        redirected_at: new Date().toISOString(),
        last_activity_at: new Date().toISOString(),
        activity_count: 1,
        metadata: JSON.parse(params[8] || '{}'),
        created_at: new Date().toISOString(),
      };
      inMemoryDb.sessions.push(session);
      return { rows: [session] };
    }

    // 2. Insert into honeypot_activities
    if (normSql.includes('INSERT INTO honeypot_activities')) {
      const act = {
        id: `act-uuid-${Date.now()}-${Math.random()}`,
        session_id: params[0],
        client_id: params[1],
        website_id: params[2],
        incident_id: params[3],
        activity_type: params[4],
        target_module: params[5],
        action_attempted: params[6],
        endpoint: params[7],
        http_method: params[8],
        severity: params[9],
        payload_captured: JSON.parse(params[10] || '{}'),
        forensic_details: JSON.parse(params[11] || '{}'),
        created_at: new Date().toISOString(),
      };
      inMemoryDb.activities.push(act);
      return { rows: [act] };
    }

    // 3. Update honeypot_sessions activity_count
    if (normSql.includes('UPDATE honeypot_sessions') && normSql.includes('activity_count = activity_count + 1')) {
      const sessId = params[0];
      const sess = inMemoryDb.sessions.find(s => s.session_id === sessId);
      if (sess) {
        sess.activity_count += 1;
        sess.last_activity_at = new Date().toISOString();
      }
      return { rows: sess ? [sess] : [] };
    }

    // 4. Update honeypot_sessions termination
    if (normSql.includes('UPDATE honeypot_sessions') && normSql.includes("status = 'TERMINATED'")) {
      const clientId = params[0];
      const sessId = params[1];
      const termBy = params[2];
      const sess = inMemoryDb.sessions.find(s => s.client_id === clientId && s.session_id === sessId);
      if (sess) {
        sess.status = 'TERMINATED';
        sess.terminated_at = new Date().toISOString();
        sess.terminated_by = termBy;
      }
      return { rows: sess ? [sess] : [] };
    }

    // 5. Query single session by client_id and session_id
    if (normSql.includes('SELECT * FROM honeypot_sessions WHERE client_id = $1 AND session_id = $2')) {
      const clientId = params[0];
      const sessId = params[1];
      const sess = inMemoryDb.sessions.find(s => s.client_id === clientId && s.session_id === sessId);
      return { rows: sess ? [sess] : [] };
    }

    // 6. Query activities by client_id and session_id
    if (normSql.includes('SELECT * FROM honeypot_activities WHERE client_id = $1 AND session_id = $2')) {
      const clientId = params[0];
      const sessId = params[1];
      const acts = inMemoryDb.activities.filter(a => a.client_id === clientId && a.session_id === sessId);
      return { rows: acts };
    }

    // 7. Query investigations
    if (normSql.includes('SELECT * FROM honeypot_investigations WHERE client_id = $1')) {
      return { rows: [] };
    }

    // 8. Query sessions list with filters
    if (normSql.includes('SELECT COUNT(*) AS total FROM honeypot_sessions hs')) {
      const clientId = params[0];
      let filtered = inMemoryDb.sessions.filter(s => s.client_id === clientId);
      if (params.includes('ACTIVE')) {
        filtered = filtered.filter(s => s.status === 'ACTIVE');
      }
      return { rows: [{ total: filtered.length }] };
    }

    if (normSql.includes('SELECT hs.id, hs.session_id, hs.client_id')) {
      const clientId = params[0];
      let filtered = inMemoryDb.sessions.filter(s => s.client_id === clientId);
      if (params.includes('ACTIVE')) {
        filtered = filtered.filter(s => s.status === 'ACTIVE');
      }
      return { rows: filtered };
    }

    // 9. Honeypot Configurations
    if (normSql.includes('SELECT * FROM honeypot_configurations WHERE client_id = $1')) {
      const clientId = params[0];
      const cfg = inMemoryDb.configs.get(clientId);
      return { rows: cfg ? [cfg] : [] };
    }

    if (normSql.includes('INSERT INTO honeypot_configurations')) {
      const clientId = params[0];
      const cfg = {
        client_id: clientId,
        enabled: true,
        auto_diversion_enabled: true,
        response_timeout_seconds: 60,
        eligible_categories: ['FINANCIAL_INTEGRITY', 'ACADEMIC_INTEGRITY', 'BRUTE_FORCE'],
        email_notifications: true,
        notification_recipients: 'soc-alerts@college.edu',
      };
      inMemoryDb.configs.set(clientId, cfg);
      return { rows: [cfg] };
    }

    if (normSql.includes('UPDATE honeypot_configurations')) {
      const clientId = params[0];
      const cfg = {
        client_id: clientId,
        enabled: params[1],
        auto_diversion_enabled: params[2],
        response_timeout_seconds: params[3],
        eligible_categories: JSON.parse(params[4] || '[]'),
        email_notifications: params[5],
        notification_recipients: params[6],
        updated_by: params[7],
      };
      inMemoryDb.configs.set(clientId, cfg);
      return { rows: [cfg] };
    }

    return { rows: [] };
  });
}

before(() => {
  setupMockDatabase();
});

// =============================================================================
// Test 1: Synthetic Decoy ERP Data Models & Isolation
// =============================================================================
test('1. Synthetic Decoy ERP Models: All 6 modules defined with isolated synthetic data', () => {
  assert.equal(honeypotService.DECOY_MODULES.length, 6);
  assert.deepEqual(honeypotService.DECOY_MODULES, ['STUDENT', 'ATTENDANCE', 'MARKS', 'FEES', 'DOCUMENTS', 'REPORTS']);

  // Check Students Synthetic Model
  const students = honeypotService.getDecoySyntheticData('students');
  assert.ok(Array.isArray(students) && students.length > 0);
  assert.ok(students[0].roll_no.startsWith('UCS23M'));
  assert.ok(students[0].email.includes('fake-college.edu'));

  // Check Attendance Synthetic Model
  const attendance = honeypotService.getDecoySyntheticData('attendance');
  assert.ok(Array.isArray(attendance) && attendance.length > 0);
  assert.ok(attendance[0].subject_code);
  assert.ok(typeof attendance[0].percentage === 'number');

  // Check Marks Synthetic Model
  const marks = honeypotService.getDecoySyntheticData('marks');
  assert.ok(Array.isArray(marks) && marks.length > 0);
  assert.ok(marks[0].subject);
  assert.ok(marks[0].grade);

  // Check Fees Synthetic Model
  const fees = honeypotService.getDecoySyntheticData('fees');
  assert.ok(Array.isArray(fees) && fees.length > 0);
  assert.ok(fees[0].fee_type);
  assert.ok(fees[0].status);

  // Check Documents Synthetic Model
  const docs = honeypotService.getDecoySyntheticData('documents');
  assert.ok(Array.isArray(docs) && docs.length > 0);
  assert.ok(docs[0].title.includes('CONFIDENTIAL') || docs[0].title.includes('Restricted'));
  assert.ok(docs[0].classification);

  // Check Reports Synthetic Model
  const reports = honeypotService.getDecoySyntheticData('reports');
  assert.ok(Array.isArray(reports) && reports.length > 0);
  assert.ok(reports[0].format);
});

// =============================================================================
// Test 2: Simulated Decoy Action Execution & Activity Generation
// =============================================================================
test('2. Decoy ERP Simulation: Captures simulated adversary actions into honeypot intelligence', async () => {
  // Test Fee Tampering Simulation (CRITICAL severity)
  const feeAction = await honeypotService.simulateDecoyAction(CLIENT_A_ID, null, {
    module: 'FEES',
    action: 'FEE_STATUS_TAMPERING',
    endpoint: '/api/fees/SYN-FEE-402',
    method: 'PUT',
    payload: { fee_id: 'SYN-FEE-402', previous_status: 'PENDING', attempted_status: 'PAID' },
    user_identifier: 'student1@college.edu',
    source_ip: '10.26.224.82',
  });

  assert.equal(feeAction.success, true);
  assert.ok(feeAction.session_id.startsWith('HPS-'));
  assert.equal(feeAction.activity.severity, 'CRITICAL');
  assert.equal(feeAction.activity.activity_type, 'FEE_MODIFICATION_ATTEMPT');
  assert.equal(feeAction.activity.target_module, 'FEES');
  assert.equal(feeAction.simulated_response.synthetic, true);

  // Test Grade Tampering Simulation (CRITICAL severity)
  const markAction = await honeypotService.simulateDecoyAction(CLIENT_A_ID, feeAction.session_id, {
    module: 'MARKS',
    action: 'UNAUTHORIZED_MARKS_MODIFICATION',
    endpoint: '/api/marks/SYN-MRK-303',
    method: 'PUT',
    payload: { student_id: 'SYN-STU-1003', previous_marks: 46, attempted_marks: 98 },
  });

  assert.equal(markAction.success, true);
  assert.equal(markAction.session_id, feeAction.session_id);
  assert.equal(markAction.activity.severity, 'CRITICAL');
  assert.equal(markAction.activity.activity_type, 'MARKS_MODIFICATION_ATTEMPT');

  // Test Confidential Document Access (HIGH severity)
  const docAction = await honeypotService.simulateDecoyAction(CLIENT_A_ID, feeAction.session_id, {
    module: 'DOCUMENTS',
    action: 'CONFIDENTIAL_DOCUMENT_ACCESS',
    endpoint: '/api/documents/SYN-DOC-501',
    method: 'GET',
    payload: { doc_id: 'SYN-DOC-501', title: 'CS404_EndSemester_QuestionPaper_Draft_CONFIDENTIAL.pdf' },
  });

  assert.equal(docAction.success, true);
  assert.equal(docAction.activity.severity, 'HIGH');
  assert.equal(docAction.activity.activity_type, 'DOCUMENT_ACCESS_ATTEMPT');

  // Clean up / Terminate session
  await honeypotService.terminateHoneypotSession(CLIENT_A_ID, feeAction.session_id, {
    terminated_by: 'TEST_RUNNER',
    reason: 'Automated test suite teardown',
  });
});

// =============================================================================
// Test 3: Honeypot Session Lifecycle & Filtering
// =============================================================================
test('3. Session Lifecycle: Session creation, filtering, and containment isolation', async () => {
  const session = await honeypotService.createHoneypotSession(CLIENT_A_ID, {
    website_id: 'WEB-003',
    user_id: 'adversary-test-99',
    user_identifier: 'test.attacker@college.edu',
    source_ip: '198.51.100.99',
    user_agent: 'Adversary-Scanner-Test/2.0',
    incident_id: 'INC-TEST-001',
    metadata: { test_suite: true },
  });

  assert.ok(session.session_id);
  assert.equal(session.status, 'ACTIVE');
  assert.equal(session.website_id, 'WEB-003');

  // Fetch list with status filter
  const activeSessions = await honeypotService.getHoneypotSessions(CLIENT_A_ID, { status: 'ACTIVE' });
  assert.ok(activeSessions.sessions.some(s => s.session_id === session.session_id));

  // Terminate session
  const terminated = await honeypotService.terminateHoneypotSession(CLIENT_A_ID, session.session_id, {
    terminated_by: 'ANALYST:JaneDoe',
    reason: 'Manual containment isolation test',
  });

  assert.equal(terminated.status, 'TERMINATED');
  assert.equal(terminated.terminated_by, 'ANALYST:JaneDoe');
  assert.ok(terminated.terminated_at);

  // Terminated sessions reject new activities
  await assert.rejects(async () => {
    await honeypotService.recordHoneypotActivity(CLIENT_A_ID, {
      session_id: session.session_id,
      activity_type: 'PAGE_VISIT',
      target_module: 'STUDENT',
      action_attempted: 'POST_TERMINATION_ATTEMPT',
    });
  }, /Cannot record activity on terminated honeypot session/);
});

// =============================================================================
// Test 4: Forensic Evidence Export & SHA-256 Integrity Verification
// =============================================================================
test('4. Forensic Evidence Export: Generates tamper-proof JSON dossier with SHA-256 hash', async () => {
  const session = await honeypotService.createHoneypotSession(CLIENT_A_ID, {
    website_id: 'WEB-003',
    user_id: 'forensic-test-user',
    user_identifier: 'forensic.test@college.edu',
    source_ip: '10.26.224.95',
  });

  // Record 2 distinct activities
  await honeypotService.recordHoneypotActivity(CLIENT_A_ID, {
    session_id: session.session_id,
    activity_type: 'SEARCH',
    target_module: 'DOCUMENTS',
    action_attempted: 'KEYWORD_SEARCH_QUESTION_PAPERS',
    endpoint: '/decoy/documents?q=final_exam',
    severity: 'LOW',
    payload_captured: { query: 'final_exam' },
  });

  await honeypotService.recordHoneypotActivity(CLIENT_A_ID, {
    session_id: session.session_id,
    activity_type: 'FEE_MODIFICATION_ATTEMPT',
    target_module: 'FEES',
    action_attempted: 'DIRECT_API_FEE_OVERRIDE',
    endpoint: '/decoy/fees/SYN-FEE-401',
    severity: 'CRITICAL',
    payload_captured: { fee_id: 'SYN-FEE-401', attempted_amount: 0 },
  });

  // Export forensic package
  const dossier = await honeypotService.exportSessionEvidence(CLIENT_A_ID, session.session_id);

  assert.ok(dossier.export_metadata);
  assert.equal(dossier.export_metadata.evidence_integrity, 'TAMPER_PROOF_IMMUTABLE');
  assert.equal(typeof dossier.export_metadata.sha256_checksum, 'string');
  assert.equal(dossier.export_metadata.sha256_checksum.length, 64); // SHA-256 hex string

  assert.equal(dossier.session_summary.session_id, session.session_id);
  assert.ok(dossier.activity_timeline.length >= 2);
});

// =============================================================================
// Test 5: Multi-Tenant Isolation Guarantee
// =============================================================================
test('5. Multi-Tenant Isolation: Tenant B cannot access or modify Tenant A honeypot sessions', async () => {
  const sessionA = await honeypotService.createHoneypotSession(CLIENT_A_ID, {
    website_id: 'WEB-003',
    user_id: 'tenant-a-user',
    user_identifier: 'tenant.a@college.edu',
    source_ip: '10.26.224.11',
  });

  // Tenant B cannot retrieve session A
  const detailsByB = await honeypotService.getHoneypotSessionDetails(CLIENT_B_ID, sessionA.session_id);
  assert.equal(detailsByB, null);

  // Tenant B cannot terminate session A
  await assert.rejects(async () => {
    await honeypotService.terminateHoneypotSession(CLIENT_B_ID, sessionA.session_id, {
      terminated_by: 'ATTACKER_TENANT_B',
    });
  }, /Honeypot session .* not found/);

  // Tenant B cannot record activities on session A
  await assert.rejects(async () => {
    await honeypotService.recordHoneypotActivity(CLIENT_B_ID, {
      session_id: sessionA.session_id,
      activity_type: 'PAGE_VISIT',
      target_module: 'STUDENT',
      action_attempted: 'CROSS_TENANT_TAMPER',
    });
  }, /not found for this tenant/);
});

// =============================================================================
// Test 6: Persistent Configuration Controls & Bounds Enforcement
// =============================================================================
test('6. Configuration Controls: Persistent settings, timeout bounds, and category management', async () => {
  const initialConfig = await honeypotService.getHoneypotConfig(CLIENT_A_ID);
  assert.ok(initialConfig);
  assert.equal(typeof initialConfig.enabled, 'boolean');
  assert.equal(typeof initialConfig.response_timeout_seconds, 'number');

  // Update configuration
  const updated = await honeypotService.updateHoneypotConfig(CLIENT_A_ID, {
    enabled: true,
    auto_diversion_enabled: true,
    response_timeout_seconds: 60, // Exact 60-second requirement
    eligible_categories: ['FINANCIAL_INTEGRITY', 'ACADEMIC_INTEGRITY', 'BRUTE_FORCE'],
    email_notifications: true,
    notification_recipients: 'soc-lead@college.edu',
    updated_by: 'SuperAdmin',
  });

  assert.equal(updated.enabled, true);
  assert.equal(updated.auto_diversion_enabled, true);
  assert.equal(updated.response_timeout_seconds, 60);
  assert.equal(updated.notification_recipients, 'soc-lead@college.edu');

  // Test bounds enforcement (Timeout clamped to minimum 10 and max 600)
  const clamped = await honeypotService.updateHoneypotConfig(CLIENT_A_ID, {
    response_timeout_seconds: 9999, // Should clamp to 600
  });
  assert.equal(clamped.response_timeout_seconds, 600);

  const clampedMin = await honeypotService.updateHoneypotConfig(CLIENT_A_ID, {
    response_timeout_seconds: 2, // Should clamp to 10
  });
  assert.equal(clampedMin.response_timeout_seconds, 10);

  // Restore 60 seconds
  await honeypotService.updateHoneypotConfig(CLIENT_A_ID, {
    response_timeout_seconds: 60,
  });
});
