const { describe, it, beforeEach, after } = require('node:test');
const assert = require('assert');
const crypto = require('crypto');
const criticalIncidentService = require('../src/services/criticalIncidentService');
const { manualRedirectToHoneypot } = criticalIncidentService;
const erpResponseService = require('../src/services/erpResponseService');
const emailService = require('../src/services/emailService');
const auditService = require('../src/services/auditService');
const { pool } = require('../src/db/pool');

// Mock email and audit services to prevent external calls/db constraints during tests
emailService.sendCriticalIncidentImmediateEmail = async () => ({ success: true });
emailService.sendAccountBlockedEmail = async () => ({ success: true });
auditService.logEvent = async () => ({ success: true });

describe('SOC Backend Manual Honeypot Diversion Test Suite (Phase 1)', () => {
  after(async () => {
    if (pool && typeof pool.end === 'function') {
      await pool.end();
    }
  });
  const testClientId = '38bb0a75-083c-45ee-820d-226b5d311dec';
  const testWebsiteId = 'WEB-003';

  let mockIncidents = [];
  let mockHoneypotSessions = [];
  let mockHoneypotActivities = [];

  beforeEach(() => {
    mockIncidents = [];
    mockHoneypotSessions = [];
    mockHoneypotActivities = [];

    // Mock DB queries for deterministic testing
    criticalIncidentService.setQueryFn(async (sql, params = []) => {
      const normSql = sql.replace(/\s+/g, ' ').trim();

      // DDL migrations
      if (normSql.startsWith('ALTER TABLE') || normSql.startsWith('CREATE TABLE') || normSql.startsWith('CREATE INDEX')) {
        return { rows: [] };
      }

      // SELECT FROM incidents
      if (normSql.startsWith('SELECT') && normSql.includes('FROM incidents')) {
        if (normSql.includes('WHERE (id::text = $1 OR incident_id = $1) AND client_id = $2')) {
          const idOrRef = params[0];
          const cId = params[1];
          const inc = mockIncidents.find(i => (i.id === idOrRef || i.incident_id === idOrRef) && i.client_id === cId);
          return { rows: inc ? [inc] : [] };
        }
        return { rows: mockIncidents };
      }

      // UPDATE incidents
      if (normSql.startsWith('UPDATE incidents')) {
        const id = params[params.length - 2];
        const cId = params[params.length - 1];
        const inc = mockIncidents.find(i => i.id === id && i.client_id === cId);
        if (inc) {
          if (normSql.includes("SET status = 'DIVERTED_TO_HONEYPOT'")) {
            inc.status = 'DIVERTED_TO_HONEYPOT';
            inc.response_type = 'MANUAL_HONEYPOT_DIVERSION';
            inc.response_status = 'SUCCESS';
            inc.honeypot_session_id = params[0];
            inc.diversion_status = 'DIVERTED';
            inc.diversion_details = typeof params[1] === 'string' ? JSON.parse(params[1]) : params[1];
            inc.erp_confirmation_status = 'CONFIRMED';
            inc.acknowledgement_deadline = null;
          } else if (normSql.includes("SET status = 'DIVERSION_FAILED'")) {
            inc.status = 'DIVERSION_FAILED';
            inc.response_type = 'MANUAL_HONEYPOT_DIVERSION';
            inc.response_status = 'FAILED';
            inc.diversion_status = 'FAILED';
            inc.diversion_details = typeof params[0] === 'string' ? JSON.parse(params[0]) : params[0];
            inc.erp_confirmation_status = 'FAILED';
          }
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      // INSERT INTO honeypot_sessions
      if (normSql.includes('INSERT INTO honeypot_sessions')) {
        const session = {
          id: crypto.randomUUID(),
          session_id: `HPS-${Math.floor(100000 + Math.random() * 900000)}-${testWebsiteId}`,
          client_id: params[0],
          website_id: params[1],
          user_id: params[2],
          user_identifier: params[3],
          source_ip: params[4],
          incident_id: params[5],
          status: 'ACTIVE',
        };
        mockHoneypotSessions.push(session);
        return { rows: [session] };
      }

      // UPDATE honeypot_sessions
      if (normSql.startsWith('UPDATE honeypot_sessions')) {
        return { rows: [] };
      }

      // INSERT INTO honeypot_activities
      if (normSql.includes('INSERT INTO honeypot_activities')) {
        mockHoneypotActivities.push({ id: crypto.randomUUID(), payload: params });
        return { rows: [{ id: crypto.randomUUID() }] };
      }

      // Audit logs
      if (normSql.includes('INSERT INTO audit_logs')) {
        return { rows: [{ id: crypto.randomUUID() }] };
      }

      return { rows: [] };
    });
  });

  function createTestIncident({ id, externalUserId, activeSessionId, status = 'PENDING_ACKNOWLEDGEMENT' }) {
    const inc = {
      id: id || crypto.randomUUID(),
      incident_id: `INC-${Math.floor(100000 + Math.random() * 900000)}`,
      client_id: testClientId,
      website_id: testWebsiteId,
      external_user_id: externalUserId || 'student1@college.edu',
      target_user: externalUserId || 'student1@college.edu',
      status,
      severity: 'CRITICAL',
      source_ip: '192.168.1.100',
      evidence: activeSessionId ? { active_session_id: activeSessionId } : {},
      acknowledgement_deadline: new Date(Date.now() + 60000).toISOString(),
      diversion_status: 'NONE',
    };
    mockIncidents.push(inc);
    return inc;
  }

  it('1. Successful manual diversion: Dispatches to ERP, confirms status APPLIED, and marks DIVERTED_TO_HONEYPOT', async () => {
    const inc = createTestIncident({
      externalUserId: 'student1@college.edu',
      activeSessionId: 'sess-active-erp-student1-12345',
    });

    let capturedParams = null;
    const originalDispatch = erpResponseService.dispatchErpHoneypotDiversion;

    try {
      erpResponseService.dispatchErpHoneypotDiversion = async (params) => {
        capturedParams = params;
        return {
          success: true,
          statusCode: 200,
          erpData: {
            success: true,
            action: 'DIVERT_HONEYPOT',
            status: 'APPLIED',
            session_id: params.sessionId,
            external_user_id: params.externalUserId,
            applied_at: new Date().toISOString(),
            message: 'Session diverted to honeypot portal successfully',
          },
        };
      };

      const result = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: '11111111-1111-1111-1111-111111111111',
        userRole: 'ANALYST',
        clientId: testClientId,
        reason: 'Analyst manual containment: suspicious marks tampering',
      });

      assert.strictEqual(result.success, true, 'Diversion must succeed');
      assert.strictEqual(result.statusCode, 200);
      assert.ok(result.honeypot_session, 'Honeypot session must be generated');
      assert.strictEqual(capturedParams.sessionId, 'sess-active-erp-student1-12345');
      assert.strictEqual(capturedParams.externalUserId, 'student1@college.edu');
      assert.strictEqual(capturedParams.websiteId, 'WEB-003');

      // Verify incident state update
      assert.strictEqual(inc.status, 'DIVERTED_TO_HONEYPOT');
      assert.strictEqual(inc.diversion_status, 'DIVERTED');
      assert.strictEqual(inc.erp_confirmation_status, 'CONFIRMED');
      assert.strictEqual(inc.acknowledgement_deadline, null, 'Automated deadline must be cleared');
      assert.strictEqual(inc.diversion_details.target_session, 'sess-active-erp-student1-12345');
    } finally {
      erpResponseService.dispatchErpHoneypotDiversion = originalDispatch;
    }
  });

  it('2. Missing session ID: Rejects without generating synthetic fallback and records DIVERSION_FAILED', async () => {
    // Incident with NO session ID anywhere in evidence
    const inc = createTestIncident({
      externalUserId: 'student1@college.edu',
      activeSessionId: null,
    });

    let dispatchCalled = false;
    const originalDispatch = erpResponseService.dispatchErpHoneypotDiversion;

    try {
      erpResponseService.dispatchErpHoneypotDiversion = async () => {
        dispatchCalled = true;
        return { success: true };
      };

      const result = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: '11111111-1111-1111-1111-111111111111',
        userRole: 'ANALYST',
        clientId: testClientId,
        reason: 'Attempting diversion without correlated session',
      });

      assert.strictEqual(result.success, false, 'Must fail when session is missing');
      assert.strictEqual(result.statusCode, 400);
      assert.ok(result.error.includes('No active suspicious ERP session identified'));
      assert.strictEqual(dispatchCalled, false, 'Must not dispatch to ERP without valid session');

      // Verify incident recorded DIVERSION_FAILED
      assert.strictEqual(inc.status, 'DIVERSION_FAILED');
      assert.strictEqual(inc.diversion_status, 'FAILED');
      assert.ok(inc.diversion_details.reason.includes('No active suspicious ERP session identified'));
    } finally {
      erpResponseService.dispatchErpHoneypotDiversion = originalDispatch;
    }
  });

  it('3. ERP Rejection / Failure: Records DIVERSION_FAILED with actual reason and returns 502/4xx', async () => {
    const inc = createTestIncident({
      externalUserId: 'student1@college.edu',
      activeSessionId: 'sess-active-reject-test',
    });

    const originalDispatch = erpResponseService.dispatchErpHoneypotDiversion;

    try {
      erpResponseService.dispatchErpHoneypotDiversion = async () => {
        return {
          success: false,
          statusCode: 403,
          error: "Website ID 'WEB-003' rejected diversion: Session not found or expired",
          erpData: { success: false, status: 'FAILED', message: 'Session not found or expired' },
        };
      };

      const result = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: '11111111-1111-1111-1111-111111111111',
        userRole: 'ANALYST',
        clientId: testClientId,
        reason: 'Testing ERP rejection handling',
      });

      assert.strictEqual(result.success, false, 'Must report failure when ERP rejects');
      assert.strictEqual(result.statusCode, 403);
      assert.ok(result.error.includes('Session not found or expired'));

      // Verify incident state update: MUST NOT be DIVERTED_TO_HONEYPOT
      assert.strictEqual(inc.status, 'DIVERSION_FAILED');
      assert.strictEqual(inc.diversion_status, 'FAILED');
      assert.strictEqual(inc.erp_confirmation_status, 'FAILED');
      assert.ok(inc.diversion_details.reason.includes('Session not found or expired'));
    } finally {
      erpResponseService.dispatchErpHoneypotDiversion = originalDispatch;
    }
  });

  it('4. Explicit sessionId parameter overrides evidence session and dispatches accurately', async () => {
    const inc = createTestIncident({
      externalUserId: 'student1@college.edu',
      activeSessionId: 'sess-stale-from-telemetry',
    });

    let dispatchedSession = null;
    const originalDispatch = erpResponseService.dispatchErpHoneypotDiversion;

    try {
      erpResponseService.dispatchErpHoneypotDiversion = async (params) => {
        dispatchedSession = params.sessionId;
        return {
          success: true,
          statusCode: 200,
          erpData: { success: true, status: 'APPLIED', session_id: params.sessionId },
        };
      };

      const result = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: '11111111-1111-1111-1111-111111111111',
        userRole: 'ADMIN',
        clientId: testClientId,
        sessionId: 'sess-freshly-verified-by-admin',
        reason: 'Admin explicitly verified active session ID',
      });

      assert.strictEqual(result.success, true);
      assert.strictEqual(dispatchedSession, 'sess-freshly-verified-by-admin', 'Must dispatch explicit analyst-supplied session');
      assert.strictEqual(inc.status, 'DIVERTED_TO_HONEYPOT');
      assert.strictEqual(inc.diversion_details.target_session, 'sess-freshly-verified-by-admin');
    } finally {
      erpResponseService.dispatchErpHoneypotDiversion = originalDispatch;
    }
  });

  it('5. Role authorization: Denies users without ADMIN or ANALYST role', async () => {
    const inc = createTestIncident({
      externalUserId: 'student1@college.edu',
      activeSessionId: 'sess-active-role-test',
    });

    const result = await manualRedirectToHoneypot({
      incidentId: inc.id,
      userId: '44444444-4444-4444-4444-444444444444',
      userRole: 'VIEWER',
      clientId: testClientId,
      reason: 'Unauthorized role attempt',
    });

    assert.strictEqual(result.success, false);
    assert.strictEqual(result.statusCode, 403);
    assert.ok(result.error.includes('Only Client Administrators or Security Analysts'));
    assert.strictEqual(inc.status, 'PENDING_ACKNOWLEDGEMENT', 'Status must not change');
  });
});
