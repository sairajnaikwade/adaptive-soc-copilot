'use strict';

/**
 * honeypotSessionCorrelationFix.test.js
 * Verification of Honeypot session correlation fix:
 * 1. actor.session_id survives sanitization.
 * 2. metadata.session_id survives.
 * 3. metadata.active_session_id survives.
 * 4. Invalid session IDs are rejected.
 * 5. JWT/access/refresh/session tokens remain stripped.
 * 6. Passwords, cookies, and API secrets remain stripped.
 * 7. Critical incident evidence retains the exact active session ID.
 * 8. Missing session still fails closed.
 * 9. Manual diversion dispatches the exact correlated session.
 * 10. Automatic 60-second workflow remains intact.
 */

const { describe, it, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');

const {
  sanitizeMetadata,
  isValidErpSessionId,
  normalizeEventPayload,
} = require('../src/services/securityEventService');

const {
  processCriticalIncidentCreation,
  manualRedirectToHoneypot,
  acknowledgeCriticalIncident,
  handleAcknowledgementTimeout,
  setQueryFn,
} = require('../src/services/criticalIncidentService');

const erpResponseService = require('../src/services/erpResponseService');
const honeypotService = require('../src/services/honeypotService');

describe('Honeypot Session Correlation Fix Test Suite', () => {
  const VALID_UUID_SESSION = '49b4c09d-8d51-4e4c-83b8-9b88cf1a23e1';
  const VALID_TEST_SESSION = 'sess-active-erp-student1-12345';
  const VALID_CLIENT_ID = '38bb0a75-083c-45ee-820d-226b5d311dec';
  const SENSITIVE_JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

  // ---------------------------------------------------------------------------
  // 1. Sanitization & Validation Tests
  // ---------------------------------------------------------------------------
  describe('Sanitization & ERP Session Validation', () => {
    it('1. actor.session_id survives sanitization when formatted as a valid ERP UUID', () => {
      const input = {
        actor: {
          user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
          email: 'student1@college.edu',
          role: 'STUDENT',
          session_id: VALID_UUID_SESSION,
        },
      };

      const result = sanitizeMetadata(input);
      assert.ok(result.actor, 'actor must be preserved');
      assert.strictEqual(result.actor.session_id, VALID_UUID_SESSION, 'actor.session_id must survive sanitization');
      assert.strictEqual(result.actor.email, 'student1@college.edu');
    });

    it('2. metadata.session_id survives sanitization', () => {
      const input = {
        session_id: VALID_UUID_SESSION,
        module: 'attendance',
      };

      const result = sanitizeMetadata(input);
      assert.strictEqual(result.session_id, VALID_UUID_SESSION, 'metadata.session_id must survive');
      assert.strictEqual(result.module, 'attendance');
    });

    it('3. metadata.active_session_id and correlated_session_id survive sanitization', () => {
      const input = {
        active_session_id: VALID_UUID_SESSION,
        correlated_session_id: VALID_TEST_SESSION,
      };

      const result = sanitizeMetadata(input);
      assert.strictEqual(result.active_session_id, VALID_UUID_SESSION, 'active_session_id must survive');
      assert.strictEqual(result.correlated_session_id, VALID_TEST_SESSION, 'correlated_session_id must survive');
    });

    it('4. Invalid session IDs are rejected and omitted from sanitized output', () => {
      const invalidInputs = [
        { session_id: 'invalid-session-string' },
        { session_id: "' OR 1=1 --" },
        { session_id: '<script>alert(1)</script>' },
        { session_id: '' },
        { session_id: '   ' },
        { session_id: 12345 },
        { session_id: null },
        { session_id: 'a'.repeat(120) },
      ];

      for (const input of invalidInputs) {
        const result = sanitizeMetadata(input);
        assert.strictEqual(result.session_id, undefined, `Invalid session ID ${JSON.stringify(input.session_id)} must not be retained`);
      }
    });

    it('5. JWT/access/refresh/session tokens remain strictly stripped even if passed in session_token', () => {
      const input = {
        jwt: SENSITIVE_JWT,
        access_token: 'access-token-secret-value-123',
        refresh_token: 'refresh-token-secret-value-456',
        session_token: VALID_UUID_SESSION, // Token variant must be stripped despite containing UUID
        bearer_token: 'bearer some-secret',
        session_id: SENSITIVE_JWT, // JWT passed in session_id must be rejected
      };

      const result = sanitizeMetadata(input);
      assert.strictEqual(result.jwt, undefined, 'jwt must be stripped');
      assert.strictEqual(result.access_token, undefined, 'access_token must be stripped');
      assert.strictEqual(result.refresh_token, undefined, 'refresh_token must be stripped');
      assert.strictEqual(result.session_token, undefined, 'session_token must be stripped');
      assert.strictEqual(result.bearer_token, undefined, 'bearer_token must be stripped');
      assert.strictEqual(result.session_id, undefined, 'JWT in session_id must be rejected and omitted');
    });

    it('6. Passwords, cookies, and API secrets remain strictly stripped', () => {
      const input = {
        password: 'PlainTextPassword123!',
        password_hash: '$2b$12$e8F0...',
        cookie: 'connect.sid=s%3A...',
        session_cookie: 'session_id_cookie=abc',
        api_key: 'soc_live_secret_key_8812',
        secret_key: 'super-secret-key-material',
        actor: {
          password: 'secret-nested-password',
          session_id: VALID_UUID_SESSION,
        },
      };

      const result = sanitizeMetadata(input);
      assert.strictEqual(result.password, undefined);
      assert.strictEqual(result.password_hash, undefined);
      assert.strictEqual(result.cookie, undefined);
      assert.strictEqual(result.session_cookie, undefined);
      assert.strictEqual(result.api_key, undefined);
      assert.strictEqual(result.secret_key, undefined);
      assert.strictEqual(result.actor.password, undefined);
      assert.strictEqual(result.actor.session_id, VALID_UUID_SESSION, 'session_id inside actor must still survive');
    });
  });

  // ---------------------------------------------------------------------------
  // 2. Telemetry Normalization Ingestion Flow
  // ---------------------------------------------------------------------------
  describe('Telemetry Normalization Ingestion Flow', () => {
    it('7. normalizeEventPayload preserves session ID in event and metadata', () => {
      const rawPayload = {
        event_id: 'evt-test-att-001',
        event_type: 'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
        user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
        role: 'STUDENT',
        endpoint: '/api/attendance',
        method: 'POST',
        result: 'ALLOWED',
        actor: {
          user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
          email: 'student1@college.edu',
          role: 'STUDENT',
          session_id: VALID_UUID_SESSION,
        },
        metadata: {
          session_id: VALID_UUID_SESSION,
          active_session_id: VALID_UUID_SESSION,
          password: 'should-be-stripped',
          access_token: 'should-be-stripped',
        },
      };

      const normalized = normalizeEventPayload(rawPayload, '10.26.224.82');
      assert.ok(!normalized.error, `Unexpected error: ${normalized.error}`);
      assert.strictEqual(normalized.event.sessionId, VALID_UUID_SESSION, 'event.sessionId must be preserved');
      assert.strictEqual(normalized.event.metadata.session_id, VALID_UUID_SESSION, 'metadata.session_id must be preserved');
      assert.strictEqual(normalized.event.metadata.active_session_id, VALID_UUID_SESSION, 'metadata.active_session_id must be preserved');
      assert.strictEqual(normalized.event.metadata.actor.session_id, VALID_UUID_SESSION, 'metadata.actor.session_id must be preserved');
      assert.strictEqual(normalized.event.metadata.password, undefined, 'password must be stripped');
      assert.strictEqual(normalized.event.metadata.access_token, undefined, 'access_token must be stripped');
    });
  });

  // ---------------------------------------------------------------------------
  // 3. Incident Evidence & Dispatch Flow
  // ---------------------------------------------------------------------------
  describe('Incident Evidence & Dispatch Flow', () => {
    let mockIncidents = [];
    let queryFnBackup = null;

    beforeEach(() => {
      mockIncidents = [];
      queryFnBackup = async (sql, params = []) => {
        const norm = sql.replace(/\s+/g, ' ').trim();
        // DDL migrations
        if (norm.startsWith('ALTER TABLE') || norm.startsWith('CREATE TABLE') || norm.startsWith('CREATE INDEX')) {
          return { rows: [] };
        }
        if (norm.includes('SELECT id, incident_id, status')) {
          return { rows: [] };
        }
        if (norm.includes('INSERT INTO incidents')) {
          const inc = {
            id: crypto.randomUUID(),
            incident_id: params[0],
            client_id: params[1],
            website_id: params[2],
            title: params[3],
            description: params[4],
            severity: params[5],
            status: params[6],
            risk_score: params[7],
            threat_confidence: params[8],
            target_user: params[9],
            external_user_id: params[10],
            source_ip: params[11],
            event_ids: params[12],
            assigned_to: params[13],
            assigned_admin_id: params[14],
            assigned_analyst_id: params[15],
            detected_at: params[16],
            acknowledgement_deadline: params[17],
            evidence: typeof params[18] === 'string' ? JSON.parse(params[18]) : params[18],
            diversion_status: params[19],
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          };
          mockIncidents.push(inc);
          return { rows: [inc] };
        }
        if (norm.startsWith('SELECT') && norm.includes('FROM incidents')) {
          const idOrRef = params[0];
          const cId = params.length > 2 ? params[2] : params[1];
          const inc = mockIncidents.find(i => (i.id === idOrRef || i.incident_id === idOrRef || i.incident_id === params[1]) && (!cId || i.client_id === cId));
          return { rows: inc ? [inc] : [] };
        }
        if (norm.startsWith('UPDATE incidents')) {
          const inc = mockIncidents.find(i => params.includes(i.id) || params.includes(i.incident_id));
          if (inc) {
            if (norm.includes("status = 'ACKNOWLEDGED'")) {
              inc.status = 'ACKNOWLEDGED';
              inc.acknowledged_at = new Date().toISOString();
              inc.acknowledgement_deadline = null;
            } else if (norm.includes("diversion_status = 'PROCESSING'")) {
              inc.diversion_status = 'PROCESSING';
            } else if (norm.includes("status = 'DIVERTED_TO_HONEYPOT'")) {
              inc.status = 'DIVERTED_TO_HONEYPOT';
              inc.response_type = 'MANUAL_HONEYPOT_DIVERSION';
              inc.response_status = 'SUCCESS';
              inc.honeypot_session_id = params[0];
              inc.diversion_status = 'DIVERTED';
              inc.diversion_details = typeof params[1] === 'string' ? JSON.parse(params[1]) : params[1];
              inc.erp_confirmation_status = 'CONFIRMED';
            } else if (norm.includes("status = 'DIVERSION_FAILED'")) {
              inc.status = 'DIVERSION_FAILED';
              inc.response_status = 'FAILED';
              inc.diversion_status = 'FAILED';
              inc.diversion_details = typeof params[0] === 'string' ? JSON.parse(params[0]) : params[0];
              inc.erp_confirmation_status = 'FAILED';
            }
            return { rows: [inc] };
          }
          return { rows: [] };
        }
        if (norm.includes('INSERT INTO honeypot_sessions')) {
          const session = {
            id: crypto.randomUUID(),
            session_id: `HPS-${Math.floor(100000 + Math.random() * 900000)}-WEB-003`,
            status: 'ACTIVE',
          };
          return { rows: [session] };
        }
        return { rows: [] };
      };
      setQueryFn(queryFnBackup);
    });

    after(() => {
      setQueryFn(null);
    });

    it('8. Critical incident creation retains exact active ERP session ID in evidence', async () => {
      const website = {
        client_id: VALID_CLIENT_ID,
        website_id: 'WEB-003',
        name: 'SSGM ERP',
      };

      const recordedEvent = {
        id: 'evt-test-1',
        event_id: 'evt-test-1',
        event_type: 'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
        user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
        ip_address: '10.26.224.82',
        role: 'STUDENT',
        endpoint: '/api/attendance',
        method: 'POST',
        actor: {
          user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
          email: 'student1@college.edu',
          role: 'STUDENT',
          session_id: VALID_UUID_SESSION,
        },
        metadata: {
          session_id: VALID_UUID_SESSION,
          active_session_id: VALID_UUID_SESSION,
        },
      };

      const evidence = {
        category: 'ACADEMIC_INTEGRITY',
        eventType: 'UNAUTHORIZED_ATTENDANCE_MODIFICATION',
        actor: recordedEvent.actor,
        active_session_id: VALID_UUID_SESSION,
      };

      const incident = await processCriticalIncidentCreation({
        website,
        recordedEvent,
        detectionReason: 'Unauthorized attendance modification detected',
        riskScore: 88,
        threatConfidence: 90,
        evidence,
      });

      assert.ok(incident, 'Incident must be created');
      assert.strictEqual(incident.external_user_id, 'student1@college.edu');
      assert.strictEqual(incident.evidence.active_session_id, VALID_UUID_SESSION, 'evidence.active_session_id must match exact ERP session');
      assert.strictEqual(incident.evidence.actor.session_id, VALID_UUID_SESSION, 'evidence.actor.session_id must match exact ERP session');
    });

    it('9. Manual Honeypot diversion dispatches the exact correlated session to ERP', async () => {
      const inc = {
        id: crypto.randomUUID(),
        incident_id: 'INC-TEST-CORRELATED',
        client_id: VALID_CLIENT_ID,
        website_id: 'WEB-003',
        target_user: 'student1@college.edu',
        external_user_id: 'student1@college.edu',
        status: 'PENDING_ACKNOWLEDGEMENT',
        evidence: {
          active_session_id: VALID_UUID_SESSION,
          actor: { session_id: VALID_UUID_SESSION },
        },
        created_at: new Date().toISOString(),
      };
      mockIncidents.push(inc);

      let capturedDispatchedSession = null;
      let capturedExternalUser = null;

      const origDispatch = erpResponseService.dispatchErpHoneypotDiversion;
      erpResponseService.dispatchErpHoneypotDiversion = async (params) => {
        capturedDispatchedSession = params.sessionId;
        capturedExternalUser = params.externalUserId;
        return {
          success: true,
          erpStatus: 'APPLIED',
          erpData: {
            status: 'APPLIED',
            session_id: params.sessionId,
            user_id: '532dbc6b-d167-40cf-b830-7467823299c0',
          },
        };
      };

      try {
        const divertResult = await manualRedirectToHoneypot({
          incidentId: inc.id,
          userId: crypto.randomUUID(),
          userRole: 'ANALYST',
          clientId: inc.client_id,
          reason: 'Manual diversion for student1',
        });

        assert.strictEqual(divertResult.success, true);
        assert.strictEqual(capturedDispatchedSession, VALID_UUID_SESSION, 'Dispatched session must equal the exact ERP session');
        assert.strictEqual(capturedExternalUser, 'student1@college.edu');
        assert.strictEqual(inc.status, 'DIVERTED_TO_HONEYPOT');
        assert.strictEqual(inc.erp_confirmation_status, 'CONFIRMED');
      } finally {
        erpResponseService.dispatchErpHoneypotDiversion = origDispatch;
      }
    });

    it('10. Missing session fails closed and records DIVERSION_FAILED without dispatching', async () => {
      const incWithoutSession = {
        id: crypto.randomUUID(),
        incident_id: 'INC-NO-SESS',
        client_id: VALID_CLIENT_ID,
        website_id: 'WEB-003',
        target_user: 'student1@college.edu',
        external_user_id: 'student1@college.edu',
        evidence: { active_session_id: null }, // Missing session
        status: 'PENDING_ACKNOWLEDGEMENT',
        created_at: new Date().toISOString(),
      };
      mockIncidents.push(incWithoutSession);

      let dispatchCalled = false;
      const origDispatch = erpResponseService.dispatchErpHoneypotDiversion;
      erpResponseService.dispatchErpHoneypotDiversion = async () => {
        dispatchCalled = true;
        return { success: true, erpStatus: 'APPLIED' };
      };

      try {
        const result = await manualRedirectToHoneypot({
          incidentId: incWithoutSession.id,
          userId: crypto.randomUUID(),
          userRole: 'ANALYST',
          clientId: incWithoutSession.client_id,
          reason: 'Diversion without session',
        });

        assert.strictEqual(result.success, false);
        assert.strictEqual(result.statusCode, 400);
        assert.strictEqual(dispatchCalled, false, 'dispatchErpHoneypotDiversion must NOT be called when session is missing');
        assert.strictEqual(incWithoutSession.status, 'DIVERSION_FAILED');
      } finally {
        erpResponseService.dispatchErpHoneypotDiversion = origDispatch;
      }
    });

    it('11. Existing automatic 60-second workflow: Analyst acknowledgement cancels automatic Honeypot diversion', async () => {
      const inc = {
        id: crypto.randomUUID(),
        incident_id: 'INC-AUTO-ACK',
        client_id: VALID_CLIENT_ID,
        website_id: 'WEB-003',
        target_user: 'student1@college.edu',
        external_user_id: 'student1@college.edu',
        status: 'PENDING_ACKNOWLEDGEMENT',
        acknowledgement_deadline: new Date(Date.now() + 60000).toISOString(),
        evidence: { active_session_id: VALID_UUID_SESSION },
        diversion_status: 'PENDING',
        created_at: new Date().toISOString(),
      };
      mockIncidents.push(inc);

      const ackResult = await acknowledgeCriticalIncident({
        incidentId: inc.id,
        userId: crypto.randomUUID(),
        userRole: 'ANALYST',
        clientId: VALID_CLIENT_ID,
      });

      assert.strictEqual(ackResult.success, true);
      assert.strictEqual(ackResult.incident.status, 'ACKNOWLEDGED');
      assert.strictEqual(ackResult.incident.acknowledgement_deadline, null);
    });

    it('12. Existing automatic 60-second workflow: Deadline timeout dispatches the exact correlated session ID', async () => {
      const inc = {
        id: crypto.randomUUID(),
        incident_id: 'INC-AUTO-TIMEOUT',
        client_id: VALID_CLIENT_ID,
        website_id: 'WEB-003',
        target_user: 'student1@college.edu',
        external_user_id: 'student1@college.edu',
        status: 'PENDING_ACKNOWLEDGEMENT',
        acknowledgement_deadline: new Date(Date.now() - 1000).toISOString(),
        evidence: { active_session_id: VALID_UUID_SESSION, eventType: 'UNAUTHORIZED_ATTENDANCE_MODIFICATION' },
        diversion_status: 'PENDING',
        created_at: new Date().toISOString(),
      };
      mockIncidents.push(inc);

      let dispatchedSession = null;
      const origDispatch = erpResponseService.dispatchErpHoneypotDiversion;
      erpResponseService.dispatchErpHoneypotDiversion = async (params) => {
        dispatchedSession = params.sessionId;
        return { success: true, erpStatus: 'APPLIED' };
      };

      try {
        await handleAcknowledgementTimeout(inc.id);
        assert.strictEqual(dispatchedSession, VALID_UUID_SESSION, 'Automatic timeout must dispatch exact correlated session');
      } finally {
        erpResponseService.dispatchErpHoneypotDiversion = origDispatch;
      }
    });
  });
});
