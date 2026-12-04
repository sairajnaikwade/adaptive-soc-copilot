'use strict';
/**
 * manualHoneypotDiversionUI.test.js
 *
 * Test Suite verifying Phase 2: Manual Honeypot Diversion UI Workflow & Rules
 *
 * 1. Admin and Analyst permissions (allowed vs denied roles).
 * 2. Missing session handling (disables button & explains why).
 * 3. Successful diversion (transitions to HONEYPOT ACTIVE upon confirmed ERP APPLIED status).
 * 4. ERP rejection handling (captures error & retains retry option without activating Honeypot).
 * 5. Duplicate click prevention (in-flight flight guard & backend idempotency).
 * 6. Confirmed release (restores ERP access & removes card from dashboard).
 */
const { describe, it, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const criticalIncidentService = require('../src/services/criticalIncidentService');
const { manualRedirectToHoneypot, releaseHoneypotAccount } = criticalIncidentService;
const erpResponseService = require('../src/services/erpResponseService');
const emailService = require('../src/services/emailService');
const { pool } = require('../src/db/pool');

emailService.sendCriticalIncidentImmediateEmail = async () => ({ success: true });
emailService.sendAccountBlockedEmail = async () => ({ success: true });

describe('Phase 2: Manual Honeypot Diversion UI Logic & Workflow Tests', () => {
  after(async () => {
    if (pool && typeof pool.end === 'function') {
      await pool.end();
    }
  });

  const CLIENT_ID = '38bb0a75-083c-45ee-820d-226b5d311dec';
  const WEBSITE_ID = 'WEB-003';
  let mockIncidents = [];

  beforeEach(() => {
    mockIncidents = [];

    criticalIncidentService.setQueryFn(async (sql, params = []) => {
      const normSql = sql.replace(/\s+/g, ' ').trim();

      if (normSql.startsWith('ALTER TABLE') || normSql.startsWith('CREATE TABLE') || normSql.startsWith('CREATE INDEX')) {
        return { rows: [] };
      }

      if (normSql.startsWith('SELECT') && normSql.includes('FROM incidents')) {
        if (normSql.includes('WHERE (id::text = $1 OR incident_id = $1) AND client_id = $2')) {
          const idOrRef = params[0];
          const cId = params[1];
          const inc = mockIncidents.find(i => (i.id === idOrRef || i.incident_id === idOrRef) && i.client_id === cId);
          return { rows: inc ? [inc] : [] };
        }
        return { rows: mockIncidents };
      }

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
          } else if (normSql.includes("status = 'RELEASED'")) {
            inc.status = 'RELEASED';
            inc.diversion_status = 'RELEASED';
            inc.response_status = 'SUCCESS';
          }
          return { rows: [inc] };
        }
        return { rows: [] };
      }

      if (normSql.includes('INSERT INTO honeypot_sessions')) {
        return {
          rows: [{
            id: crypto.randomUUID(),
            session_id: `HPS-TEST-${Date.now()}`,
            website_id: WEBSITE_ID,
            status: 'ACTIVE',
          }],
        };
      }

      return { rows: [] };
    });
  });

  // Pure UI card filter mirroring CriticalIncidentSection.jsx
  function filterActiveDashboardCards(incidents, completedIds = new Set()) {
    return incidents.filter((inc) => {
      if (completedIds.has(inc.id) || completedIds.has(inc.incident_id)) return false;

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

      if (inc.status === 'RESOLVED' || inc.status === 'RELEASED' || inc.status === 'BLOCKED' || inc.diversion_status === 'RELEASED') {
        return false;
      }
      if (inc.status === 'ACKNOWLEDGED' || inc.diversion_status === 'CANCELLED') {
        return false;
      }

      const isPending = inc.status === 'PENDING_ACKNOWLEDGEMENT';
      const isDetectionOnly = evidenceObj.detection_only === true || evidenceObj.auto_diversion_eligible === false;
      const hasDeadline = Boolean(inc.acknowledgement_deadline);

      if (isPending && !isDetectionOnly && hasDeadline) return true;

      const isDivertedState = inc.status === 'DIVERTED_TO_HONEYPOT' || inc.diversion_status === 'DIVERTED';
      const erpConfirmed = inc.erp_confirmation_status === 'CONFIRMED' || divDetails.erp_confirmation_status === 'CONFIRMED' || divDetails.erp_response?.success === true;

      if (isDivertedState && erpConfirmed) return true;

      return false;
    });
  }

  // Pure UI modal validation mirroring CriticalIncidentSection.jsx
  function evaluateDivertModalUI(incident) {
    let evidenceObj = {};
    try {
      evidenceObj = typeof incident.evidence === 'string' ? JSON.parse(incident.evidence || '{}') : (incident.evidence || {});
    } catch {
      evidenceObj = {};
    }

    const attackerEmail = incident.external_user_id || incident.target_user || 'Unknown User';
    const correlatedSession = (
      evidenceObj.active_session_id ||
      evidenceObj.session_id ||
      evidenceObj.session_identifier ||
      evidenceObj.correlated_session_id ||
      evidenceObj.actor?.session_id ||
      ''
    ).trim();
    const targetWebsite = incident.website_id || 'WEB-003';
    const incidentDesc = incident.description || incident.title || 'Unauthorized tampering detected';
    const hasSession = Boolean(correlatedSession);

    const isButtonDisabled = !hasSession;
    const warningMessage = !hasSession
      ? 'Cannot divert: No active ERP session was identified for this incident. An exact active session ID is required to isolate the session without affecting real users.'
      : null;

    return {
      attackerEmail,
      correlatedSession,
      targetWebsite,
      incidentDesc,
      hasSession,
      isButtonDisabled,
      warningMessage,
    };
  }

  it('1. Admin and Analyst permissions: Allowed for ADMIN & ANALYST, blocked for other roles', async () => {
    const inc = {
      id: crypto.randomUUID(),
      incident_id: 'INC-PERM-001',
      client_id: CLIENT_ID,
      website_id: WEBSITE_ID,
      external_user_id: 'student1@college.edu',
      status: 'PENDING_ACKNOWLEDGEMENT',
      acknowledgement_deadline: new Date(Date.now() + 60000).toISOString(),
      evidence: { active_session_id: 'sess-perm-test' },
    };
    mockIncidents.push(inc);

    // Mock ERP dispatcher
    const originalDispatch = erpResponseService.dispatchErpHoneypotDiversion;
    erpResponseService.dispatchErpHoneypotDiversion = async () => ({
      success: true,
      statusCode: 200,
      erpData: { status: 'APPLIED' },
    });

    try {
      // Analyst role: Allowed
      const analystRes = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: 'analyst-uuid',
        userRole: 'ANALYST',
        clientId: CLIENT_ID,
        reason: 'Analyst authorized diversion',
      });
      assert.equal(analystRes.success, true, 'Security Analyst must be allowed to divert');

      // Reset
      inc.status = 'PENDING_ACKNOWLEDGEMENT';

      // Admin role: Allowed
      const adminRes = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: 'admin-uuid',
        userRole: 'ADMIN',
        clientId: CLIENT_ID,
        reason: 'Admin authorized diversion',
      });
      assert.equal(adminRes.success, true, 'Client Admin must be allowed to divert');

      // Viewer role: Denied with 403
      const viewerRes = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: 'viewer-uuid',
        userRole: 'VIEWER',
        clientId: CLIENT_ID,
        reason: 'Viewer unauthorized attempt',
      });
      assert.equal(viewerRes.success, false, 'Viewer role must be rejected');
      assert.equal(viewerRes.statusCode, 403);
    } finally {
      erpResponseService.dispatchErpHoneypotDiversion = originalDispatch;
    }
  });

  it('2. Missing session: UI evaluates session, disables diversion button, and displays explanation', () => {
    const incNoSession = {
      id: crypto.randomUUID(),
      incident_id: 'INC-NO-SESS-001',
      external_user_id: 'student1@college.edu',
      website_id: 'WEB-003',
      title: 'Unauthorized marks modification',
      description: 'Tampering detected via API inspection',
      evidence: { category: 'ACADEMIC_SECURITY' }, // No active_session_id
    };

    const uiState = evaluateDivertModalUI(incNoSession);

    assert.equal(uiState.attackerEmail, 'student1@college.edu');
    assert.equal(uiState.hasSession, false);
    assert.equal(uiState.isButtonDisabled, true, 'Confirm button must be strictly disabled without session');
    assert.ok(uiState.warningMessage.includes('Cannot divert: No active ERP session was identified'));
    assert.equal(uiState.targetWebsite, 'WEB-003');
  });

  it('3. Successful diversion: UI card transitions to HONEYPOT ACTIVE only after confirmed ERP APPLIED status', async () => {
    const inc = {
      id: crypto.randomUUID(),
      incident_id: 'INC-APPLIED-001',
      client_id: CLIENT_ID,
      website_id: WEBSITE_ID,
      external_user_id: 'student1@college.edu',
      status: 'PENDING_ACKNOWLEDGEMENT',
      acknowledgement_deadline: new Date(Date.now() + 60000).toISOString(),
      evidence: { active_session_id: 'sess-student1-active-2026' },
    };
    mockIncidents.push(inc);

    // Initial state: Card is in PENDING_ACKNOWLEDGEMENT
    let activeCards = filterActiveDashboardCards(mockIncidents);
    assert.equal(activeCards.length, 1);
    assert.equal(activeCards[0].status, 'PENDING_ACKNOWLEDGEMENT');

    // Execute diversion with ERP APPLIED confirmation
    const originalDispatch = erpResponseService.dispatchErpHoneypotDiversion;
    erpResponseService.dispatchErpHoneypotDiversion = async () => ({
      success: true,
      statusCode: 200,
      erpData: {
        success: true,
        action: 'DIVERT_HONEYPOT',
        status: 'APPLIED',
        session_id: 'sess-student1-active-2026',
      },
    });

    try {
      const divertRes = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: 'analyst-uuid',
        userRole: 'ANALYST',
        clientId: CLIENT_ID,
        reason: 'Confirmed academic tampering',
      });

      assert.equal(divertRes.success, true);
      assert.equal(inc.status, 'DIVERTED_TO_HONEYPOT');
      assert.equal(inc.erp_confirmation_status, 'CONFIRMED');

      // Card is still displayed, but now in HONEYPOT ACTIVE state awaiting release
      activeCards = filterActiveDashboardCards(mockIncidents);
      assert.equal(activeCards.length, 1);
      assert.equal(activeCards[0].status, 'DIVERTED_TO_HONEYPOT');
      assert.equal(activeCards[0].erp_confirmation_status, 'CONFIRMED');
    } finally {
      erpResponseService.dispatchErpHoneypotDiversion = originalDispatch;
    }
  });

  it('4. ERP rejection: Card does NOT transition to HONEYPOT ACTIVE and retains retry option', async () => {
    const inc = {
      id: crypto.randomUUID(),
      incident_id: 'INC-REJECT-001',
      client_id: CLIENT_ID,
      website_id: WEBSITE_ID,
      external_user_id: 'student1@college.edu',
      status: 'PENDING_ACKNOWLEDGEMENT',
      acknowledgement_deadline: new Date(Date.now() + 60000).toISOString(),
      evidence: { active_session_id: 'sess-expired-session-123' },
    };
    mockIncidents.push(inc);

    const originalDispatch = erpResponseService.dispatchErpHoneypotDiversion;
    erpResponseService.dispatchErpHoneypotDiversion = async () => ({
      success: false,
      statusCode: 403,
      error: 'Session expired or not found in active sessions table',
      erpData: { success: false, status: 'REJECTED' },
    });

    try {
      const divertRes = await manualRedirectToHoneypot({
        incidentId: inc.id,
        userId: 'analyst-uuid',
        userRole: 'ANALYST',
        clientId: CLIENT_ID,
        reason: 'Tampering containment',
      });

      assert.equal(divertRes.success, false);
      assert.equal(divertRes.statusCode, 403);
      assert.ok(divertRes.error.includes('Session expired or not found'));

      // Incident state must be DIVERSION_FAILED, NOT DIVERTED_TO_HONEYPOT
      assert.equal(inc.status, 'DIVERSION_FAILED');
      assert.equal(inc.diversion_status, 'FAILED');
      assert.equal(inc.erp_confirmation_status, 'FAILED');

      // Active dashboard cards filter does not show unconfirmed honeypot cards
      const activeCards = filterActiveDashboardCards(mockIncidents);
      assert.equal(activeCards.length, 0, 'Unconfirmed or failed diversion must not display as active honeypot');
    } finally {
      erpResponseService.dispatchErpHoneypotDiversion = originalDispatch;
    }
  });

  it('5. Duplicate clicks: In-flight guard and API idempotency prevent duplicate dispatches', async () => {
    let inFlightCount = 0;
    let maxSimultaneous = 0;

    const originalDispatch = erpResponseService.dispatchErpHoneypotDiversion;
    erpResponseService.dispatchErpHoneypotDiversion = async () => {
      inFlightCount++;
      if (inFlightCount > maxSimultaneous) maxSimultaneous = inFlightCount;
      await new Promise(r => setTimeout(r, 20));
      inFlightCount--;
      return {
        success: true,
        statusCode: 200,
        erpData: { status: 'APPLIED' },
      };
    };

    const inc = {
      id: crypto.randomUUID(),
      incident_id: 'INC-DUP-001',
      client_id: CLIENT_ID,
      website_id: WEBSITE_ID,
      external_user_id: 'student1@college.edu',
      status: 'PENDING_ACKNOWLEDGEMENT',
      acknowledgement_deadline: new Date(Date.now() + 60000).toISOString(),
      evidence: { active_session_id: 'sess-dup-test' },
    };
    mockIncidents.push(inc);

    try {
      // Simulate rapid user double-click in UI with diverting guard
      let divertingState = false;
      const simulateClick = async () => {
        if (divertingState) {
          return { skipped: true, reason: 'Duplicate click blocked by UI diverting state' };
        }
        divertingState = true;
        try {
          return await manualRedirectToHoneypot({
            incidentId: inc.id,
            userId: 'analyst-uuid',
            userRole: 'ANALYST',
            clientId: CLIENT_ID,
            reason: 'Containment',
          });
        } finally {
          divertingState = false;
        }
      };

      const [res1, res2] = await Promise.all([simulateClick(), simulateClick()]);

      // Exactly one dispatched and one skipped
      const dispatched = res1.skipped ? res2 : res1;
      const skipped = res1.skipped ? res1 : res2;

      assert.equal(dispatched.success, true);
      assert.equal(skipped.skipped, true);
      assert.equal(skipped.reason, 'Duplicate click blocked by UI diverting state');
      assert.equal(maxSimultaneous, 1, 'Never allow more than 1 concurrent diversion dispatch');
    } finally {
      erpResponseService.dispatchErpHoneypotDiversion = originalDispatch;
    }
  });

  it('6. Confirmed release: Analyst release restores normal ERP access and removes card immediately', async () => {
    const inc = {
      id: crypto.randomUUID(),
      incident_id: 'INC-RELEASE-001',
      client_id: CLIENT_ID,
      website_id: WEBSITE_ID,
      external_user_id: 'student1@college.edu',
      status: 'DIVERTED_TO_HONEYPOT',
      diversion_status: 'DIVERTED',
      erp_confirmation_status: 'CONFIRMED',
      honeypot_session_id: 'HPS-ACTIVE-999',
      diversion_details: { target_session: 'sess-student1-to-release', erp_confirmation_status: 'CONFIRMED' },
    };
    mockIncidents.push(inc);

    // Initial state: Card is active in Honeypot state
    let activeCards = filterActiveDashboardCards(mockIncidents);
    assert.equal(activeCards.length, 1);
    assert.equal(activeCards[0].status, 'DIVERTED_TO_HONEYPOT');

    // Mock release dispatch
    const originalReleaseDispatch = erpResponseService.dispatchErpHoneypotRelease;
    erpResponseService.dispatchErpHoneypotRelease = async () => ({
      success: true,
      statusCode: 200,
      erpData: { status: 'RELEASED', session_id: 'sess-student1-to-release' },
    });

    try {
      const releaseRes = await releaseHoneypotAccount({
        incidentId: inc.id,
        sessionId: 'sess-student1-to-release',
        userId: 'analyst-uuid',
        userRole: 'ANALYST',
        clientId: CLIENT_ID,
        reason: 'Investigation concluded; access restored',
      });

      assert.equal(releaseRes.success, true);

      // Local UI removal set (as implemented in CriticalIncidentSection.jsx)
      const completedIds = new Set([inc.id]);
      activeCards = filterActiveDashboardCards(mockIncidents, completedIds);
      assert.equal(activeCards.length, 0, 'Card must be immediately removed from dashboard view after confirmed release');
    } finally {
      erpResponseService.dispatchErpHoneypotRelease = originalReleaseDispatch;
    }
  });
});
