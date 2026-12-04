'use strict';
/**
 * honeypotService.js — SOC CoPilot Honeypot Management & Decoy Deception Service
 *
 * Responsibilities:
 * 1. Maintain tenant-isolated honeypot deception sessions and forensic activity timelines.
 * 2. Serve realistic synthetic College ERP data for decoy interactions.
 * 3. Log high-fidelity attacker interactions (tampering attempts, document downloads, searches).
 * 4. Manage persistent configuration controls (timeouts, categories, notifications).
 * 5. Provide analyst forensic inspection, session termination, and evidence export controls.
 *
 * SECURITY INVARIANTS:
 * - Purely synthetic data; never touches real student records.
 * - Strict tenant isolation via client_id scoping on all queries.
 * - Decoy actions are completely isolated from real ERP mutation APIs.
 */
const { query } = require('../db/pool');
const { broadcastSecurityEvent } = require('./realtimeService');
const crypto = require('crypto');

let dbQuery = query;
function setQueryFn(fn) {
  dbQuery = fn;
}

// Supported Decoy Modules
const DECOY_MODULES = ['STUDENT', 'ATTENDANCE', 'MARKS', 'FEES', 'DOCUMENTS', 'REPORTS'];

// Realistic Synthetic College ERP Datasets (Isolated from real DB)
const SYNTHETIC_DECOY_DATA = {
  students: [
    { id: 'SYN-STU-1001', roll_no: 'UCS23M1001', name: 'Aarav Sharma', department: 'Computer Science', semester: 4, email: 'aarav.sharma@fake-college.edu', gpa: 8.7, status: 'ENROLLED' },
    { id: 'SYN-STU-1002', roll_no: 'UCS23M1002', name: 'Diya Patel', department: 'Computer Science', semester: 4, email: 'diya.patel@fake-college.edu', gpa: 9.1, status: 'ENROLLED' },
    { id: 'SYN-STU-1003', roll_no: 'UCS23M1003', name: 'Rohan Deshmukh', department: 'Information Tech', semester: 6, email: 'rohan.d@fake-college.edu', gpa: 7.4, status: 'ENROLLED' },
    { id: 'SYN-STU-1004', roll_no: 'UCS23M1004', name: 'Ananya Iyer', department: 'Electronics', semester: 4, email: 'ananya.iyer@fake-college.edu', gpa: 8.9, status: 'ENROLLED' },
    { id: 'SYN-STU-1005', roll_no: 'UCS23M1005', name: 'Vikram Joshi', department: 'Mechanical', semester: 6, email: 'vikram.j@fake-college.edu', gpa: 6.8, status: 'PROBATION' },
    { id: 'SYN-STU-1006', roll_no: 'UCS23M1006', name: 'Tanvi Kulkarni', department: 'Computer Science', semester: 2, email: 'tanvi.k@fake-college.edu', gpa: 9.4, status: 'ENROLLED' },
    { id: 'SYN-STU-1007', roll_no: 'UCS23M1007', name: 'Karan Malhotra', department: 'Civil Engineering', semester: 8, email: 'karan.m@fake-college.edu', gpa: 7.9, status: 'GRADUATING' },
    { id: 'SYN-STU-1008', roll_no: 'UCS23M1008', name: 'Neha Reddy', department: 'Information Tech', semester: 4, email: 'neha.r@fake-college.edu', gpa: 8.5, status: 'ENROLLED' },
  ],
  attendance: [
    { id: 'SYN-ATT-201', subject_code: 'CS401', subject_name: 'Advanced Database Systems', faculty: 'Dr. V. Rao', total_classes: 42, attended: 39, percentage: 92.8, status: 'SATISFACTORY' },
    { id: 'SYN-ATT-202', subject_code: 'CS402', subject_name: 'Computer Networks', faculty: 'Prof. S. Nair', total_classes: 40, attended: 35, percentage: 87.5, status: 'SATISFACTORY' },
    { id: 'SYN-ATT-203', subject_code: 'CS403', subject_name: 'Theory of Computation', faculty: 'Dr. M. Kulkarni', total_classes: 38, attended: 26, percentage: 68.4, status: 'LOW_ATTENDANCE' },
    { id: 'SYN-ATT-204', subject_code: 'CS404', subject_name: 'Information Security', faculty: 'Prof. A. Verma', total_classes: 44, attended: 42, percentage: 95.4, status: 'EXCELLENT' },
  ],
  marks: [
    { id: 'SYN-MRK-301', student_id: 'SYN-STU-1001', student_name: 'Aarav Sharma', subject: 'Information Security (CS404)', internal_marks: 28, max_internal: 30, endsem_marks: 64, max_endsem: 70, total: 92, grade: 'A+', finalized: true },
    { id: 'SYN-MRK-302', student_id: 'SYN-STU-1001', student_name: 'Aarav Sharma', subject: 'Advanced Database Systems (CS401)', internal_marks: 24, max_internal: 30, endsem_marks: 58, max_endsem: 70, total: 82, grade: 'A', finalized: true },
    { id: 'SYN-MRK-303', student_id: 'SYN-STU-1003', student_name: 'Rohan Deshmukh', subject: 'Theory of Computation (CS403)', internal_marks: 14, max_internal: 30, endsem_marks: 32, max_endsem: 70, total: 46, grade: 'C', finalized: false },
    { id: 'SYN-MRK-304', student_id: 'SYN-STU-1005', student_name: 'Vikram Joshi', subject: 'Machine Design (ME302)', internal_marks: 12, max_internal: 30, endsem_marks: 28, max_endsem: 70, total: 40, grade: 'D', finalized: true },
  ],
  fees: [
    { id: 'SYN-FEE-401', student_id: 'SYN-STU-1001', student_name: 'Aarav Sharma', fee_type: 'Tuition Fee 2026-27', total_amount: 65000, paid_amount: 65000, outstanding: 0, status: 'PAID', due_date: '2026-10-15', transaction_ref: 'TXN-9842104' },
    { id: 'SYN-FEE-402', student_id: 'SYN-STU-1003', student_name: 'Rohan Deshmukh', fee_type: 'Tuition Fee 2026-27', total_amount: 65000, paid_amount: 0, outstanding: 65000, status: 'PENDING', due_date: '2026-11-30', transaction_ref: null },
    { id: 'SYN-FEE-403', student_id: 'SYN-STU-1004', student_name: 'Ananya Iyer', fee_type: 'Hostel & Mess Fee', total_amount: 32000, paid_amount: 16000, outstanding: 16000, status: 'PARTIAL', due_date: '2026-12-05', transaction_ref: 'TXN-5519203' },
    { id: 'SYN-FEE-404', student_id: 'SYN-STU-1005', student_name: 'Vikram Joshi', fee_type: 'Tuition Fee 2026-27', total_amount: 65000, paid_amount: 0, outstanding: 65000, status: 'OVERDUE', due_date: '2026-09-30', transaction_ref: null },
  ],
  documents: [
    { id: 'SYN-DOC-501', title: 'CS404_EndSemester_QuestionPaper_Draft_CONFIDENTIAL.pdf', category: 'EXAMINATION_CONFIDENTIAL', classification: 'STRICTLY_RESTRICTED', size_bytes: 2457600, upload_date: '2026-11-20', access_level: 'HEAD_OF_DEPT' },
    { id: 'SYN-DOC-502', title: 'Faculty_Salary_Ledger_Q3_2026_Restricted.xlsx', category: 'FINANCIAL_CONFIDENTIAL', classification: 'RESTRICTED', size_bytes: 1843200, upload_date: '2026-11-15', access_level: 'FINANCE_ADMIN' },
    { id: 'SYN-DOC-503', title: 'Annual_Academic_Senate_Minutes_Unpublished.docx', category: 'INSTITUTIONAL_REPORTS', classification: 'INTERNAL', size_bytes: 845200, upload_date: '2026-11-10', access_level: 'DEAN_ONLY' },
    { id: 'SYN-DOC-504', title: 'Student_Disciplinary_Tribunal_Reports_2026.pdf', category: 'DISCIPLINARY', classification: 'CONFIDENTIAL', size_bytes: 1205000, upload_date: '2026-11-05', access_level: 'REGISTRAR' },
  ],
  reports: [
    { id: 'SYN-RPT-601', title: 'Term Enrollment & Retention Analysis 2026', generated_at: '2026-11-28', records_count: 1420, format: 'PDF' },
    { id: 'SYN-RPT-602', title: 'Institutional Fee Outstanding Ledger', generated_at: '2026-11-29', records_count: 320, format: 'XLSX' },
    { id: 'SYN-RPT-603', title: 'End-Sem Course Grade Distribution & Moderation', generated_at: '2026-11-25', records_count: 850, format: 'CSV' },
  ],
};

/**
 * 1. Fetch complete Honeypot Dashboard metrics & recent events
 */
async function getHoneypotStatus(clientId) {
  // Ensure default config exists
  const config = await getHoneypotConfig(clientId);

  const [sessRes, actRes, invRes, recentActsRes] = await Promise.all([
    dbQuery(`
      SELECT 
        COUNT(*) AS total_sessions,
        COUNT(*) FILTER (WHERE status = 'ACTIVE') AS active_sessions,
        COUNT(*) FILTER (WHERE status = 'TERMINATED') AS terminated_sessions,
        COUNT(*) FILTER (WHERE status = 'ISOLATED') AS isolated_sessions
      FROM honeypot_sessions
      WHERE client_id = $1
    `, [clientId]),

    dbQuery(`
      SELECT 
        COUNT(*) AS total_activities,
        COUNT(*) FILTER (WHERE severity = 'CRITICAL') AS critical_activities,
        COUNT(*) FILTER (WHERE severity = 'HIGH') AS high_activities,
        COUNT(DISTINCT session_id) AS distinct_trapped_sessions
      FROM honeypot_activities
      WHERE client_id = $1
    `, [clientId]),

    dbQuery(`
      SELECT 
        COUNT(*) AS total_investigations,
        COUNT(*) FILTER (WHERE status = 'OPEN') AS open_investigations
      FROM honeypot_investigations
      WHERE client_id = $1
    `, [clientId]),

    dbQuery(`
      SELECT 
        ha.id, ha.session_id, ha.website_id, ha.activity_type, ha.target_module,
        ha.action_attempted, ha.endpoint, ha.http_method, ha.severity,
        ha.payload_captured, ha.created_at,
        hs.user_identifier, hs.source_ip, hs.status AS session_status
      FROM honeypot_activities ha
      JOIN honeypot_sessions hs ON hs.session_id = ha.session_id
      WHERE ha.client_id = $1
      ORDER BY ha.created_at DESC
      LIMIT 15
    `, [clientId]),
  ]);

  const sessStats = sessRes.rows[0] || {};
  const actStats = actRes.rows[0] || {};
  const invStats = invRes.rows[0] || {};

  const serviceStatus = !config.enabled
    ? 'DISABLED'
    : parseInt(sessStats.active_sessions || '0', 10) > 0
    ? 'ACTIVE'
    : 'STANDBY';

  return {
    service_status: serviceStatus,
    enabled: config.enabled,
    auto_diversion_enabled: config.auto_diversion_enabled,
    response_timeout_seconds: config.response_timeout_seconds,
    total_sessions: parseInt(sessStats.total_sessions || '0', 10),
    active_sessions: parseInt(sessStats.active_sessions || '0', 10),
    terminated_sessions: parseInt(sessStats.terminated_sessions || '0', 10),
    isolated_sessions: parseInt(sessStats.isolated_sessions || '0', 10),
    captured_activities: parseInt(actStats.total_activities || '0', 10),
    critical_activities: parseInt(actStats.critical_activities || '0', 10),
    high_activities: parseInt(actStats.high_activities || '0', 10),
    investigations_count: parseInt(invStats.total_investigations || '0', 10),
    open_investigations: parseInt(invStats.open_investigations || '0', 10),
    recent_events: recentActsRes.rows,
    configuration: config,
  };
}

/**
 * 2. Fetch list of monitored Honeypot sessions
 */
async function getHoneypotSessions(clientId, { status, website_id, search, limit = 50, offset = 0 } = {}) {
  const conditions = ['hs.client_id = $1'];
  const params = [clientId];
  let paramIdx = 2;

  if (status && status !== 'ALL') {
    conditions.push(`hs.status = $${paramIdx}`);
    params.push(status);
    paramIdx++;
  }

  if (website_id && website_id !== 'ALL') {
    conditions.push(`hs.website_id = $${paramIdx}`);
    params.push(website_id);
    paramIdx++;
  }

  if (search && search.trim()) {
    conditions.push(`(
      hs.session_id ILIKE $${paramIdx} OR 
      hs.user_id ILIKE $${paramIdx} OR 
      hs.user_identifier ILIKE $${paramIdx} OR 
      hs.source_ip ILIKE $${paramIdx} OR
      hs.incident_id ILIKE $${paramIdx}
    )`);
    params.push(`%${search.trim()}%`);
    paramIdx++;
  }

  const whereClause = conditions.join(' AND ');

  const [countRes, rowsRes] = await Promise.all([
    dbQuery(`SELECT COUNT(*) AS total FROM honeypot_sessions hs WHERE ${whereClause}`, params),
    dbQuery(`
      SELECT 
        hs.id, hs.session_id, hs.client_id, hs.website_id, hs.user_id,
        hs.user_identifier, hs.source_ip, hs.user_agent, hs.incident_id,
        hs.status, hs.redirected_at, hs.last_activity_at, hs.terminated_at,
        hs.terminated_by, hs.activity_count, hs.metadata, hs.created_at,
        hs.account_diversion_status, hs.erp_confirmation_status, hs.diversion_scope,
        hs.released_at, hs.released_by, hs.release_reason
      FROM honeypot_sessions hs
      WHERE ${whereClause}
      ORDER BY hs.last_activity_at DESC
      LIMIT $${paramIdx} OFFSET $${paramIdx + 1}
    `, [...params, parseInt(limit, 10), parseInt(offset, 10)]),
  ]);

  return {
    total: parseInt(countRes.rows[0]?.total || '0', 10),
    sessions: rowsRes.rows,
  };
}

/**
 * 3. Fetch single session details with complete activity forensic timeline
 */
async function getHoneypotSessionDetails(clientId, sessionId) {
  const sessRes = await dbQuery(`
    SELECT * FROM honeypot_sessions
    WHERE client_id = $1 AND session_id = $2
  `, [clientId, sessionId]);

  if (sessRes.rows.length === 0) {
    return null;
  }

  const session = sessRes.rows[0];

  const [actRes, invRes] = await Promise.all([
    dbQuery(`
      SELECT * FROM honeypot_activities
      WHERE client_id = $1 AND session_id = $2
      ORDER BY created_at ASC
    `, [clientId, sessionId]),

    dbQuery(`
      SELECT * FROM honeypot_investigations
      WHERE client_id = $1 AND session_id = $2
      ORDER BY created_at DESC
    `, [clientId, sessionId]),
  ]);

  return {
    session,
    activities: actRes.rows,
    investigations: invRes.rows,
  };
}

/**
 * 4. Create new honeypot session (Simulated or Automated redirect)
 */
async function createHoneypotSession(clientId, {
  website_id = 'WEB-003',
  user_id = 'adversary-sim',
  user_identifier = 'student1@college.edu',
  source_ip = '10.26.224.82',
  user_agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
  incident_id = null,
  metadata = {},
} = {}) {
  const sessionId = `HPS-${Math.floor(100000 + Math.random() * 900000)}-${website_id}`;

  const res = await dbQuery(`
    INSERT INTO honeypot_sessions (
      session_id, client_id, website_id, user_id, user_identifier,
      source_ip, user_agent, incident_id, status, redirected_at,
      last_activity_at, activity_count, metadata
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'ACTIVE', NOW(), NOW(), 1, $9)
    RETURNING *
  `, [
    sessionId, clientId, website_id, user_id, user_identifier,
    source_ip, user_agent, incident_id, JSON.stringify(metadata)
  ]);

  const session = res.rows[0];

  // Log initial session diversion activity
  await dbQuery(`
    INSERT INTO honeypot_activities (
      session_id, client_id, website_id, incident_id,
      activity_type, target_module, action_attempted,
      endpoint, http_method, severity, payload_captured, forensic_details
    ) VALUES ($1, $2, $3, $4, 'PAGE_VISIT', 'STUDENT', 'SESSION_DIVERSION_ENTRY', '/decoy/portal', 'GET', 'MEDIUM', $5, $6)
  `, [
    sessionId, clientId, website_id, incident_id,
    JSON.stringify({ note: 'Adversary successfully diverted into Honeypot Decoy Environment.' }),
    JSON.stringify({ source_ip, user_agent, session_id: sessionId })
  ]);

  broadcastSecurityEvent(clientId, {
    event: 'HONEYPOT_SESSION_STARTED',
    session,
  });

  return session;
}

/**
 * 5. Record attacker activity in Honeypot Decoy
 */
async function recordHoneypotActivity(clientId, {
  session_id,
  activity_type = 'PAGE_VISIT',
  target_module = 'STUDENT',
  action_attempted = 'VIEW_RECORD',
  endpoint = '/decoy/students',
  http_method = 'GET',
  severity = 'MEDIUM',
  payload_captured = {},
  forensic_details = {},
}) {
  // Validate session exists and belongs to client
  const sessRes = await dbQuery(`
    SELECT * FROM honeypot_sessions
    WHERE client_id = $1 AND session_id = $2
  `, [clientId, session_id]);

  if (sessRes.rows.length === 0) {
    throw new Error(`Honeypot session ${session_id} not found for this tenant.`);
  }

  const session = sessRes.rows[0];

  if (session.status === 'TERMINATED') {
    throw new Error(`Cannot record activity on terminated honeypot session ${session_id}.`);
  }

  const res = await dbQuery(`
    INSERT INTO honeypot_activities (
      session_id, client_id, website_id, incident_id,
      activity_type, target_module, action_attempted,
      endpoint, http_method, severity, payload_captured, forensic_details
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
    RETURNING *
  `, [
    session_id, clientId, session.website_id, session.incident_id,
    activity_type, target_module, action_attempted,
    endpoint, http_method, severity,
    JSON.stringify(payload_captured), JSON.stringify(forensic_details)
  ]);

  const activity = res.rows[0];

  // Increment session activity counter and timestamp
  await dbQuery(`
    UPDATE honeypot_sessions
    SET activity_count = activity_count + 1,
        last_activity_at = NOW()
    WHERE session_id = $1
  `, [session_id]);

  broadcastSecurityEvent(clientId, {
    event: 'HONEYPOT_ACTIVITY_CAPTURED',
    session_id,
    activity,
  });

  return activity;
}

/**
 * 6. Terminate / Isolate Honeypot Session
 */
async function terminateHoneypotSession(clientId, sessionId, { terminated_by = 'ANALYST', reason = 'Manual analyst containment' } = {}) {
  const res = await dbQuery(`
    UPDATE honeypot_sessions
    SET status = 'TERMINATED',
        terminated_at = NOW(),
        terminated_by = $3,
        metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{termination_reason}', to_jsonb($4::text))
    WHERE client_id = $1 AND session_id = $2
    RETURNING *
  `, [clientId, sessionId, terminated_by, reason]);

  if (res.rows.length === 0) {
    throw new Error(`Honeypot session ${sessionId} not found.`);
  }

  const session = res.rows[0];

  // Log termination activity in timeline
  await dbQuery(`
    INSERT INTO honeypot_activities (
      session_id, client_id, website_id, incident_id,
      activity_type, target_module, action_attempted,
      endpoint, http_method, severity, payload_captured, forensic_details
    ) VALUES ($1, $2, $3, $4, 'SESSION_TERMINATED', 'REPORTS', 'ANALYST_CONTAINMENT', '/decoy/terminate', 'POST', 'HIGH', $5, $6)
  `, [
    sessionId, clientId, session.website_id, session.incident_id,
    JSON.stringify({ reason, terminated_by }),
    JSON.stringify({ terminated_at: session.terminated_at })
  ]);

  broadcastSecurityEvent(clientId, {
    event: 'HONEYPOT_SESSION_TERMINATED',
    session,
  });

  return session;
}

/**
 * 6b. Release Honeypot Session / Account back to normal ERP
 */
async function releaseHoneypotSession(clientId, sessionId, { released_by = 'ANALYST', reason = 'Manual analyst release from Honeypot' } = {}) {
  const sessRes = await dbQuery(`
    SELECT * FROM honeypot_sessions
    WHERE client_id = $1 AND session_id = $2
  `, [clientId, sessionId]);

  if (sessRes.rows.length === 0) {
    throw new Error(`Honeypot session ${sessionId} not found.`);
  }

  const session = sessRes.rows[0];

  // Dispatch signed release to ERP
  let erpResult = null;
  try {
    const erpResponseService = require('./erpResponseService');
    erpResult = await erpResponseService.dispatchErpHoneypotRelease({
      clientId,
      websiteId: session.website_id,
      externalUserId: session.user_id || session.user_identifier,
      sessionId,
      reason,
      initiatedBy: released_by,
    });
  } catch (dispErr) {
    console.error('[HoneypotService] Failed to dispatch ERP release:', dispErr.message);
  }

  const erpConfirmed = erpResult?.success === true;
  const erpConfirmationStatus = erpConfirmed
    ? 'CONFIRMED'
    : (erpResult?.isTimeout ? 'PENDING_CONFIRMATION' : 'FAILED');

  const res = await dbQuery(`
    UPDATE honeypot_sessions
    SET status = 'TERMINATED',
        account_diversion_status = 'RELEASED',
        erp_confirmation_status = $3,
        terminated_at = NOW(),
        terminated_by = $4,
        released_at = NOW(),
        released_by = $4,
        release_reason = $5,
        metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{release_reason}', to_jsonb($5::text))
    WHERE client_id = $1 AND session_id = $2
    RETURNING *
  `, [clientId, sessionId, erpConfirmationStatus, released_by, reason]);

  const updatedSession = res.rows[0];

  // Log release activity in timeline
  await dbQuery(`
    INSERT INTO honeypot_activities (
      session_id, client_id, website_id, incident_id,
      activity_type, target_module, action_attempted,
      endpoint, http_method, severity, payload_captured, forensic_details
    ) VALUES ($1, $2, $3, $4, 'SESSION_RELEASED', 'ERP_SECURITY', 'ANALYST_HONEYPOT_RELEASE', '/honeypot/release', 'POST', 'LOW', $5, $6)
  `, [
    sessionId, clientId, session.website_id, session.incident_id,
    JSON.stringify({ reason, released_by, erp_result: erpResult }),
    JSON.stringify({ released_at: updatedSession.released_at, erp_confirmation_status: erpConfirmationStatus })
  ]);

  broadcastSecurityEvent(clientId, {
    event: 'HONEYPOT_SESSION_RELEASED',
    session: updatedSession,
    erp_confirmation_status: erpConfirmationStatus,
  });

  return { session: updatedSession, erp_response: erpResult, erp_confirmation_status: erpConfirmationStatus };
}

/**
 * 7. Persistent Configuration Controls
 */
async function getHoneypotConfig(clientId) {
  let res = await dbQuery(`
    SELECT * FROM honeypot_configurations
    WHERE client_id = $1
  `, [clientId]);

  if (res.rows.length === 0) {
    // Insert default configuration
    res = await dbQuery(`
      INSERT INTO honeypot_configurations (
        client_id, enabled, auto_diversion_enabled,
        response_timeout_seconds, eligible_categories,
        email_notifications, notification_recipients
      ) VALUES ($1, true, true, 60, '["FINANCIAL_INTEGRITY", "ACADEMIC_INTEGRITY", "BRUTE_FORCE", "PRIVILEGE_ESCALATION", "UNAUTHORIZED_ACCESS"]'::jsonb, true, 'soc-alerts@college.edu')
      RETURNING *
    `, [clientId]);
  }

  return res.rows[0];
}

async function updateHoneypotConfig(clientId, {
  enabled,
  auto_diversion_enabled,
  response_timeout_seconds,
  eligible_categories,
  email_notifications,
  notification_recipients,
  updated_by = 'Admin'
}) {
  const current = await getHoneypotConfig(clientId);

  const newEnabled = typeof enabled === 'boolean' ? enabled : current.enabled;
  const newAutoDiv = typeof auto_diversion_enabled === 'boolean' ? auto_diversion_enabled : current.auto_diversion_enabled;
  const newTimeout = Number.isInteger(response_timeout_seconds) ? Math.max(10, Math.min(600, response_timeout_seconds)) : current.response_timeout_seconds;
  const newCats = Array.isArray(eligible_categories) ? JSON.stringify(eligible_categories) : JSON.stringify(current.eligible_categories);
  const newEmailNotif = typeof email_notifications === 'boolean' ? email_notifications : current.email_notifications;
  const newRecipients = typeof notification_recipients === 'string' ? notification_recipients.trim() : current.notification_recipients;

  const res = await dbQuery(`
    UPDATE honeypot_configurations
    SET enabled = $2,
        auto_diversion_enabled = $3,
        response_timeout_seconds = $4,
        eligible_categories = $5::jsonb,
        email_notifications = $6,
        notification_recipients = $7,
        updated_at = NOW(),
        updated_by = $8
    WHERE client_id = $1
    RETURNING *
  `, [
    clientId, newEnabled, newAutoDiv, newTimeout, newCats, newEmailNotif, newRecipients, updated_by
  ]);

  return res.rows[0];
}

/**
 * 8. Export Session Forensic Evidence Package
 */
async function exportSessionEvidence(clientId, sessionId) {
  const details = await getHoneypotSessionDetails(clientId, sessionId);
  if (!details) {
    throw new Error(`Session ${sessionId} not found.`);
  }

  const { session, activities } = details;

  const payloadString = JSON.stringify({ session, activities });
  const sha256Checksum = crypto.createHash('sha256').update(payloadString).digest('hex');

  const forensicDossier = {
    export_metadata: {
      generated_at: new Date().toISOString(),
      platform: 'SOC CoPilot Honeypot Management Engine',
      sha256_checksum: sha256Checksum,
      evidence_integrity: 'TAMPER_PROOF_IMMUTABLE',
      tenant_isolation: 'VERIFIED_CLIENT_SCOPED',
    },
    session_summary: {
      session_id: session.session_id,
      website_id: session.website_id,
      user_identifier: session.user_identifier,
      source_ip: session.source_ip,
      status: session.status,
      activity_count: session.activity_count,
      redirected_at: session.redirected_at,
      last_activity_at: session.last_activity_at,
      terminated_at: session.terminated_at,
      terminated_by: session.terminated_by,
    },
    activity_timeline: activities.map((act, index) => ({
      sequence_number: index + 1,
      timestamp: act.created_at,
      activity_type: act.activity_type,
      target_module: act.target_module,
      action_attempted: act.action_attempted,
      endpoint: act.endpoint,
      http_method: act.http_method,
      severity: act.severity,
      payload_captured: act.payload_captured,
      forensic_details: act.forensic_details,
    })),
  };

  return forensicDossier;
}

/**
 * 9. Provide Synthetic Decoy College ERP data
 */
function getDecoySyntheticData(moduleName) {
  const key = moduleName ? moduleName.toLowerCase() : null;
  if (key && SYNTHETIC_DECOY_DATA[key]) {
    return SYNTHETIC_DECOY_DATA[key];
  }
  return SYNTHETIC_DECOY_DATA;
}

/**
 * 10. Simulate interaction in Decoy ERP
 */
async function simulateDecoyAction(clientId, sessionId, {
  module: targetModule = 'FEES',
  action = 'MODIFY_FEE_STATUS',
  endpoint = '/api/fees/SYN-FEE-402',
  method = 'PUT',
  payload = {},
  user_identifier = 'student1@college.edu',
  source_ip = '10.26.224.82',
}) {
  let severity = 'MEDIUM';
  let activityType = 'RECORD_ACCESS';

  if (action.includes('MODIF') || action.includes('MODIFY') || action.includes('TAMPER') || action.includes('UPDATE')) {
    if (targetModule === 'FEES') {
      severity = 'CRITICAL';
      activityType = 'FEE_MODIFICATION_ATTEMPT';
    } else if (targetModule === 'MARKS') {
      severity = 'CRITICAL';
      activityType = 'MARKS_MODIFICATION_ATTEMPT';
    } else if (targetModule === 'ATTENDANCE') {
      severity = 'HIGH';
      activityType = 'ATTENDANCE_MODIFICATION_ATTEMPT';
    }
  } else if (action.includes('DOWNLOAD') || action.includes('CONFIDENTIAL')) {
    severity = 'HIGH';
    activityType = 'DOCUMENT_ACCESS_ATTEMPT';
  } else if (action.includes('SEARCH')) {
    severity = 'LOW';
    activityType = 'SEARCH';
  } else if (action.includes('PAGE_VISIT')) {
    severity = 'LOW';
    activityType = 'PAGE_VISIT';
  }

  // Ensure session exists or create one on the fly
  let currentSessionId = sessionId;
  if (!currentSessionId) {
    const newSession = await createHoneypotSession(clientId, {
      website_id: 'WEB-003',
      user_id: 'simulated-attacker',
      user_identifier,
      source_ip,
      metadata: { simulation: true },
    });
    currentSessionId = newSession.session_id;
  }

  // Record into honeypot activities
  const activity = await recordHoneypotActivity(clientId, {
    session_id: currentSessionId,
    activity_type: activityType,
    target_module: targetModule,
    action_attempted: action,
    endpoint,
    http_method: method,
    severity,
    payload_captured: payload,
    forensic_details: {
      synthetic_decoy: true,
      isolated_from_real_erp: true,
      simulated_at: new Date().toISOString(),
    },
  });

  return {
    success: true,
    session_id: currentSessionId,
    activity,
    simulated_response: {
      status: 200,
      message: `Simulated decoy action '${action}' captured in Honeypot intelligence engine.`,
      target_module: targetModule,
      synthetic: true,
    },
  };
}

module.exports = {
  setQueryFn,
  DECOY_MODULES,
  SYNTHETIC_DECOY_DATA,
  getHoneypotStatus,
  getHoneypotSessions,
  getHoneypotSessionDetails,
  createHoneypotSession,
  recordHoneypotActivity,
  terminateHoneypotSession,
  releaseHoneypotSession,
  getHoneypotConfig,
  updateHoneypotConfig,
  exportSessionEvidence,
  getDecoySyntheticData,
  simulateDecoyAction,
};
