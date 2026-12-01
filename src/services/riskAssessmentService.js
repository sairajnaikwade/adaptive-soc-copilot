'use strict';
/**
 * riskAssessmentService.js — SOC CoPilot Unified Risk Assessment & Explainability Engine
 *
 * Phase 4: Risk Assessment and Explainable Alerts
 *
 * Architecture & Principles:
 * 1. Unified Assessment: Synthesizes Phase 2 deterministic detection rules and Phase 3 Isolation Forest ML results.
 * 2. Clear Metric Separation:
 *    - Risk Score (0-100): Measures the severity, velocity, and potential system impact.
 *    - Threat Confidence (0-100%): Measures the statistical certainty that the activity is malicious.
 *    - Trust Score (0-100): Measures the reputation and session health of the user/entity.
 * 3. Human-in-the-Loop Explainability: Provides plain-English attribution factors, triggered rule IDs,
 *    model versions, feature vectors, and recommended next actions (NOT automatic blocks).
 * 4. Non-Breaking Resiliency: Operates seamlessly whether ML model is available or in fallback mode.
 */

const {
  isAcademicIntegrityEventType,
  isFinancialSecurityEventType,
  isDocumentSecurityEventType,
  isBruteForceEventType,
} = require('./securityEventService');

/**
 * Perform a unified risk assessment combining rule detections, ML analysis, and velocity context.
 *
 * @param {object} params
 * @param {object} params.website - Website database record
 * @param {object} params.recordedEvent - Persisted security event
 * @param {Array<object>} params.triggeredRules - Triggered Phase 2 detection rules
 * @param {object|null} params.mlAnalysis - Phase 3 Isolation Forest analysis output
 * @param {number} params.failCount15m - 15-minute failure count
 * @param {number} params.failCount5m - 5-minute failure count
 * @param {number} params.distinctIpsTargetingUser - Distinct IPs targeting account in 30m
 * @returns {object} Comprehensive Risk Assessment Object
 */
function evaluateUnifiedRisk({
  website,
  recordedEvent,
  triggeredRules = [],
  mlAnalysis = null,
  failCount15m = 0,
  failCount5m = 0,
  distinctIpsTargetingUser = 1,
}) {
  const eventType = (recordedEvent.event_type || recordedEvent.eventType || 'SECURITY_EVENT').toUpperCase();
  const result = (recordedEvent.result || 'SUCCESS').toUpperCase();
  const isFailure = result === 'FAILURE' || eventType.includes('FAIL');
  const userId = recordedEvent.user_id || recordedEvent.userId || 'anonymous';
  const ipAddress = recordedEvent.ip_address || recordedEvent.ipAddress || 'unknown';
  const endpoint = recordedEvent.endpoint || '/api/auth/login';

  // 1. Determine Highest Rule Severity & Base Weight
  const isAcademic = isAcademicIntegrityEventType(eventType);
  const isFinancial = isFinancialSecurityEventType(eventType);
  const isDocument = isDocumentSecurityEventType(eventType);
  const isBruteForce = isBruteForceEventType(eventType);

  let highestRuleSeverity = 'LOW';
  if (isAcademic || isFinancial || eventType === 'BRUTE_FORCE_ATTACK_DETECTED' || triggeredRules.some(r => r.severity === 'CRITICAL')) {
    highestRuleSeverity = 'CRITICAL';
  } else if ((isDocument && ['QUESTION_PAPER_ACCESS', 'CONFIDENTIAL_DOCUMENT_ACCESS', 'SUSPICIOUS_BULK_DOWNLOAD', 'UNAUTHORIZED_DOCUMENT_ACCESS'].includes(eventType)) || triggeredRules.some(r => r.severity === 'HIGH')) {
    highestRuleSeverity = 'HIGH';
  } else if (triggeredRules.some(r => r.severity === 'MEDIUM')) {
    highestRuleSeverity = 'MEDIUM';
  }

  // 2. Compute Risk Score (0 to 100)
  // Reflects potential damage, velocity, and sensitivity
  let baseRisk = 10;
  if (isAcademic) {
    if (eventType === 'UNAUTHORIZED_EXAM_RESULT_MODIFICATION') {
      baseRisk = 98;
    } else if (eventType === 'UNAUTHORIZED_STUDENT_DELETION') {
      baseRisk = 98;
    } else if (eventType === 'BULK_MARKS_MODIFICATION') {
      baseRisk = 96;
    } else if (eventType === 'UNAUTHORIZED_MARKS_MODIFICATION') {
      baseRisk = 95;
    } else if (eventType === 'BULK_ATTENDANCE_MODIFICATION') {
      baseRisk = 92;
    } else if (eventType === 'UNAUTHORIZED_ATTENDANCE_MODIFICATION') {
      baseRisk = 88;
    } else if (eventType === 'UNAUTHORIZED_STUDENT_RECORD_ACCESS') {
      baseRisk = 85;
    } else {
      baseRisk = 90;
    }
  } else if (isFinancial) {
    if (eventType === 'PAYMENT_TAMPERING') {
      baseRisk = 96;
    } else if (eventType === 'FEE_STATUS_TAMPERING') {
      baseRisk = 94;
    } else if (eventType === 'UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION') {
      baseRisk = 94;
    } else if (eventType === 'UNAUTHORIZED_FEE_MODIFICATION') {
      baseRisk = 90;
    } else {
      baseRisk = 92;
    }
  } else if (eventType === 'BRUTE_FORCE_ATTACK_DETECTED') {
    baseRisk = 95;
  } else if (isDocument) {
    if (eventType === 'QUESTION_PAPER_ACCESS') {
      baseRisk = 82;
    } else if (eventType === 'SUSPICIOUS_BULK_DOWNLOAD') {
      baseRisk = 80;
    } else if (eventType === 'CONFIDENTIAL_DOCUMENT_ACCESS') {
      baseRisk = 78;
    } else if (eventType === 'UNAUTHORIZED_DOCUMENT_ACCESS') {
      baseRisk = 75;
    } else if (eventType === 'DOCUMENT_DOWNLOAD') {
      baseRisk = 12;
    } else {
      baseRisk = 50;
    }
  } else if (isFailure) {
    if (highestRuleSeverity === 'CRITICAL' || failCount15m >= 10) {
      baseRisk = 92;
    } else if (highestRuleSeverity === 'HIGH' || failCount15m >= 5) {
      baseRisk = 78;
    } else if (failCount15m >= 3) {
      baseRisk = 55;
    } else if (failCount15m >= 2) {
      baseRisk = 40;
    } else {
      baseRisk = 25;
    }
  } else {
    // Successful authentication
    if (failCount15m >= 4) {
      baseRisk = 65; // High risk: Succeeded immediately following a brute force burst
    } else if (failCount15m >= 2) {
      baseRisk = 35;
    } else {
      baseRisk = 8; // Normal benign baseline
    }
  }

  // Factor in Endpoint Sensitivity (Admin / Credentials)
  if (endpoint.includes('admin') || endpoint.includes('super-admin') || endpoint.includes('enforce')) {
    baseRisk = Math.min(100, baseRisk + 10);
  }

  // Factor in ML Anomaly Score
  const mlScore = mlAnalysis?.anomaly_score || 0.1;
  const isMlAnomaly = mlAnalysis?.is_anomaly || mlAnalysis?.decision === 'ANOMALOUS';
  if (isMlAnomaly && mlScore >= 0.75) {
    baseRisk = Math.min(100, Math.round(baseRisk * 0.7 + (mlScore * 100) * 0.3));
  }

  // Financial security violations must strictly sit within calibrated 90–96 risk score band
  if (isFinancial) {
    baseRisk = Math.min(96, Math.max(90, baseRisk));
  }

  const riskScore = Math.min(100, Math.max(0, baseRisk));

  // 3. Compute Threat Confidence (0 to 100%)
  // Reflects statistical certainty of deliberate malicious attack vs. accidental typo
  let threatConfidence = 8;
  if (isAcademic) {
    if (eventType === 'UNAUTHORIZED_EXAM_RESULT_MODIFICATION' || eventType === 'UNAUTHORIZED_STUDENT_DELETION') {
      threatConfidence = 98;
    } else if (eventType === 'BULK_MARKS_MODIFICATION' || eventType === 'UNAUTHORIZED_MARKS_MODIFICATION') {
      threatConfidence = 95;
    } else if (eventType === 'BULK_ATTENDANCE_MODIFICATION' || eventType === 'UNAUTHORIZED_ATTENDANCE_MODIFICATION') {
      threatConfidence = 90;
    } else if (eventType === 'UNAUTHORIZED_STUDENT_RECORD_ACCESS') {
      threatConfidence = 88;
    } else {
      threatConfidence = 90;
    }
  } else if (isFinancial) {
    if (eventType === 'PAYMENT_TAMPERING') {
      threatConfidence = 96;
    } else if (eventType === 'FEE_STATUS_TAMPERING') {
      threatConfidence = 95;
    } else if (eventType === 'UNAUTHORIZED_PAYMENT_AMOUNT_MODIFICATION') {
      threatConfidence = 94;
    } else {
      threatConfidence = 90;
    }
  } else if (eventType === 'BRUTE_FORCE_ATTACK_DETECTED') {
    threatConfidence = 98;
  } else if (isDocument) {
    if (eventType === 'QUESTION_PAPER_ACCESS') {
      threatConfidence = 90;
    } else if (eventType === 'SUSPICIOUS_BULK_DOWNLOAD') {
      threatConfidence = 92;
    } else if (eventType === 'CONFIDENTIAL_DOCUMENT_ACCESS') {
      threatConfidence = 90;
    } else if (eventType === 'UNAUTHORIZED_DOCUMENT_ACCESS') {
      threatConfidence = 85;
    } else {
      threatConfidence = 5;
    }
  } else if (isFailure) {
    if (highestRuleSeverity === 'CRITICAL' || failCount15m >= 10) {
      threatConfidence = 96;
    } else if (highestRuleSeverity === 'HIGH' || failCount15m >= 5) {
      threatConfidence = 86;
    } else if (distinctIpsTargetingUser >= 3) {
      threatConfidence = 88; // Distributed credential attack
    } else if (failCount15m >= 3) {
      threatConfidence = 68;
    } else if (failCount15m >= 2 || isMlAnomaly) {
      threatConfidence = Math.max(45, Math.round(mlScore * 100));
    } else {
      threatConfidence = 28; // Single failure: likely user typo
    }
  } else {
    if (failCount15m >= 4) {
      threatConfidence = 74; // Suspicious success following brute force
    } else if (isMlAnomaly && mlScore >= 0.80) {
      threatConfidence = 52;
    } else {
      threatConfidence = 6;
    }
  }

  // 4. Compute Trust Score (0 to 100)
  // Health baseline of identity/session (100 - riskScore adjusted for successful baseline)
  let trustScore = Math.max(0, Math.min(100, 100 - riskScore));
  if (isAcademic || isFinancial || eventType === 'BRUTE_FORCE_ATTACK_DETECTED') {
    trustScore = Math.max(2, Math.min(15, 100 - riskScore)); // Severely degraded trust
  } else if (isDocument && eventType === 'DOCUMENT_DOWNLOAD') {
    trustScore = 90;
  } else if (!isFailure && failCount15m < 2 && !isMlAnomaly) {
    trustScore = Math.max(90, trustScore); // Trusted healthy session
  }

  // 5. Determine Final Calibrated Severity (LOW, MEDIUM, HIGH, CRITICAL)
  let finalSeverity = 'LOW';
  if (isAcademic || isFinancial || eventType === 'BRUTE_FORCE_ATTACK_DETECTED' || riskScore >= 85 || highestRuleSeverity === 'CRITICAL') {
    finalSeverity = 'CRITICAL';
  } else if (riskScore >= 65 || highestRuleSeverity === 'HIGH') {
    finalSeverity = 'HIGH';
  } else if (riskScore >= 35 || isMlAnomaly || highestRuleSeverity === 'MEDIUM') {
    finalSeverity = 'MEDIUM';
  } else if (eventType === 'DOCUMENT_DOWNLOAD') {
    finalSeverity = 'INFO';
  } else {
    finalSeverity = 'LOW';
  }

  // 6. Formulate Explainable Recommended Response (Non-enforcing guidance for Client Admin)
  let recommendedResponse = 'CONTINUE_MONITORING';
  let recommendedActionText = 'Standard baseline monitoring active.';

  if (isAcademic) {
    recommendedResponse = 'ISOLATE_ACCOUNT_MANUAL_REVIEW';
    recommendedActionText = `Critical Academic Integrity violation detected (${eventType}). Immediate manual triage by Client Admin / Analyst required. Automatic ERP account block countdown is DISABLED.`;
  } else if (isFinancial) {
    recommendedResponse = 'ISOLATE_ACCOUNT_MANUAL_REVIEW';
    recommendedActionText = `Critical Financial & Fee Integrity violation detected (${eventType}). Immediate manual review of payment records required. Automatic ERP account block countdown is DISABLED.`;
  } else if (eventType === 'BRUTE_FORCE_ATTACK_DETECTED') {
    recommendedResponse = 'BLOCK_IP';
    recommendedActionText = `High-frequency brute force attack detected exceeding threshold (>10 attempts/30s). Immediate source IP restriction recommended.`;
  } else if (isDocument && eventType === 'QUESTION_PAPER_ACCESS') {
    recommendedResponse = 'ISOLATE_ACCOUNT_MANUAL_REVIEW';
    recommendedActionText = `Unauthorized examination question paper access attempt detected. Immediate conditional investigation required. Automatic ERP account block or diversion is DISABLED.`;
  } else if (finalSeverity === 'CRITICAL') {
    if (triggeredRules.some(r => r.ruleId === 'RULE_FAILED_LOGINS_IP_BURST' || r.ruleId === 'RULE_CREDENTIAL_SPRAYING_IP')) {
      recommendedResponse = 'BLOCK_IP';
      recommendedActionText = `Recommend immediate source IP block (${ipAddress}) to mitigate active brute force burst.`;
    } else if (triggeredRules.some(r => r.ruleId === 'RULE_FAILED_LOGINS_ACCOUNT_BURST')) {
      recommendedResponse = 'LOCK_ACCOUNT';
      recommendedActionText = `Recommend temporary account lockout for ${userId} to prevent unauthorized credential compromise.`;
    } else {
      recommendedResponse = 'RESTRICT_ACCESS';
      recommendedActionText = 'Recommend immediate access restriction and step-up authentication challenge.';
    }
  } else if (finalSeverity === 'HIGH') {
    if (triggeredRules.some(r => r.ruleId === 'RULE_FAILED_LOGINS_ACCOUNT_BURST')) {
      recommendedResponse = 'LOCK_ACCOUNT';
      recommendedActionText = `Elevated attack velocity against user ${userId}. Recommend temporary account lock or step-up verification.`;
    } else if (triggeredRules.some(r => r.ruleId === 'RULE_FAILED_LOGINS_IP_BURST')) {
      recommendedResponse = 'BLOCK_IP';
      recommendedActionText = `Repeated authentication failures from ${ipAddress}. Recommend temporary IP restriction.`;
    } else {
      recommendedResponse = 'REQUIRE_STEP_UP_MFA';
      recommendedActionText = 'Recommend enforcing step-up multi-factor authentication on subsequent logins.';
    }
  } else if (finalSeverity === 'MEDIUM') {
    recommendedResponse = 'CONTINUE_MONITORING';
    recommendedActionText = isMlAnomaly
      ? `Statistical anomaly detected by Isolation Forest (${(mlScore * 100).toFixed(0)}% score). Maintain active telemetry monitoring.`
      : 'Elevated activity detected. Continue monitoring event timeline for further escalation.';
  }

  const isGenuineShap = Boolean(mlAnalysis?.is_genuine_shap);
  const explanationType = isGenuineShap ? 'GENUINE_SHAP' : 'HEURISTIC_FEATURE_ATTRIBUTION';

  // 7. Structured Factor Attribution
  const explainabilityFactors = [];

  if (isAcademic) {
    explainabilityFactors.push({
      factor: 'Academic Records Integrity Policy',
      value: eventType,
      impact: 'CRITICAL',
      weight: 0.98,
      description: `Confirmed unauthorized academic operation '${eventType}' on protected student/curriculum records. Requires human analyst investigation.`,
      is_genuine_shap: false,
      explanation_type: 'DETERMINISTIC_POLICY_EVALUATION',
    });
  }

  if (isFinancial) {
    explainabilityFactors.push({
      factor: 'Financial & Payment Integrity Policy',
      value: eventType,
      impact: 'CRITICAL',
      weight: 0.96,
      description: `Unauthorized financial fee/payment manipulation '${eventType}' detected. Automatic countdown disabled; manual audit required.`,
      is_genuine_shap: false,
      explanation_type: 'DETERMINISTIC_POLICY_EVALUATION',
    });
  }

  if (eventType === 'BRUTE_FORCE_ATTACK_DETECTED') {
    explainabilityFactors.push({
      factor: 'Rolling Brute-Force Threshold (>10 fails / 30s)',
      value: 'BRUTE_FORCE_BURST',
      impact: 'CRITICAL',
      weight: 0.98,
      description: `Rate of failed authentications exceeded 10 attempts in 30 seconds. Confirms automated dictionary or brute-force tool.`,
      is_genuine_shap: false,
      explanation_type: 'DETERMINISTIC_POLICY_EVALUATION',
    });
  }

  if (isDocument) {
    explainabilityFactors.push({
      factor: 'Document & Exam Security Policy',
      value: eventType,
      impact: 'HIGH',
      weight: 0.85,
      description: `Document download or access monitoring detected '${eventType}' event.`,
      is_genuine_shap: false,
      explanation_type: 'DETERMINISTIC_POLICY_EVALUATION',
    });
  }

  explainabilityFactors.push(
    {
      factor: 'Authentication Outcome & Velocity',
      value: isFailure ? `${failCount15m} failures in 15m (${failCount5m} in 5m)` : 'Successful authentication',
      impact: isFailure ? (failCount15m >= 5 ? 'CRITICAL' : (failCount15m >= 3 ? 'HIGH' : 'MODERATE')) : 'LOW',
      weight: isFailure ? 0.88 : 0.1,
      description: isFailure
        ? `Event generated authentication failure. Total failures observed from entity: ${failCount15m} in 15 minutes.`
        : `Normal authentication event with baseline credentials.`,
      is_genuine_shap: false,
      explanation_type: 'HEURISTIC_FEATURE_ATTRIBUTION',
    },
    {
      factor: 'Deterministic Rule Engine',
      value: triggeredRules.length > 0 ? `${triggeredRules.length} rule(s) fired: ${triggeredRules.map(r => r.ruleName).join(', ')}` : 'Zero rules triggered',
      impact: triggeredRules.length > 0 ? (highestRuleSeverity === 'CRITICAL' ? 'CRITICAL' : 'HIGH') : 'LOW',
      weight: triggeredRules.length > 0 ? 0.95 : 0.1,
      description: triggeredRules.length > 0
        ? `Deterministic threshold match: ${triggeredRules.map(r => r.description).join(' ')}`
        : 'All windowed failure frequencies remain within authorized baseline thresholds.',
      is_genuine_shap: false,
      explanation_type: 'HEURISTIC_FEATURE_ATTRIBUTION',
    },
    {
      factor: `AI/ML Isolation Forest (${mlAnalysis?.model_name || 'v1.0'})`,
      value: `Anomaly Score: ${(mlScore * 100).toFixed(1)}% (${mlAnalysis?.decision || 'NORMAL'})`,
      impact: isMlAnomaly ? (mlScore >= 0.8 ? 'HIGH' : 'MEDIUM') : 'LOW',
      weight: parseFloat(mlScore.toFixed(2)),
      description: isMlAnomaly
        ? `Isolation Forest flagged feature vector as statistical anomaly (${mlAnalysis?.feature_contributions?.map(c => c.factor).join(', ') || 'deviant velocity'}). Attribution: ${isGenuineShap ? 'Genuine TreeExplainer SHAP' : 'Calibrated Heuristic Attribution'}.`
        : `Feature vector conforms to baseline normal multidimensional distribution.`,
      is_genuine_shap: isGenuineShap,
      explanation_type: explanationType,
      contributions: mlAnalysis?.feature_contributions || [],
    },
    {
      factor: 'Endpoint Sensitivity & Privilege',
      value: endpoint,
      impact: endpoint.includes('admin') ? 'HIGH' : 'LOW',
      weight: endpoint.includes('admin') ? 0.75 : 0.2,
      description: endpoint.includes('admin')
        ? 'High-privilege administrative endpoint targeted.'
        : 'Standard application authentication endpoint.',
      is_genuine_shap: false,
      explanation_type: 'HEURISTIC_FEATURE_ATTRIBUTION',
    }
  );

  return {
    riskScore,
    threatConfidence,
    trustScore,
    severity: finalSeverity,
    recommendedResponse,
    recommendedActionText,
    explainabilityFactors,
    explanationType,
    isGenuineShap,
    triggeredRules,
    mlAnalysis,
    assessmentTimestamp: new Date().toISOString(),
  };
}

/**
 * Compute an evidence-based Trust Profile for a specific entity (User Account or Source IP)
 * over an observation window.
 *
 * Formal Scoring Policy:
 * 1. Base Score: 85 / 100 (Nominal trust for recognized entities)
 * 2. Positive Evidence:
 *    - Successful authentication: +3 points per verified success (up to +15 max)
 * 3. Negative Penalties:
 *    - Failed login attempts: -12 points per failure
 *    - Brute force burst triggered (>= 5 failures): -25 penalty
 *    - Multi-account spraying triggered: -30 penalty
 *    - Authorization / access denial (403/401): -20 penalty
 *    - Active critical incident attribution: -20 penalty
 * 4. Bound: Clamped strictly between 0 and 100
 * 5. Data Sufficiency:
 *    - If total observations < 2: Status = 'INSUFFICIENT_DATA' (score remains 85 baseline with flag)
 *    - If Trust >= 75: 'HEALTHY'
 *    - If Trust >= 45 and < 75: 'DEGRADED'
 *    - If Trust < 45: 'UNTRUSTED'
 */
function evaluateEntityTrustProfile({
  entityType = 'ACCOUNT', // 'ACCOUNT' | 'IP'
  entityId,
  totalEvents = 0,
  successCount = 0,
  failCount = 0,
  accessDeniedCount = 0,
  distinctTargetsCount = 1,
  highestSeverity = 'LOW',
  lastSeen = new Date().toISOString(),
}) {
  if (totalEvents < 2) {
    return {
      entity_type: entityType,
      entity_id: entityId,
      trust_score: 85,
      status: 'INSUFFICIENT_DATA',
      status_label: 'Insufficient Activity Data',
      observation_summary: `Only ${totalEvents} event(s) recorded in current window. Minimum 2 required for active statistical profiling.`,
      positive_factors: ['Default baseline trust assigned'],
      negative_factors: [],
      total_events: totalEvents,
      success_count: successCount,
      fail_count: failCount,
      last_updated: lastSeen,
    };
  }

  let score = 85;
  const positiveFactors = [];
  const negativeFactors = [];

  // Positive Contributions
  if (successCount > 0) {
    const successBonus = Math.min(15, successCount * 3);
    score += successBonus;
    positiveFactors.push(`${successCount} successful authentication event(s) (+${successBonus} pts)`);
  }

  // Negative Deductions
  if (failCount > 0) {
    const failPenalty = Math.min(60, failCount * 12);
    score -= failPenalty;
    negativeFactors.push(`${failCount} failed authentication attempt(s) (-${failPenalty} pts)`);
  }

  if (failCount >= 5) {
    score -= 25;
    negativeFactors.push(`Repeated brute force velocity threshold exceeded (-25 pts)`);
  }

  if (distinctTargetsCount >= 3) {
    score -= 30;
    negativeFactors.push(`Distributed multi-account credential spraying pattern (-30 pts)`);
  }

  if (accessDeniedCount >= 2) {
    score -= 20;
    negativeFactors.push(`${accessDeniedCount} unauthorized resource access violations (-20 pts)`);
  }

  if (highestSeverity === 'CRITICAL') {
    score -= 20;
    negativeFactors.push(`Active critical incident attribution (-20 pts)`);
  }

  const finalScore = Math.max(0, Math.min(100, score));

  let status = 'HEALTHY';
  let statusLabel = 'Nominal Session Reputation';
  if (finalScore < 45) {
    status = 'UNTRUSTED';
    statusLabel = 'High Anomaly / Compromised Entity';
  } else if (finalScore < 75) {
    status = 'DEGRADED';
    statusLabel = 'Degraded Trust / Step-Up Recommended';
  }

  return {
    entity_type: entityType,
    entity_id: entityId,
    trust_score: finalScore,
    status,
    status_label: statusLabel,
    observation_summary: `${totalEvents} events observed (${successCount} successes, ${failCount} failures).`,
    positive_factors: positiveFactors,
    negative_factors: negativeFactors,
    total_events: totalEvents,
    success_count: successCount,
    fail_count: failCount,
    last_updated: lastSeen,
  };
}

module.exports = {
  evaluateUnifiedRisk,
  evaluateEntityTrustProfile,
};
