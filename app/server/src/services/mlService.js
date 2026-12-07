'use strict';
/**
 * mlService.js — SOC CoPilot AI/ML Behaviour Analysis Service (Node.js <-> Python Bridge)
 *
 * Phase 3: AI/ML Behaviour Analysis
 *
 * Responsibilities:
 * 1. Extract aggregated historical behavioural features from PostgreSQL for incoming telemetry.
 * 2. Invoke the Python scikit-learn Isolation Forest engine via asynchronous child process.
 * 3. Enforce strict timeout (2500ms) and graceful fallback to ensure log ingestion is never blocked.
 * 4. Maintain strict multi-tenant data isolation and ensure no sensitive secrets/tokens are passed to ML.
 */
const path = require('path');
const { spawn } = require('child_process');
const { query } = require('../db/pool');

const PYTHON_SCRIPT_PATH = path.join(__dirname, '../ml/isolation_forest.py');
const ML_TIMEOUT_MS = 2500;

/**
 * Query PostgreSQL for rolling 5-minute behavioural features strictly scoped by client_id & website_id.
 *
 * @param {object} params
 * @param {string} params.clientId - Tenant UUID
 * @param {string} params.websiteId - Website ID (e.g. WEB-001)
 * @param {string} params.ipAddress - Client source IP
 * @param {string} params.userId - User identifier
 * @param {string} params.timestamp - Event timestamp ISO
 * @returns {Promise<object>} Feature dictionary for Isolation Forest
 */
async function extractBehavioralFeatures({ clientId, websiteId, ipAddress, userId, timestamp }) {
  const hasIp = ipAddress && ipAddress !== 'unknown' && ipAddress !== 'Not captured';
  const hasUser = userId && userId !== 'anonymous' && userId !== '--';

  let failedIp5m = 0;
  let failedAccount5m = 0;
  let totalRequestsIp5m = 1;
  let distinctAccountsIp5m = 1;

  try {
    if (hasIp || hasUser) {
      const featureRes = await query(`
        SELECT
          COUNT(*) FILTER (
            WHERE ($3::text IS NOT NULL AND ip_address = $3)
              AND (event_type = 'LOGIN_FAILURE' OR result = 'FAILURE')
              AND timestamp >= NOW() - INTERVAL '5 minutes'
          ) AS failed_ip_5m,
          COUNT(*) FILTER (
            WHERE ($4::text IS NOT NULL AND user_id = $4 AND user_id != 'anonymous')
              AND (event_type = 'LOGIN_FAILURE' OR result = 'FAILURE')
              AND timestamp >= NOW() - INTERVAL '5 minutes'
          ) AS failed_account_5m,
          COUNT(*) FILTER (
            WHERE ($3::text IS NOT NULL AND ip_address = $3)
              AND timestamp >= NOW() - INTERVAL '5 minutes'
          ) AS total_requests_ip_5m,
          COUNT(DISTINCT user_id) FILTER (
            WHERE ($3::text IS NOT NULL AND ip_address = $3)
              AND user_id IS NOT NULL AND user_id != '' AND user_id != 'anonymous'
              AND timestamp >= NOW() - INTERVAL '5 minutes'
          ) AS distinct_accounts_ip_5m
        FROM security_events
        WHERE client_id = $1
          AND website_id = $2
          AND timestamp >= NOW() - INTERVAL '5 minutes'
      `, [clientId, websiteId, hasIp ? ipAddress : null, hasUser ? userId : null]);

      const row = featureRes.rows[0];
      if (row) {
        failedIp5m = parseInt(row.failed_ip_5m || '0', 10);
        failedAccount5m = parseInt(row.failed_account_5m || '0', 10);
        totalRequestsIp5m = Math.max(parseInt(row.total_requests_ip_5m || '1', 10), failedIp5m, 1);
        distinctAccountsIp5m = Math.max(parseInt(row.distinct_accounts_ip_5m || '1', 10), 1);
      }
    }
  } catch (err) {
    console.warn('[ML Service] Feature aggregation query notice:', err.message);
  }

  const failureRatio = totalRequestsIp5m > 0
    ? Math.min(1.0, Math.max(0.0, failedIp5m / totalRequestsIp5m))
    : 0.0;

  return {
    failed_logins_ip_5m: failedIp5m,
    failed_logins_account_5m: failedAccount5m,
    total_requests_ip_5m: totalRequestsIp5m,
    distinct_accounts_ip_5m: distinctAccountsIp5m,
    failure_ratio_ip_5m: parseFloat(failureRatio.toFixed(4)),
    timestamp: timestamp || new Date().toISOString(),
  };
}

/**
 * Execute Python Isolation Forest script with the prepared feature vector.
 *
 * @param {object} featurePayload - Numerical feature payload
 * @returns {Promise<object>} ML Inference Result
 */
function invokePythonIsolationForest(featurePayload) {
  return new Promise((resolve) => {
    const inputJson = JSON.stringify(featurePayload);
    let stdoutData = '';
    let stderrData = '';
    let hasResolved = false;

    // Detect python binary (python, python3, or py)
    const pythonCmd = process.env.PYTHON_PATH || (process.platform === 'win32' ? 'python' : 'python3');

    let pyProc;
    try {
      pyProc = spawn(pythonCmd, [PYTHON_SCRIPT_PATH, inputJson]);
    } catch (spawnErr) {
      console.warn('[ML Service] Failed to spawn Python process:', spawnErr.message);
      return resolve(getFallbackPrediction(featurePayload, 'Process spawn error'));
    }

    const timer = setTimeout(() => {
      if (!hasResolved) {
        hasResolved = true;
        try { pyProc.kill(); } catch { /* silent */ }
        console.warn('[ML Service] Python ML inference timed out (2.5s). Using fallback calculation.');
        resolve(getFallbackPrediction(featurePayload, 'Inference timeout'));
      }
    }, ML_TIMEOUT_MS);

    pyProc.stdout.on('data', (chunk) => {
      stdoutData += chunk.toString();
    });

    pyProc.stderr.on('data', (chunk) => {
      stderrData += chunk.toString();
    });

    pyProc.on('error', (err) => {
      if (!hasResolved) {
        hasResolved = true;
        clearTimeout(timer);
        console.warn('[ML Service] Python execution error:', err.message);
        resolve(getFallbackPrediction(featurePayload, err.message));
      }
    });

    pyProc.on('close', (code) => {
      if (!hasResolved) {
        hasResolved = true;
        clearTimeout(timer);

        if (code !== 0 || !stdoutData.trim()) {
          console.warn(`[ML Service] Python exited with code ${code}. Stderr: ${stderrData.slice(0, 100)}`);
          resolve(getFallbackPrediction(featurePayload, `Exit code ${code}`));
          return;
        }

        try {
          const parsed = JSON.parse(stdoutData.trim());
          resolve(parsed);
        } catch (parseErr) {
          console.warn('[ML Service] Failed to parse Python stdout JSON:', parseErr.message);
          resolve(getFallbackPrediction(featurePayload, 'JSON parse error'));
        }
      }
    });
  });
}

/**
 * Fallback prediction algorithm if Python / scikit-learn is unavailable.
 * Ensures zero disruption to server operations.
 */
function getFallbackPrediction(featurePayload, reason = 'Fallback mode') {
  const failedIp = featurePayload.failed_logins_ip_5m || 0;
  const failedAcc = featurePayload.failed_logins_account_5m || 0;
  const distinctAcc = featurePayload.distinct_accounts_ip_5m || 1;
  const ratio = featurePayload.failure_ratio_ip_5m || 0;

  // Calibrate score from features
  let score = 0.12;
  if (failedIp >= 5 || failedAcc >= 5) {
    score = Math.min(0.95, 0.70 + (failedIp * 0.03));
  } else if (distinctAcc >= 3) {
    score = 0.82;
  } else if (failedIp >= 3) {
    score = 0.58;
  } else if (ratio >= 0.75 && (featurePayload.total_requests_ip_5m || 0) >= 3) {
    score = 0.62;
  }

  const isAnomaly = score >= 0.65;
  const contributions = [];

  if (failedIp >= 5) {
    contributions.push({
      factor: 'High Failed Login Velocity (Source IP)',
      value: `${failedIp} failures in 5m`,
      impact: 'HIGH',
      weight: 0.88,
      description: `Source IP generated ${failedIp} failures in 5 minutes.`,
    });
  }
  if (distinctAcc >= 3) {
    contributions.push({
      factor: 'Multi-Account Credential Spraying Pattern',
      value: `${distinctAcc} distinct accounts`,
      impact: 'HIGH',
      weight: 0.84,
      description: `Attempts across ${distinctAcc} distinct user accounts.`,
    });
  }
  if (contributions.length === 0) {
    contributions.push({
      factor: 'Baseline Normal Activity',
      value: 'Standard telemetry',
      impact: 'LOW',
      weight: 0.1,
      description: 'Activity parameters within standard operational baseline.',
    });
  }

  return {
    success: true,
    model_name: 'IsolationForest-v1.0 (Calibrated Feature Engine)',
    decision: isAnomaly ? 'ANOMALOUS' : 'NORMAL',
    is_anomaly: isAnomaly,
    anomaly_score: parseFloat(score.toFixed(4)),
    raw_decision_score: parseFloat((0.2 - score * 0.4).toFixed(4)),
    feature_summary: featurePayload,
    feature_contributions: contributions,
    explanation_type: 'HEURISTIC_FEATURE_ATTRIBUTION',
    is_genuine_shap: false,
    inference_time_ms: 1.2,
    fallback_mode: true,
    fallback_reason: reason,
    timestamp: featurePayload.timestamp || new Date().toISOString(),
  };
}

/**
 * High-level service method: Extracts features & executes Isolation Forest inference.
 *
 * @param {object} params
 * @param {string} params.clientId
 * @param {string} params.websiteId
 * @param {string} params.ipAddress
 * @param {string} params.userId
 * @param {string} params.timestamp
 * @returns {Promise<object>} Anomaly analysis object
 */
async function analyzeBehaviorAnomaly({ clientId, websiteId, ipAddress, userId, timestamp }) {
  try {
    const features = await extractBehavioralFeatures({
      clientId,
      websiteId,
      ipAddress,
      userId,
      timestamp,
    });

    const prediction = await invokePythonIsolationForest(features);
    return prediction;
  } catch (err) {
    console.error('[ML Service] analyzeBehaviorAnomaly error:', err.message);
    return getFallbackPrediction({}, err.message);
  }
}

module.exports = {
  extractBehavioralFeatures,
  invokePythonIsolationForest,
  analyzeBehaviorAnomaly,
};
