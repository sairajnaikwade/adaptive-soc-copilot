#!/usr/bin/env python3
"""
isolation_forest.py — SOC CoPilot AI/ML Behaviour Analysis Engine
Phase 3: scikit-learn Isolation Forest Anomaly Detection

Architecture & Design:
1. Model: scikit-learn IsolationForest (ensemble of 100 isolation trees).
2. Random Seed: Fixed seed (random_state=42) for deterministic, reproducible inference.
3. Feature Preprocessing: Robust numerical vector with defined bounds and missing-value imputation.
4. Anomaly Decision & Score:
   - Raw decision_function output: negative for anomalies, positive for normal samples.
   - Normalized Anomaly Score: Scaled to [0.0, 1.0], where >= 0.65 represents anomalous behaviour.
5. Explainability: Generates human-readable feature contribution summaries.
6. Execution Mode: Accepts JSON payload over stdin (or CLI args) and returns JSON results over stdout.
"""

import sys
import os
import json
import time
import math
import numpy as np

# Feature Column Definitions (in order of vectorization)
FEATURE_NAMES = [
    'failed_logins_ip_5m',       # Failed logins from source IP in last 5 min
    'failed_logins_account_5m',  # Failed logins targeting user account in last 5 min
    'total_requests_ip_5m',      # Total events/requests from source IP in last 5 min
    'distinct_accounts_ip_5m',   # Distinct user accounts targeted from source IP in last 5 min
    'failure_ratio_ip_5m',       # Ratio of failures to total requests (0.0 - 1.0)
    'time_hour_sin',             # Cyclic hour of day (sine component)
    'time_hour_cos',             # Cyclic hour of day (cosine component)
]

MODEL_VERSION = "IsolationForest-v1.0"
MODEL_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_FILE = os.path.join(MODEL_DIR, "isolation_forest_model.joblib")


def generate_baseline_training_data(n_samples=2500, random_state=42):
    """
    Generate representative baseline behavioural training dataset.
    
    Data Distribution:
    - 94% Normal traffic: 0-1 failed logins in 5m, 1-8 total requests, 1 targeted account, failure ratio < 0.2
    - 4% Occasional transient failure (typos): 1-2 failures, 2-5 requests, 1 account, failure ratio 0.2 - 0.5
    - 2% Edge anomalies: small burst variation to establish contamination boundary
    """
    rng = np.random.RandomState(random_state)
    
    # 1. Normal authenticated traffic (94% of baseline)
    n_normal = int(n_samples * 0.94)
    normal_failed_ip = rng.poisson(lam=0.15, size=n_normal)
    normal_failed_acc = np.clip(normal_failed_ip * rng.uniform(0.5, 1.0, size=n_normal), 0, 2).astype(int)
    normal_total_req = rng.poisson(lam=4.0, size=n_normal) + normal_failed_ip + 1
    normal_distinct_acc = np.ones(n_normal, dtype=int)
    # Rare normal multi-account (e.g. shared kiosk, 2% chance of 2 accounts)
    kiosk_mask = rng.rand(n_normal) < 0.02
    normal_distinct_acc[kiosk_mask] = 2
    
    normal_ratio = normal_failed_ip / np.maximum(normal_total_req, 1)
    
    # Cyclic time distribution (uniform over 24 hours)
    normal_hours = rng.uniform(0, 24, size=n_normal)
    normal_sin = np.sin(2 * np.pi * normal_hours / 24.0)
    normal_cos = np.cos(2 * np.pi * normal_hours / 24.0)
    
    normal_data = np.column_stack([
        normal_failed_ip,
        normal_failed_acc,
        normal_total_req,
        normal_distinct_acc,
        normal_ratio,
        normal_sin,
        normal_cos
    ])
    
    # 2. Transient noise / elevated activity (6% of baseline)
    n_elevated = n_samples - n_normal
    elev_failed_ip = rng.randint(1, 4, size=n_elevated)
    elev_failed_acc = rng.randint(1, 3, size=n_elevated)
    elev_total_req = rng.randint(4, 15, size=n_elevated) + elev_failed_ip
    elev_distinct_acc = rng.choice([1, 2], size=n_elevated, p=[0.85, 0.15])
    elev_ratio = elev_failed_ip / np.maximum(elev_total_req, 1)
    
    elev_hours = rng.uniform(0, 24, size=n_elevated)
    elev_sin = np.sin(2 * np.pi * elev_hours / 24.0)
    elev_cos = np.cos(2 * np.pi * elev_hours / 24.0)
    
    elevated_data = np.column_stack([
        elev_failed_ip,
        elev_failed_acc,
        elev_total_req,
        elev_distinct_acc,
        elev_ratio,
        elev_sin,
        elev_cos
    ])
    
    X_train = np.vstack([normal_data, elevated_data])
    rng.shuffle(X_train)
    return X_train


def get_trained_model():
    """
    Load or train the scikit-learn IsolationForest model.
    """
    try:
        from sklearn.ensemble import IsolationForest
        import joblib
    except ImportError:
        try:
            from sklearn.ensemble import IsolationForest
            import pickle as joblib
        except ImportError as e:
            raise RuntimeError(f"scikit-learn not available: {e}")

    # Check if saved model exists
    if os.path.exists(MODEL_FILE):
        try:
            return joblib.load(MODEL_FILE)
        except Exception:
            pass

    # Train a calibrated Isolation Forest model
    X_train = generate_baseline_training_data(n_samples=3000, random_state=42)
    
    model = IsolationForest(
        n_estimators=100,
        max_samples='auto',
        contamination=0.05,  # 5% expected anomaly rate
        max_features=1.0,
        bootstrap=False,
        random_state=42,
        n_jobs=-1
    )
    
    model.fit(X_train)
    
    # Save model artifact
    try:
        joblib.dump(model, MODEL_FILE)
    except Exception:
        pass
        
    return model


def extract_features(payload):
    """
    Extract and preprocess numerical feature vector from incoming event context.
    Safely handles missing values and formats cyclic time representations.
    """
    # 1. Feature values with safe defaults
    failed_ip = float(payload.get('failed_logins_ip_5m', payload.get('fail_count_5m', 0)))
    failed_acc = float(payload.get('failed_logins_account_5m', payload.get('fail_count_user_5m', 0)))
    total_req = float(payload.get('total_requests_ip_5m', payload.get('total_requests_5m', max(failed_ip, 1.0))))
    distinct_acc = float(payload.get('distinct_accounts_ip_5m', payload.get('distinct_accounts', 1.0)))
    
    # 2. Failure ratio calculation with smoothing
    if 'failure_ratio_ip_5m' in payload:
        failure_ratio = float(payload['failure_ratio_ip_5m'])
    else:
        failure_ratio = failed_ip / max(total_req, 1.0)
    failure_ratio = min(1.0, max(0.0, failure_ratio))
    
    # 3. Cyclic Time of Day Features
    timestamp_str = payload.get('timestamp')
    hour = 12.0
    if timestamp_str:
        try:
            import datetime
            if isinstance(timestamp_str, (int, float)):
                dt = datetime.datetime.fromtimestamp(timestamp_str / 1000.0, tz=datetime.timezone.utc)
            else:
                # ISO format string
                clean_ts = str(timestamp_str).replace('Z', '+00:00')
                dt = datetime.datetime.fromisoformat(clean_ts)
            hour = dt.hour + (dt.minute / 60.0)
        except Exception:
            hour = 12.0
            
    time_sin = math.sin(2.0 * math.pi * hour / 24.0)
    time_cos = math.cos(2.0 * math.pi * hour / 24.0)
    
    feature_dict = {
        'failed_logins_ip_5m': failed_ip,
        'failed_logins_account_5m': failed_acc,
        'total_requests_ip_5m': total_req,
        'distinct_accounts_ip_5m': distinct_acc,
        'failure_ratio_ip_5m': round(failure_ratio, 4),
        'time_hour_sin': round(time_sin, 4),
        'time_hour_cos': round(time_cos, 4),
    }
    
    vector = np.array([[
        failed_ip,
        failed_acc,
        total_req,
        distinct_acc,
        failure_ratio,
        time_sin,
        time_cos
    ]])
    
    return vector, feature_dict


def compute_feature_contributions(feature_dict, is_anomaly, anomaly_score):
    """
    Generate human-readable explainability factor summaries.
    Identifies which specific behavioural indicators deviated from baseline.
    """
    contributions = []
    
    failed_ip = feature_dict.get('failed_logins_ip_5m', 0)
    failed_acc = feature_dict.get('failed_logins_account_5m', 0)
    distinct_acc = feature_dict.get('distinct_accounts_ip_5m', 1)
    ratio = feature_dict.get('failure_ratio_ip_5m', 0)
    total_req = feature_dict.get('total_requests_ip_5m', 1)
    
    if failed_ip >= 5:
        contributions.append({
            'factor': 'High Failed Login Velocity (Source IP)',
            'value': f"{int(failed_ip)} failures in 5m",
            'impact': 'CRITICAL' if failed_ip >= 10 else 'HIGH',
            'weight': 0.92 if failed_ip >= 10 else 0.84,
            'description': f"Source IP generated {int(failed_ip)} authentication failures in a rolling 5-minute window (baseline expectation: < 2)."
        })
    elif failed_ip >= 3:
        contributions.append({
            'factor': 'Elevated Failed Logins (Source IP)',
            'value': f"{int(failed_ip)} failures in 5m",
            'impact': 'MEDIUM',
            'weight': 0.65,
            'description': f"Source IP generated {int(failed_ip)} failures in 5 minutes."
        })
        
    if failed_acc >= 5:
        contributions.append({
            'factor': 'Account Brute Force Target',
            'value': f"{int(failed_acc)} failures on account",
            'impact': 'HIGH',
            'weight': 0.88,
            'description': f"Account targeted with {int(failed_acc)} repeated login failures in 5 minutes."
        })
        
    if distinct_acc >= 3:
        contributions.append({
            'factor': 'Multi-Account Credential Spraying Pattern',
            'value': f"{int(distinct_acc)} distinct accounts targeted",
            'impact': 'HIGH',
            'weight': 0.86,
            'description': f"Single source IP attempted authentication across {int(distinct_acc)} different user accounts."
        })
    elif distinct_acc == 2 and failed_ip >= 3:
        contributions.append({
            'factor': 'Multiple Account Targeting',
            'value': "2 distinct accounts",
            'impact': 'MEDIUM',
            'weight': 0.58,
            'description': "Source IP targeted 2 different accounts during failed attempts."
        })
        
    if ratio >= 0.75 and total_req >= 4:
        contributions.append({
            'factor': 'Abnormal Failure Ratio',
            'value': f"{int(ratio * 100)}% failure rate",
            'impact': 'HIGH' if ratio >= 0.9 else 'MEDIUM',
            'weight': 0.78,
            'description': f"{int(ratio * 100)}% of total requests from this IP resulted in authentication failures."
        })
        
    if total_req >= 20:
        contributions.append({
            'factor': 'High Request Velocity Burst',
            'value': f"{int(total_req)} requests in 5m",
            'impact': 'MEDIUM',
            'weight': 0.62,
            'description': f"Unusual burst frequency of {int(total_req)} requests from source IP."
        })
        
    if not contributions and not is_anomaly:
        contributions.append({
            'factor': 'Baseline Normal Activity',
            'value': 'Within normal bounds',
            'impact': 'LOW',
            'weight': 0.10,
            'description': 'Authentication request frequency and failure rates conform to standard baseline patterns.'
        })
        
    return contributions


def run_inference(payload):
    """
    Execute Isolation Forest inference on an input payload.
    """
    start_time = time.time()
    
    # 1. Preprocess features
    X_vector, feature_dict = extract_features(payload)
    
    # 2. Load trained model
    model = get_trained_model()
    
    # 3. Model predictions
    # raw decision_function: < 0 is anomaly, > 0 is normal
    raw_decision = float(model.decision_function(X_vector)[0])
    raw_pred = int(model.predict(X_vector)[0])  # -1 for anomaly, 1 for normal
    
    # 4. Normalized Anomaly Score: [0.0, 1.0]
    # Decision function typically spans [-0.35, +0.25] for scikit-learn IsolationForest
    # We calibrate a smooth sigmoid mapping: score = 1 / (1 + exp(12 * raw_decision))
    anomaly_score = 1.0 / (1.0 + math.exp(12.0 * raw_decision))
    anomaly_score = max(0.0, min(1.0, anomaly_score))
    
    is_anomaly = (raw_pred == -1) or (anomaly_score >= 0.65)
    decision = "ANOMALOUS" if is_anomaly else "NORMAL"
    
    # 5. Explainability factors
    contributions = compute_feature_contributions(feature_dict, is_anomaly, anomaly_score)
    
    inference_time_ms = round((time.time() - start_time) * 1000, 2)
    
    return {
        'success': True,
        'model_name': MODEL_VERSION,
        'decision': decision,
        'is_anomaly': is_anomaly,
        'anomaly_score': round(anomaly_score, 4),
        'raw_decision_score': round(raw_decision, 4),
        'feature_summary': feature_dict,
        'feature_contributions': contributions,
        'inference_time_ms': inference_time_ms,
        'timestamp': payload.get('timestamp') or time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    }


def main():
    """
    CLI Entrypoint for Node.js IPC execution.
    Reads input JSON from stdin or argument, prints output JSON to stdout.
    """
    try:
        input_data = ""
        if len(sys.argv) > 1 and sys.argv[1].strip().startswith('{'):
            input_data = sys.argv[1]
        elif not sys.stdin.isatty():
            input_data = sys.stdin.read()
            
        if not input_data.strip():
            # Diagnostic test run if executed directly without args
            sample_payload = {
                'failed_logins_ip_5m': 6,
                'failed_logins_account_5m': 6,
                'total_requests_ip_5m': 8,
                'distinct_accounts_ip_5m': 1,
                'failure_ratio_ip_5m': 0.75,
                'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            }
            result = run_inference(sample_payload)
            print(json.dumps(result, indent=2))
            return
            
        payload = json.loads(input_data)
        result = run_inference(payload)
        print(json.dumps(result))
    except Exception as err:
        error_output = {
            'success': False,
            'error': str(err),
            'model_name': MODEL_VERSION,
            'decision': 'NORMAL',
            'is_anomaly': False,
            'anomaly_score': 0.1,
            'feature_summary': {},
            'feature_contributions': [],
        }
        print(json.dumps(error_output))
        sys.exit(1)


if __name__ == '__main__':
    main()
