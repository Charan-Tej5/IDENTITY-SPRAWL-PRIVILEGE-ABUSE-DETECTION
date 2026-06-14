import os
import json
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from src import config

def run(users=None, events=None):
    print("Executing Phase 3: Detection Engine...")
    
    # Load intermediate parquets if not provided
    if users is None:
        users = pd.read_parquet(config.FEATURES_PARQUET)
    if events is None:
        events = pd.read_parquet(config.EVENTS_CLEAN_PARQUET)
        
    # 1. Load role baselines
    with open(config.ROLE_BASELINES_JSON, 'r') as f:
        role_baselines = json.load(f)
        
    # ------------------ Sub-detector 1: Rule Engine ------------------
    fired_rules_all = []
    rule_scores = []
    
    for idx, row in users.iterrows():
        fired = []
        score = 0
        
        uid = row['user_id']
        username = row['username']
        priv_level = row['privilege_level']
        days_inactive = row['days_inactive_computed']
        sys_count = row['system_count']
        is_contractor = row['is_contractor']
        has_priv_roles = row['has_privileged_roles']
        cross_dept = row['cross_dept_access_flag']
        off_hours_ratio = row['off_hours_ratio']
        failed_count = row['failed_login_count']
        is_active = row['is_active']
        last_login_is_null = row['last_login_is_null']
        
        # Look up role baseline
        title = row['job_title']
        dept = row['department']
        role_key = f"{title}|{dept}"
        baseline = role_baselines.get(role_key, role_baselines.get("GLOBAL"))
        
        # Rule 1: Stale Privileged Account
        if days_inactive > config.STALE_DAYS_STANDARD and priv_level in ['admin', 'power-user']:
            fired.append({
                "id": "STALE_PRIVILEGED_ACCOUNT",
                "details": f"Privileged {priv_level} account inactive for {days_inactive} days",
                "severity": "HIGH",
                "score": 40,
                "recommendation": "Disable account or perform immediate access review with manager"
            })
            score += 40
            
        # Rule 2: Stale Contractor
        if is_contractor and days_inactive > config.STALE_DAYS_CONTRACTOR:
            fired.append({
                "id": "STALE_CONTRACTOR",
                "details": f"Contractor account inactive for {days_inactive} days (policy limit: {config.STALE_DAYS_CONTRACTOR}d)",
                "severity": "HIGH",
                "score": 35,
                "recommendation": "De-provision or suspend contractor credentials"
            })
            score += 35
            
        # Rule 3: Orphaned Account
        # If is_active is false, or if employee is active but last login is null yet they have systems access
        # Wait, since is_active in dataset is string 'true', check string or boolean
        is_active_bool = str(is_active).lower() == 'true'
        if (not is_active_bool or last_login_is_null) and sys_count > 0:
            fired.append({
                "id": "ORPHANED_ACCOUNT",
                "details": f"Account is inactive/unlogged but holds access to {sys_count} systems",
                "severity": "HIGH",
                "score": 35,
                "recommendation": "Revoke systems access and delete orphaned identity"
            })
            score += 35
            
        # Rule 4: Over Privileged (vs Role Baseline)
        median_sys = baseline.get("system_count_median", 2.0)
        std_sys = baseline.get("system_count_std", 1.0)
        # Avoid division by zero/nan or tiny std
        cutoff = median_sys + 2 * (std_sys if (std_sys and not np.isnan(std_sys)) else 1.0)
        if sys_count > cutoff:
            fired.append({
                "id": "OVER_PRIVILEGED",
                "details": f"User has access to {sys_count} systems (median for role is {median_sys:.1f})",
                "severity": "MEDIUM",
                "score": 25,
                "recommendation": "Revoke unused systems and implement least privilege access"
            })
            score += 25
            
        # Rule 5: Privileged Role No Activity
        if has_priv_roles and days_inactive > 14:
            fired.append({
                "id": "PRIVILEGED_ROLE_NO_ACTIVITY",
                "details": f"Privileged role holder has not logged in for {days_inactive} days",
                "severity": "HIGH",
                "score": 30,
                "recommendation": "Audit necessity of administrator privileges for inactive user"
            })
            score += 30
            
        # Rule 6: Cross Department Access
        if cross_dept:
            fired.append({
                "id": "CROSS_DEPT_ACCESS",
                "details": f"Accessed resource outside typical department profile",
                "severity": "MEDIUM",
                "score": 20,
                "recommendation": "Investigate if department role duties changed or access is unauthorized"
            })
            score += 20
            
        # Rule 7: After Hours Pattern
        if off_hours_ratio > 0.3:
            fired.append({
                "id": "AFTER_HOURS_PATTERN",
                "details": f"{off_hours_ratio:.1%} of events occurred outside normal business hours",
                "severity": "MEDIUM",
                "score": 15,
                "recommendation": "Review after-hours activity logs to verify legitimacy"
            })
            score += 15
            
        # Rule 8: High Failure Rate
        if failed_count > 5:
            fired.append({
                "id": "HIGH_FAILURE_RATE",
                "details": f"Detected {failed_count} failed login attempts in evaluation period",
                "severity": "MEDIUM",
                "score": 20,
                "recommendation": "Investigate potential credential stuffing or lock account"
            })
            score += 20
            
        # Rule 9: Separation of Duties (SoD) Violation
        if row.get('has_sod_violation', False):
            viols = ", ".join(row['sod_violations'])
            fired.append({
                "id": "SOD_VIOLATION",
                "details": f"Segregation of duties violations detected: {viols}",
                "severity": "HIGH",
                "score": 25,
                "recommendation": "Audit conflicting accesses and separate approval/execution privileges"
            })
            score += 25
            
        fired_rules_all.append(fired)
        rule_scores.append(min(score, config.MAX_RULE_SCORE))
        
    users['fired_rules'] = fired_rules_all
    users['rule_score'] = rule_scores
    
    # ------------------ Sub-detector 2: Isolation Forest ------------------
    # Train Isolation Forest per privilege level group
    features_cols = ['days_inactive_computed', 'privilege_score', 'system_count', 
                     'off_hours_ratio', 'sensitive_resource_count', 'failed_login_count']
                     
    users['if_score'] = 0.0
    
    # Train a global model first as fallback
    global_clf = IsolationForest(contamination=config.IForest_USER_CONTAMINATION, random_state=42)
    X_global = users[features_cols].fillna(0)
    global_clf.fit(X_global)
    global_decision = global_clf.decision_function(X_global)
    
    # Normalize global decision scores to [0, 30] range where lower decision = higher anomaly score
    min_dec, max_dec = global_decision.min(), global_decision.max()
    if max_dec > min_dec:
        global_normalized = (max_dec - global_decision) / (max_dec - min_dec) * config.MAX_IF_SCORE
    else:
        global_normalized = np.zeros_like(global_decision)
        
    users['if_score'] = global_normalized
    
    # Train group models
    for level, group in users.groupby('privilege_level'):
        if len(group) >= 5:
            clf = IsolationForest(contamination=config.IForest_USER_CONTAMINATION, random_state=42, n_estimators=100)
            X_group = group[features_cols].fillna(0)
            clf.fit(X_group)
            scores = clf.decision_function(X_group)
            
            # Normalize to [0, 30]
            g_min, g_max = scores.min(), scores.max()
            if g_max > g_min:
                group_normalized = (g_max - scores) / (g_max - g_min) * config.MAX_IF_SCORE
            else:
                group_normalized = np.zeros_like(scores)
                
            users.loc[group.index, 'if_score'] = group_normalized
            
    # ------------------ Sub-detector 3: Graph centrality ------------------
    max_centrality = users['graph_centrality'].max()
    if max_centrality > 0:
        users['graph_score'] = (users['graph_centrality'] / max_centrality) * config.MAX_GRAPH_SCORE
    else:
        users['graph_score'] = 0.0
        
    # ------------------ Score Fusion ------------------
    users['raw_risk_score'] = users['rule_score'] + users['if_score'] + users['graph_score']
    users['raw_risk_score'] = users['raw_risk_score'].apply(lambda x: min(x, 100))
    
    # Save scored users
    users.to_parquet(config.USERS_SCORED_PARQUET)
    
    # Save events scored with basic metadata
    events.to_parquet(config.EVENTS_SCORED_PARQUET)
    
    print(f"Scoring complete. Output saved to:")
    print(f" - {config.USERS_SCORED_PARQUET}")
    print(f" - {config.EVENTS_SCORED_PARQUET}")
    
    return users, events

if __name__ == '__main__':
    run()
