import os
import json
import pickle
import pandas as pd
import numpy as np
import networkx as nx
from src import config

def run(users=None, events=None):
    print("Executing Phase 2: Feature Engineering...")
    
    # Load intermediate parquets if not provided
    if users is None:
        users = pd.read_parquet(config.USERS_CLEAN_PARQUET)
    if events is None:
        events = pd.read_parquet(config.EVENTS_CLEAN_PARQUET)
        
    # Align datetime types
    events['timestamp_dt'] = pd.to_datetime(events['timestamp_dt'])
    users['last_login_dt'] = pd.to_datetime(users['last_login_dt'])
    users['hire_date_dt'] = pd.to_datetime(users['hire_date_dt'])
    if 'role_change_date' in users.columns:
        users['role_change_date'] = pd.to_datetime(users['role_change_date'])
        
    # Find reference evaluation date (max event timestamp)
    ref_date = events['timestamp_dt'].max()
    if pd.isna(ref_date):
        ref_date = pd.to_datetime('2026-04-20 12:00:00', utc=True)
    else:
        ref_date = pd.to_datetime(ref_date, utc=True)
        
    print(f"Reference Evaluation Date set to: {ref_date}")
    
    # ------------------ 1. Compute Per-User Features ------------------
    
    # Compute days_inactive re-checked from last_login_dt
    users['days_inactive_computed'] = (ref_date - users['last_login_dt']).dt.days
    # Fill NaN or negative with 0, or if last_login was imputed to 1970-01-01, it will be very large.
    users['days_inactive_computed'] = users['days_inactive_computed'].apply(lambda x: max(0, x) if pd.notna(x) else 0)
    
    # Compute privilege_score & system_count
    def compute_privilege_score(systems_list):
        score = 0
        for sys in systems_list:
            weight = config.SYSTEM_SENSITIVITY_WEIGHTS.get(sys, config.DEFAULT_SYSTEM_WEIGHT)
            score += weight
        return score
        
    users['privilege_score'] = users['systems_access_list'].apply(compute_privilege_score)
    users['system_count'] = users['systems_access_list'].apply(len)
    
    # Check if user has privileged roles
    users['has_privileged_roles'] = users['privilege_level'].isin(['admin', 'power-user'])
    
    # Role changed recently
    def is_role_changed_recently(date_val):
        if pd.isna(date_val):
            return False
        diff = (ref_date - date_val).days
        return 0 <= diff <= config.ROLE_CHANGE_GRACE_DAYS

    users['role_changed_recently'] = users['role_change_date'].apply(is_role_changed_recently)
    
    # Is contractor
    users['is_contractor'] = users['account_type'] == 'contractor'
    
    # User event metrics
    # Group events by user
    user_event_groups = events.groupby('user_id')
    
    # Total event counts
    event_counts = user_event_groups.size().to_dict()
    users['total_event_count'] = users['user_id'].map(event_counts).fillna(0).astype(int)
    
    # Off hours count and ratio
    off_hours_events = events[events['time_classification'].isin(['night', 'weekend', 'unusual_hours'])]
    off_hours_counts = off_hours_events.groupby('user_id').size().to_dict()
    users['off_hours_event_count'] = users['user_id'].map(off_hours_counts).fillna(0).astype(int)
    users['off_hours_ratio'] = users.apply(
        lambda r: r['off_hours_event_count'] / r['total_event_count'] if r['total_event_count'] > 0 else 0.0,
        axis=1
    )
    
    # Sensitive resource count (high sensitivity)
    sensitive_events = events[events['resource_sensitivity'] == 'high']
    sensitive_counts = sensitive_events.groupby('user_id').size().to_dict()
    users['sensitive_resource_count'] = users['user_id'].map(sensitive_counts).fillna(0).astype(int)
    
    # Failed logins
    failed_logins = events[(events['action'] == 'login') & (events['status'] == 'failure')]
    failed_login_counts = failed_logins.groupby('user_id').size().to_dict()
    users['failed_login_count'] = users['user_id'].map(failed_login_counts).fillna(0).astype(int)
    
    # ------------------ 2. Cross-Department Access Flag ------------------
    # Dynamically determine expected resources per department
    # Merge events with users to get department
    events_with_dept = events.merge(users[['user_id', 'department']], on='user_id', how='left')
    
    # Count resource access per department
    dept_resource_access = events_with_dept.groupby(['department', 'resource']).size().unstack(fill_value=0)
    
    # For each department, resource is typical if it is accessed by at least 1 user in that department,
    # or let's say it makes up at least 5% of department accesses
    dept_typical_resources = {}
    for dept in dept_resource_access.index:
        row = dept_resource_access.loc[dept]
        total_dept_events = row.sum()
        if total_dept_events > 0:
            # typical resources are those that are accessed at least 5% of the time, or at least 1 access for tiny depts
            typical = row[row / total_dept_events >= 0.05].index.tolist()
            if not typical: # fallback if none meet threshold
                typical = row[row > 0].index.tolist()
            dept_typical_resources[dept] = typical
        else:
            dept_typical_resources[dept] = []
            
    print(f"Typical resources per department dynamically calculated:")
    for d, r in dept_typical_resources.items():
        print(f" - {d}: {r}")
        
    def check_cross_dept(row):
        user_id = row['user_id']
        dept = row['department']
        user_events = events[events['user_id'] == user_id]
        if len(user_events) == 0:
            return False
            
        typical_resources = dept_typical_resources.get(dept, [])
        for res in user_events['resource'].unique():
            if res not in typical_resources:
                return True
        return False
        
    users['cross_dept_access_flag'] = users.apply(check_cross_dept, axis=1)
    
    # ------------------ 3. Bulk Access Flag ------------------
    # Check if user has > 10 distinct resources accessed on a single day
    events['date_only'] = events['timestamp_dt'].dt.date
    user_daily_resources = events.groupby(['user_id', 'date_only'])['resource'].nunique().reset_index()
    bulk_users = user_daily_resources[user_daily_resources['resource'] > config.BULK_ACCESS_DAILY_LIMIT]['user_id'].unique()
    users['bulk_access_flag'] = users['user_id'].isin(bulk_users)
    
    # ------------------ 4. Role Baselines ------------------
    # Group by job_title + department
    role_groups = users.groupby(['job_title', 'department'])
    role_baselines = {}
    
    # Compute global baselines for fallback
    global_baseline = {
        "system_count_median": float(users['system_count'].median()),
        "system_count_std": float(users['system_count'].std()) if len(users) > 1 else 0.0,
        "days_inactive_median": float(users['days_inactive_computed'].median()),
        "days_inactive_std": float(users['days_inactive_computed'].std()) if len(users) > 1 else 0.0,
        "off_hours_ratio_median": float(users['off_hours_ratio'].median()),
        "off_hours_ratio_std": float(users['off_hours_ratio'].std()) if len(users) > 1 else 0.0,
    }
    
    # Compute department baselines for intermediate fallback
    dept_groups = users.groupby('department')
    dept_baselines = {}
    for dept, group in dept_groups:
        dept_baselines[dept] = {
            "system_count_median": float(group['system_count'].median()),
            "system_count_std": float(group['system_count'].std()) if len(group) > 1 else 0.0,
            "days_inactive_median": float(group['days_inactive_computed'].median()),
            "days_inactive_std": float(group['days_inactive_computed'].std()) if len(group) > 1 else 0.0,
            "off_hours_ratio_median": float(group['off_hours_ratio'].median()),
            "off_hours_ratio_std": float(group['off_hours_ratio'].std()) if len(group) > 1 else 0.0,
        }
        
    for (title, dept), group in role_groups:
        key = f"{title}|{dept}"
        if len(group) >= 3:
            role_baselines[key] = {
                "system_count_median": float(group['system_count'].median()),
                "system_count_std": float(group['system_count'].std()) if len(group) > 1 else 0.0,
                "days_inactive_median": float(group['days_inactive_computed'].median()),
                "days_inactive_std": float(group['days_inactive_computed'].std()) if len(group) > 1 else 0.0,
                "off_hours_ratio_median": float(group['off_hours_ratio'].median()),
                "off_hours_ratio_std": float(group['off_hours_ratio'].std()) if len(group) > 1 else 0.0,
            }
        else:
            # Fallback to department level, then global level
            dept_base = dept_baselines.get(dept, global_baseline)
            role_baselines[key] = dept_base
            
    # Add global fallback record
    role_baselines["GLOBAL"] = global_baseline
    
    with open(config.ROLE_BASELINES_JSON, 'w') as f:
        json.dump(role_baselines, f, indent=2)
        
    # ------------------ 5. Privilege Graph (NetworkX) ------------------
    G = nx.DiGraph()
    for _, u in users.iterrows():
        G.add_node(f"user:{u.user_id}", type='user', dept=u.department, username=u.username, job_title=u.job_title)
        for sys in u.systems_access_list:
            G.add_node(f"system:{sys}", type='system')
            G.add_edge(f"user:{u.user_id}", f"system:{sys}")
            
    # Compute betweenness centrality for users
    centrality = nx.betweenness_centrality(G)
    users['graph_centrality'] = users['user_id'].apply(lambda uid: centrality.get(f"user:{uid}", 0.0))
    
    # Compute Segregation of Duties (SoD) violations
    # Define conflict pairs:
    # 1. Access to database (PROD_DB) AND access to logs (SIEM)
    # 2. Access to admin tools (ADMIN_SYS / Okta) AND access to databases/systems
    def check_sod_violations(systems):
        violations = []
        if 'PROD_DB' in systems and 'SIEM' in systems:
            violations.append("PROD_DB_AND_SIEM_ACCESS")
        if 'AWS_IAM' in systems and 'SIEM' in systems:
            violations.append("AWS_IAM_AND_SIEM_ACCESS")
        if 'Azure_AD' in systems and 'SIEM' in systems:
            violations.append("Azure_AD_AND_SIEM_ACCESS")
        if 'Okta' in systems and 'ADMIN_SYS' in systems:
            violations.append("Okta_AND_ADMIN_SYS_ACCESS")
        return violations
        
    users['sod_violations'] = users['systems_access_list'].apply(check_sod_violations)
    users['has_sod_violation'] = users['sod_violations'].apply(lambda v: len(v) > 0)
    
    # Save privilege graph
    with open(config.PRIVILEGE_GRAPH_GPICKLE, 'wb') as f:
        pickle.dump(G, f)
        
    # Save final features dataframe
    users.to_parquet(config.FEATURES_PARQUET)
    
    print(f"Features extraction complete. Saved to:")
    print(f" - {config.FEATURES_PARQUET}")
    print(f" - {config.ROLE_BASELINES_JSON}")
    print(f" - {config.PRIVILEGE_GRAPH_GPICKLE}")
    
    return users, events

if __name__ == '__main__':
    run()
