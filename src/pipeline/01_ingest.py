import os
import pandas as pd
import numpy as np
from src import config

def run():
    print("Executing Phase 1: Data Ingestion & Cleaning...")
    
    # 1. Ingest datasets
    if not os.path.exists(config.RAW_USERS_CSV):
        raise FileNotFoundError(f"Users file not found: {config.RAW_USERS_CSV}")
    if not os.path.exists(config.RAW_EVENTS_CSV):
        raise FileNotFoundError(f"Events file not found: {config.RAW_EVENTS_CSV}")
        
    users = pd.read_csv(config.RAW_USERS_CSV)
    events = pd.read_csv(config.RAW_EVENTS_CSV)
    
    # 2. Parse systems_access
    if 'systems_access' in users.columns:
        users['systems_access_list'] = users['systems_access'].fillna("").apply(
            lambda x: [s.strip() for s in x.split('|') if s.strip()] if x else []
        )
    else:
        users['systems_access_list'] = [[] for _ in range(len(users))]
        
    # 3. Handle missing privileged_roles column gracefully
    if 'privileged_roles' in users.columns:
        users['privileged_roles_list'] = users['privileged_roles'].fillna("").apply(
            lambda x: [r.strip() for r in x.split('|') if r.strip()] if x else []
        )
    else:
        users['privileged_roles_list'] = [[] for _ in range(len(users))]

    # 4. Handle role_change_date if missing (nullable in general)
    if 'role_change_date' not in users.columns:
        users['role_change_date'] = pd.NaT
    else:
        users['role_change_date'] = pd.to_datetime(users['role_change_date'], errors='coerce', utc=True)
        
    # 5. Convert timestamps to UTC
    if 'last_login' in users.columns:
        users['last_login_dt'] = pd.to_datetime(users['last_login'], errors='coerce', utc=True)
    else:
        users['last_login_dt'] = pd.NaT
        
    if 'timestamp' in events.columns:
        events['timestamp_dt'] = pd.to_datetime(events['timestamp'], errors='coerce', utc=True)
    else:
        events['timestamp_dt'] = pd.NaT
        
    if 'hire_date' in users.columns:
        users['hire_date_dt'] = pd.to_datetime(users['hire_date'], errors='coerce', utc=True)
    elif 'hired_date' in users.columns:
        users['hire_date_dt'] = pd.to_datetime(users['hired_date'], errors='coerce', utc=True)
    else:
        users['hire_date_dt'] = pd.NaT

    # 6. Impute last_login nulls with sentinel 1970-01-01 and set flag
    users['last_login_is_null'] = users['last_login_dt'].isna()
    users['last_login_dt'] = users['last_login_dt'].fillna(pd.to_datetime('1970-01-01', utc=True))
    
    # 7. Infer account_type
    def infer_account_type(row):
        email = str(row.get('email', '')).lower()
        title = str(row.get('job_title', '')).lower()
        priv = str(row.get('privilege_level', '')).lower()
        username = str(row.get('username', '')).lower()
        
        # Service account checks
        if 'service' in title or 'service' in email or 'service' in username or priv == 'service-account':
            return 'service'
        
        # Contractor checks
        if 'contractor' in title or 'contractor' in email or not email.endswith('@company.com'):
            return 'contractor'
            
        return 'employee'
        
    users['account_type'] = users.apply(infer_account_type, axis=1)
    
    # 8. Align anomaly_marker if not present in events (ground truth marker)
    if 'anomaly_marker' not in events.columns:
        events['anomaly_marker'] = ""
    else:
        events['anomaly_marker'] = events['anomaly_marker'].fillna("")
        
    # Ensure source_ip and time_classification are handled
    if 'source_ip' in events.columns:
        events['source_ip'] = events['source_ip'].fillna("")
    if 'time_classification' in events.columns:
        events['time_classification'] = events['time_classification'].fillna("business_hours")

    # 9. Save clean processed data to Parquet files
    users.to_parquet(config.USERS_CLEAN_PARQUET)
    events.to_parquet(config.EVENTS_CLEAN_PARQUET)
    
    print(f"Data ingestion complete. Saved to:")
    print(f" - {config.USERS_CLEAN_PARQUET} ({len(users)} users)")
    print(f" - {config.EVENTS_CLEAN_PARQUET} ({len(events)} events)")
    
    return users, events

if __name__ == '__main__':
    run()
