import os
import pandas as pd
import numpy as np
from src import config

def run(users=None):
    print("Executing Phase 4: Context Resolver...")
    
    # Load intermediate parquets if not provided
    if users is None:
        users = pd.read_parquet(config.USERS_SCORED_PARQUET)
        
    # Re-parse datetimes as backup
    users['hire_date_dt'] = pd.to_datetime(users['hire_date_dt'])
    if 'role_change_date' in users.columns:
        users['role_change_date'] = pd.to_datetime(users['role_change_date'])
        
    # Find reference evaluation date
    # Let's read from events to find max date, or default
    try:
        events = pd.read_parquet(config.EVENTS_CLEAN_PARQUET)
        ref_date = pd.to_datetime(events['timestamp_dt'].max(), utc=True)
    except Exception:
        ref_date = pd.to_datetime('2026-04-20 12:00:00', utc=True)
        
    if pd.isna(ref_date):
        ref_date = pd.to_datetime('2026-04-20 12:00:00', utc=True)
        
    adjusted_scores = []
    context_notes_all = []
    modified_rules_all = []
    
    for idx, row in users.iterrows():
        fired = list(row['fired_rules']) # copy rules list
        context_notes = []
        discount = 1.0
        
        uid = row['user_id']
        username = row['username']
        title = str(row['job_title']).lower()
        dept = str(row['department']).lower()
        account_type = row['account_type']
        days_inactive = row['days_inactive_computed']
        
        # 1. C-suite Check
        is_csuite = any(kw in title for kw in config.CSUITE_KEYWORDS) or dept == 'executive'
        if is_csuite:
            # Change severity of broad access rules to INFORMATIONAL
            for r in fired:
                if r['id'] in ['OVER_PRIVILEGED', 'CROSS_DEPT_ACCESS']:
                    r['severity'] = 'INFORMATIONAL'
                    r['recommendation'] = "Verify privilege scope with security oversight, typical for executive leadership"
            
            context_notes.append({
                "finding": "CSUITE_ROLE_EXCEPTION",
                "details": f"User is executive leadership ({row['job_title']}) — broad access patterns are expected",
                "severity": "INFORMATIONAL",
                "recommendation": "Confirm active employment status and verify administrative bounds periodically"
            })
            discount *= 0.7
            
        # 2. New Hire Check
        hired_diff = (ref_date - row['hire_date_dt']).days if pd.notnull(row['hire_date_dt']) else 999
        is_new_hire = 0 <= hired_diff <= config.NEW_HIRE_GRACE_DAYS
        if is_new_hire:
            # Suppress CROSS_DEPT_ACCESS and OVER_PRIVILEGED
            fired = [r for r in fired if r['id'] not in ['CROSS_DEPT_ACCESS', 'OVER_PRIVILEGED']]
            context_notes.append({
                "finding": "NEW_HIRE_GRACE_PERIOD",
                "details": f"User hired {hired_diff} days ago — access patterns and departments permissions are still normalizing",
                "severity": "INFORMATIONAL",
                "recommendation": "Re-evaluate privileges after standard 60-day onboarding period"
            })
            
        # 3. Contractor Rhythm Check
        if account_type == 'contractor':
            # Suppress standard stale admin rule if they are inactive for less than contractor threshold (90 days)
            if days_inactive < config.STALE_DAYS_CONTRACTOR:
                fired = [r for r in fired if r['id'] != 'STALE_PRIVILEGED_ACCOUNT']
            context_notes.append({
                "finding": "CONTRACTOR_RHYTHM_ADJUSTMENT",
                "details": f"Contractor account evaluated under contractor-specific inactivity limits ({config.STALE_DAYS_CONTRACTOR}d threshold)",
                "severity": "INFORMATIONAL",
                "recommendation": "Ensure contract end dates align with credential expiration policies"
            })
            
        # 4. Service Account Check
        if account_type == 'service':
            # Suppress inactivity rules
            fired = [r for r in fired if r['id'] not in ['STALE_PRIVILEGED_ACCOUNT', 'PRIVILEGED_ROLE_NO_ACTIVITY']]
            context_notes.append({
                "finding": "SERVICE_ACCOUNT_EXEMPTION",
                "details": "Automated service account — exempt from standard human inactivity and login-hours checks",
                "severity": "INFORMATIONAL",
                "recommendation": "Verify that API/service access matches the designated integration scope"
            })
            
        # 5. Recent Role Change Check
        role_chg_date = row.get('role_change_date', pd.NaT)
        role_chg_diff = (ref_date - role_chg_date).days if pd.notnull(role_chg_date) else 999
        has_recent_change = 0 <= role_chg_diff <= config.ROLE_CHANGE_GRACE_DAYS
        if has_recent_change:
            # Suppress CROSS_DEPT_ACCESS and OVER_PRIVILEGED
            fired = [r for r in fired if r['id'] not in ['CROSS_DEPT_ACCESS', 'OVER_PRIVILEGED']]
            context_notes.append({
                "finding": "RECENT_ROLE_CHANGE",
                "details": f"User changed roles {role_chg_diff} days ago — access scope is expected to drift during transition",
                "severity": "INFORMATIONAL",
                "recommendation": "Ensure old role credentials are systematically revoked within 30 days"
            })
            
        # 6. Seasonal Finance Spike Check
        is_finance = dept in ['finance', 'accounting']
        # Check if events occur near end of month (e.g. day 28-31)
        # We can check if the reference date is near end of month
        is_month_end = ref_date.day >= 27 or ref_date.day <= 3
        if is_finance and is_month_end:
            # Apply discount to after-hours pattern score by dividing by 2
            for r in fired:
                if r['id'] == 'AFTER_HOURS_PATTERN':
                    r['score'] = r['score'] // 2
                    r['details'] += " (Discounted 50% due to Finance month-end close cycle)"
            context_notes.append({
                "finding": "SEASONAL_FINANCE_CYCLE",
                "details": f"Finance/Accounting user active during month-end closing window — elevated off-hours logins expected",
                "severity": "INFORMATIONAL",
                "recommendation": "Mute normal off-hours alerts for finance teams during closing windows"
            })
            
        # Recalculate rule score based on adjusted/filtered rules
        new_rule_score = min(sum(r['score'] for r in fired), config.MAX_RULE_SCORE)
        
        # Recalculate final score
        raw_adjusted = new_rule_score + row['if_score'] + row['graph_score']
        final_adjusted = min(raw_adjusted * discount, 100)
        
        adjusted_scores.append(round(final_adjusted, 1))
        context_notes_all.append(context_notes)
        modified_rules_all.append(fired)
        
    users['adjusted_risk_score'] = adjusted_scores
    users['context_notes'] = context_notes_all
    users['fired_rules'] = modified_rules_all
    
    # Assign Risk Levels
    def get_risk_level(score):
        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        else:
            return "LOW"
            
    users['risk_level'] = users['adjusted_risk_score'].apply(get_risk_level)
    
    # Save resolved parquets
    users.to_parquet(config.USERS_SCORED_PARQUET)
    
    print(f"Context resolution complete. Saved to {config.USERS_SCORED_PARQUET}")
    print(f"Risk level counts:\n{users['risk_level'].value_counts().to_dict()}")
    
    return users

if __name__ == '__main__':
    run()
