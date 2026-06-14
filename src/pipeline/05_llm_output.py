import os
import json
import asyncio
from dotenv import load_dotenv
from src import config

# Load .env file
load_dotenv()

# Helper to generate template fallback report when LLM is not available
def get_template_report(user_row):
    fired = user_row['fired_rules']
    context = user_row['context_notes']
    
    findings = []
    
    # Add fired rules as findings
    for r in fired:
        findings.append({
            "finding": r['id'],
            "details": r['details'],
            "severity": r['severity'],
            "recommendation": r['recommendation']
        })
        
    # Add context notes as informational findings
    for c in context:
        findings.append({
            "finding": c['finding'],
            "details": c['details'],
            "severity": c['severity'],
            "recommendation": c['recommendation']
        })
        
    # If no findings, add standard low-risk finding
    if not findings:
        findings.append({
            "finding": "NO_RISK_DETECTED",
            "details": "No outstanding access anomalies or stale identity patterns detected",
            "severity": "LOW",
            "recommendation": "Maintain standard security posture"
        })
        
    # Compute suggested actions based on findings
    actions = []
    has_critical_stale = False
    has_over_privileged = False
    
    for f in findings:
        fid = f['finding']
        if "STALE" in fid or "ORPHANED" in fid:
            has_critical_stale = True
        if "OVER_PRIVILEGED" in fid or "CROSS" in fid or "SOD" in fid:
            has_over_privileged = True
            
    if has_critical_stale:
        actions.extend([
            "Contact HR to confirm employment/contract status",
            "If employee is inactive or terminated, revoke all systems access immediately",
            "Disable Okta and Active Directory credentials pending review"
        ])
    if has_over_privileged:
        actions.extend([
            "Audit role-based permissions against job description requirements",
            "Remove unnecessary systems from access scope",
            "Implement Just-in-Time (JIT) access for administrative tools"
        ])
    if user_row['failed_login_count'] > 5:
        actions.extend([
            "Reset credentials and enforce Multi-Factor Authentication (MFA)",
            "Review source IP logs for credential stuffing patterns"
        ])
        
    if not actions:
        actions.append("No immediate action required; maintain standard monitoring")
        
    # Escalation path
    level = user_row['risk_level']
    if level == 'CRITICAL':
        escalation = "Immediate Security Incident Response Team (SIRT) escalation and temporary account lock"
    elif level == 'HIGH':
        escalation = "Security manager review required within 24 hours"
    elif level == 'MEDIUM':
        escalation = "Helpdesk access control audit queue (Standard SLA: 3 days)"
    else:
        escalation = "Standard automated quarterly review"
        
    score = int(user_row['adjusted_risk_score'])
    confidence = round(0.85 + 0.14 * (score / 100.0), 2)
    confidence = min(0.99, max(0.60, confidence))
    
    return {
        "user_id": user_row['user_id'],
        "username": user_row['username'],
        "risk_level": level,
        "risk_score": score,
        "findings": findings,
        "confidence": confidence,
        "suggested_actions": actions,
        "next_escalation": escalation
    }

async def call_claude_for_user(client, user_row, role_baseline):
    # Standard security analysis system prompt
    system_prompt = (
        "You are an enterprise security analyst. Given flagged user account risk metrics, "
        "your job is to generate a structured, human-readable risk report JSON. Rules:\n"
        "- Use specific numbers and values from the input data (do not make up or use generic placeholders)\n"
        "- Acknowledge context exceptions as INFORMATIONAL findings; do not suppress them\n"
        "- Every recommendation must be a concrete, executable action\n"
        "- Return ONLY the raw JSON matching the requested schema. No markdown backticks, no preamble."
    )
    
    prompt = f"""
Input Data:
User Info:
- User ID: {user_row['user_id']}
- Username: {user_row['username']}
- Email: {user_row['email']}
- Department: {user_row['department']}
- Job Title: {user_row['job_title']}
- Account Type: {user_row['account_type']}
- Days Inactive: {user_row['days_inactive_computed']}
- Privilege Level: {user_row['privilege_level']}
- System Access Count: {user_row['system_count']}
- Systems: {user_row['systems_access_list']}
- Failed Logins: {user_row['failed_login_count']}

Fired Detection Rules:
{json.dumps(user_row['fired_rules'], default=str)}

Context Notes:
{json.dumps(user_row['context_notes'], default=str)}

Role Baseline for {user_row['job_title']}:
{json.dumps(role_baseline, default=str)}

Output JSON Schema:
{{
  "user_id": "string",
  "username": "string",
  "risk_level": "CRITICAL|HIGH|MEDIUM|LOW",
  "risk_score": int,
  "findings": [
    {{
      "finding": "string",
      "details": "string",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL",
      "recommendation": "string"
    }}
  ],
  "confidence": float,
  "suggested_actions": [
    "string"
  ],
  "next_escalation": "string"
}}
"""
    try:
        response = await client.messages.create(
            model="claude-3-5-sonnet-20241022",
            max_tokens=1500,
            system=system_prompt,
            messages=[{"role": "user", "content": prompt}]
        )
        content = response.content[0].text.strip()
        # Clean any accidental markdown wrap
        if content.startswith("```json"):
            content = content[7:]
        if content.endswith("```"):
            content = content[:-3]
        content = content.strip()
        return json.loads(content)
    except Exception as e:
        print(f"Error calling Claude API for {user_row['user_id']}: {e}. Falling back to template.")
        return get_template_report(user_row)

async def generate_async_reports(flagged_users, role_baselines, api_key):
    import anthropic
    client = anthropic.AsyncAnthropic(api_key=api_key)
    
    tasks = []
    for user_row in flagged_users:
        title = user_row['job_title']
        dept = user_row['department']
        role_key = f"{title}|{dept}"
        baseline = role_baselines.get(role_key, role_baselines.get("GLOBAL", {}))
        
        tasks.append(call_claude_for_user(client, user_row, baseline))
        
    return await asyncio.gather(*tasks)

def run(users_df=None):
    print("Executing Phase 5: LLM Output Generator...")
    
    # Load intermediate scored users
    if users_df is None:
        users_df = pd.read_parquet(config.USERS_SCORED_PARQUET)
        
    # Load role baselines
    with open(config.ROLE_BASELINES_JSON, 'r') as f:
        role_baselines = json.load(f)
        
    # Check for Anthropic API Key
    api_key = os.getenv("ANTHROPIC_API_KEY")
    use_llm = bool(api_key and not api_key.startswith("your_key"))
    
    reports = []
    
    # Filter users: call LLM only for risk_score >= 40 (high/medium/critical)
    flagged_mask = users_df['adjusted_risk_score'] >= 40
    flagged_df = users_df[flagged_mask]
    low_risk_df = users_df[~flagged_mask]
    
    print(f"Total users: {len(users_df)} | Flagged (score >= 40): {len(flagged_df)} | Low risk: {len(low_risk_df)}")
    
    if use_llm and len(flagged_df) > 0:
        print(f"Calling Anthropic API concurrently for {len(flagged_df)} flagged users...")
        # Convert flagged users to records/dict
        flagged_records = flagged_df.to_dict('records')
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
        llm_reports = loop.run_until_complete(
            generate_async_reports(flagged_records, role_baselines, api_key)
        )
        reports.extend(llm_reports)
    else:
        if not use_llm:
            print("No valid ANTHROPIC_API_KEY found. Using fast rule-based template generator fallback...")
        else:
            print("No users flagged with score >= 40. Skipping LLM calls.")
            
        # Template generator fallback for all flagged users
        for idx, row in flagged_df.iterrows():
            reports.append(get_template_report(row))
            
    # Always generate template-based report for low risk users (saves API cost & time)
    for idx, row in low_risk_df.iterrows():
        reports.append(get_template_report(row))
        
    # Save individual reports
    for r in reports:
        uid = r['user_id']
        path = os.path.join(config.REPORTS_DIR, f"{uid}.json")
        with open(path, 'w') as f:
            json.dump(r, f, indent=2)
            
    print(f"Saved {len(reports)} individual JSON reports under {config.REPORTS_DIR}")
    
    return reports

if __name__ == '__main__':
    run()
