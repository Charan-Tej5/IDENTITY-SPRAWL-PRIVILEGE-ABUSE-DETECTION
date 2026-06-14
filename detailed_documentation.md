# Identity Sprawl & Privilege Abuse Detection — Detailed Documentation

## Project Overview

Large organizations often manage employee identities across multiple systems such as Active Directory, cloud platforms (AWS, GCP, Azure), databases, and internal applications (Salesforce, ServiceNow). Over time, users may accumulate unnecessary permissions, retain access after role changes, or leave behind inactive accounts.

This project identifies risky identity and access management issues by analyzing user accounts, access privileges, and audit logs. The system helps security teams detect stale accounts, orphaned accounts, excessive permissions, and unusual access patterns.

---

# Problem Statement

Organizations face several challenges:
* User identities are spread across multiple systems (identity sprawl).
* Employees may retain permissions they no longer need.
* Inactive accounts can remain enabled for long periods.
* Privileged accounts are difficult to monitor manually.
* Security teams receive large amounts of access data and need a way to prioritize risks.

The goal of this project is to automatically identify high-risk accounts, prioritize them, and recommend remediation actions.

---

# System Architecture

The system follows a 5-layer hybrid pipeline designed for high performance (completes under 5 seconds).


1.Raw CSV Input Data (identity_users, identity_events)
    
2.Layer 1: Data Cleaning & Validation (Normalise UTC, parse pipe-separated inputs)
    
3.Layer 2: Feature Engineering & Profiling (Role-group medians, department typical resources)
    
4.Layer 3: Risk Detection Engine (Rules + Isolation Forest ML + Graph Centrality)
    
5.Layer 4: Context Exception Resolver (C-suite, new hire, and transitions grace)
    
6.Layer 5: LLM Report Generation (Concurrent Async Claude API / template fallback)
    
Output Formats (combined output.json & Flask Web UI)

---

# Input Data

The system uses two primary datasets:

### User Dataset (`identity_users.csv`)
Contains information such as:
* `user_id` - Unique identifier (e.g., USR00000)
* `username` - Login name
* `email` - Email address
* `department` - Department (Finance, HR, Engineering, etc.)
* `job_title` - Title
* `privilege_level` - user, power-user, admin, service-account
* `systems_access` - Pipe-separated list of systems
* `last_login` - Datetime of last login
* `days_inactive` - Days since last login (pre-computed/revalidated)
* `is_active` - Boolean status
* `hire_date` - Onboarding date
* `role_change_date` - Last position transition (nullable)

### Audit/Event Dataset (`identity_events.csv`)
Contains:
* `timestamp` - Activity time
* `user_id` - User reference
* `username` - Name
* `action` - login, sql_query, admin_operation, etc.
* `resource` - System accessed (HRIS, PROD_DB, SIEM, etc.)
* `resource_sensitivity` - low, medium, high
* `status` - success, failure
* `source_ip` - Client IP
* `time_classification` - business_hours, night, weekend, unusual_hours

---

# Data Processing

## Data Cleaning

Before analysis, the system:
* Standardizes timestamps to UTC format.
* Handles missing values (imputes missing logins to Unix Epoch `1970-01-01` and marks `last_login_is_null = True`).
* Parses pipe-separated system entries into python lists.
* Normalizes account types into `contractor`, `service`, or `employee` categories based on naming, domains, and titles.

This ensures that later stages receive clean and reliable data.

---

# Feature Engineering

Several security-related indicators are generated for each user:
* **Days Inactive**: Derived from the evaluation run reference date (the maximum event timestamp).
* **Number of Accessible Systems**: Number of systems assigned to the identity.
* **Failed Login Count**: Accumulation of auth failure events in log.
* **Off-Hours Activity**: The ratio of user events occurring during weekends, unusual hours, or night shifts.
* **Sensitive Resource Access**: Event counts involving `high` sensitivity assets.
* **Cross-Department Access Flag**: Dynamic checks comparing resource access targets against typical department user targets.
* **Bulk Access Flag**: Checks if a user accessed $>10$ distinct resources in a single calendar day.

These features are later used by the detection engine.

---

# Risk Detection

The system combines multiple detection techniques.

## 1. Rule-Based Detection

Predefined security rules identify common IAM issues:
* **Stale Privileged Account** ($+40$ pts): Admin/power-user inactive $>30$ days.
* **Stale Contractor** ($+35$ pts): Contractor inactive $>90$ days.
* **Orphaned Account** ($+35$ pts): Account holds privileges but has no active owner or logged activity.
* **Over-Privileged Account** ($+25$ pts): Entitlements count exceeds the dynamic median calculated for similar roles $+ 2 \times \text{std}$.
* **Segregation of Duties (SoD) Violation** ($+25$ pts): User possesses conflicting permissions (e.g., having access to `PROD_DB` to edit data AND `SIEM` to monitor logs).
* **Cross-Department Access** ($+20$ pts): Accessing applications outside typical department baselines.

## 2. Behavioral Analysis (Isolation Forest ML)

The system compares user activity against normal patterns:
* Models are trained **per privilege group** (admin, power-user, etc.) to ensure baseline access scopes don't skew predictions.
* Predicts behavior outliers based on inactivity, privileges, off-hours ratio, sensitive resource counts, and auth failures, adding up to $30$ risk points.

## 3. Structural Graph Centrality

* Builds a bipartite directed NetworkX graph linking Users to Systems.
* Calculates **Betweenness Centrality** to find "super-spreader" accounts. Sizing nodes in the visualization by centrality represents the visual lateral movement **blast radius** and adds up to $20$ risk points.

---

# Risk Scoring & Context Resolution

Risk scores are fused ($Raw = Rules + ML + Graph$), then resolved through context exceptions before assigning risk levels:
* **C-Suite Multipliers**: CEO/CTO accounts get a `0.7x` discount and flags are downgraded to `INFORMATIONAL` severity.
* **Grace Periods**: Suppresses cross-dept and over-privilege alerts for new hires (first 60 days) and recent role changes (first 30 days) while access footprints normalize.
* **Seasonal Adjustments**: Halves after-hours alerts for Finance/Accounting teams during month-end closes.

The final score is clamped to 0–100.

### Risk Levels

| Score Range | Severity |
| ----------- | -------- |
| 80–100      | Critical |
| 60–79       | High     |
| 40–59       | Medium   |
| 0–39        | Low      |

---

# Remediation Recommendations

The system generates suggested actions for security teams:

### Stale Account
* Disable account in Active Directory/Okta immediately.
* Schedule a manager access review.

### Over-Privileged User
* Apply least-privilege principles.
* Revoke systems not accessed within 30 days.

### Segregation of Duties Violation
* Separate database administration and logging/monitoring roles.
* Audit actions taken on the conflicting platforms.

---

# Dashboard Features

The dashboard provides a visual, dark-themed incident response layout.

## Key Components

### Overview Metrics
Displays active cards containing:
* Total identities scored
* Critical, High, and Medium risks count
* Average directory-wide risk score

### Findings Directory
An interactive table showing usernames, departments, privilege levels, inactivity days, risk scores, and current analyst disposition status (`PENDING`, `CONFIRMED`, `FALSE_POSITIVE`).

### Interactive Detail Panel
Slides in from the right when an alert is clicked. Displays detailed score breakdowns, tag clouds of authorized systems, compliance violations, actionable playbooks, and a feedback logging form to immediately mute false alarms.

### Interactive Topology Graph
An HTML canvas running force-directed clustering showing User circles and System triangles, dynamically colored by risk level and sized by centrality.

---

# Output Format

Results are written to `output.json` with a structured findings list:

```json
{
  "findings": [
    {
      "user_id": "USR00125",
      "username": "kenneth.verma",
      "risk_level": "CRITICAL",
      "risk_score": 90,
      "findings": [
        {
          "finding": "STALE_PRIVILEGED_ACCOUNT",
          "details": "Privileged admin account inactive for 43 days",
          "severity": "HIGH",
          "recommendation": "Disable account or perform immediate access review with manager"
        }
      ],
      "confidence": 0.98,
      "suggested_actions": [
        "Contact HR to confirm employment/contract status",
        "Disable Okta and Active Directory credentials pending review"
      ],
      "next_escalation": "Immediate Security Incident Response Team (SIRT) escalation and temporary account lock"
    }
  ],
  "metadata": {
    "total_users": 300,
    "risks_detected": 88,
    "runtime_seconds": 4.96,
    "avg_risk_score": 28.5
  }
}
```

---

# Technologies Used

## Backend & Analytics
* Python
* Pandas
* NumPy
* PyArrow

## Machine Learning & Graphs
* Scikit-learn (Isolation Forest)
* NetworkX

## UI & Visualizations
* Flask (API & Web Server)
* PyVis (Force-directed network visualization)
* HTML, CSS (Vanilla Glassmorphism), JavaScript (Vanilla SPA)

---

# Conclusion

This project provides an automated, dynamic approach for identifying identity sprawl and privilege risks across enterprise directories. By fusing rules, behavior ML, and graph centrality, and filtering them through business context, security teams can pinpoint critical threats and execute playbooks before they lead to security incidents.
