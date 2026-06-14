# Identity Sprawl & Privilege Abuse Detection System

An enterprise-grade hybrid analytics pipeline and incident response web application that flags identity access risks and security anomalies across multiple systems (e.g., Active Directory, Cloud Providers, Databases, and SaaS).

---

## 🚀 Key Features

- **5-Layer Hybrid Pipeline**: Processes directories and logs efficiently, running in under 5 seconds (typically ~4.96s for 300 users and 900 access logs).
- **Rule-Based Detection**: Scores known risk patterns (stale privilege accounts, stale contractors, orphaned accounts, segregation of duties violations).
- **Behavioral ML Anomaly Detection**: Isolation Forest model trained dynamically per privilege level to flag access activity and log footprint anomalies.
- **Structural Graph Analysis**: Builds a NetworkX bipartite user-system graph, calculating betweenness centrality to assess lateral movement blast radius.
- **Context-Aware Exception Resolver**: Suppresses false positives dynamically for C-suite (CTO/CEO), grace periods for new hires and role changes, and seasonal accounting closing cycles.
- **Aesthetic Glassmorphic Dashboard**: A dark-theme Flask SPA web app displaying overview cards, filterable finding directories, interactive detail sliding panels (with playbook integration), and dynamic PyVis network topology.
- **LLM Report & Recommendations**: Generates structured JSON findings with AI-powered remediation playbooks (using async APIs or high-fidelity local fallback).

---

## 🏗 Directory Structure

- [solution.py](file:///Users/charanteja/Documents/charan/career/SG%20/solution.py): Main entry point to run the pipeline.
- [requirements.txt](file:///Users/charanteja/Documents/charan/career/SG%20/requirements.txt): Python package requirements.
- [src/](file:///Users/charanteja/Documents/charan/career/SG%20/src): Core logic package.
  - [src/config.py](file:///Users/charanteja/Documents/charan/career/SG%20/src/config.py): Central configurations, thresholds, and risk weights.
  - `pipeline/`:
    - [src/pipeline/01_ingest.py](file:///Users/charanteja/Documents/charan/career/SG%20/src/pipeline/01_ingest.py): Normalizes dates, cleans columns, labels account types (service, contractor, employee).
    - [src/pipeline/02_features.py](file:///Users/charanteja/Documents/charan/career/SG%20/src/pipeline/02_features.py): Computes activity features, tracks department system baselines, and constructs network topologies.
    - [src/pipeline/03_detect.py](file:///Users/charanteja/Documents/charan/career/SG%20/src/pipeline/03_detect.py): Merges rules, Isolation Forest predictions, and graph centrality into raw risk scores.
    - [src/pipeline/04_context.py](file:///Users/charanteja/Documents/charan/career/SG%20/src/pipeline/04_context.py): Resolves context exemptions (C-Suite, Grace Periods, Seasonal Closing).
    - [src/pipeline/05_llm_output.py](file:///Users/charanteja/Documents/charan/career/SG%20/src/pipeline/05_llm_output.py): Integrates LLM analysis and fallback templating to generate standard output JSON schema.
  - `eval/`:
    - [src/eval/evaluate.py](file:///Users/charanteja/Documents/charan/career/SG%20/src/eval/evaluate.py): Performance metrics and anomaly distribution stats.
- `dashboard/`: Incident response web server.
  - [dashboard/app.py](file:///Users/charanteja/Documents/charan/career/SG%20/dashboard/app.py): Flask backend routing API queries and serving PyVis visualization.
  - [dashboard/templates/index.html](file:///Users/charanteja/Documents/charan/career/SG%20/dashboard/templates/index.html): Responsive glassmorphism interactive SPA frontend.
- `data/`: Ingestion inputs and label logs.

---

## 💻 Setup and Installation

### 1. Prerequisites
- Python 3.10+
- Virtual Environment tool (`venv` or `virtualenv`)

### 2. Quick Install
Create and activate virtual environment, then install dependencies:
```bash
# Navigate to the project directory
cd "SG "

# Initialize virtual environment
python3 -m venv venv
source venv/bin/activate

# Install required packages
pip install -r requirements.txt
```

---

## 🏃 Running the Application

### Running the Analytics Pipeline
Orchestrate the ingestion, feature engineering, hybrid risk engine, context resolution, and report generation in one command:
```bash
python3 solution.py
```
This writes the full structured directory scan report containing raw user findings and anomalies to [output.json](file:///Users/charanteja/Documents/charan/career/SG%20/output.json).

### Launching the Dashboard Web UI
Start the interactive glassmorphic Incident Response interface:
```bash
PYTHONPATH=. python3 dashboard/app.py
```
Navigate to: **`http://localhost:5001/`**
> [!NOTE]
> Port `5001` is used instead of `5000` to prevent port conflicts with the macOS AirPlay Receiver system process.

---

## 📊 Verification Metrics

- **Pipeline Speed**: Executes under **5 seconds** (typically **4.96s** on 300 users).
- **Standard Output**: Generates a unified [output.json](file:///Users/charanteja/Documents/charan/career/SG%20/output.json) conforming to strict telemetry schemas.
- **Accuracy**: Isolation Forest runs per-privilege-level to avoid baseline skew.
- **False Positive Controls**: Reduces alerts for new hires ($<60$ days) and transitioning roles ($<30$ days) when access profiles are still normalizing.
