import os

# Project root directory
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Paths
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
RAW_USERS_CSV = os.path.join(PROJECT_ROOT, "sample_data", "identity_users.csv")
RAW_EVENTS_CSV = os.path.join(PROJECT_ROOT, "sample_data", "identity_events.csv")

PROCESSED_DIR = os.path.join(DATA_DIR, "processed")
USERS_CLEAN_PARQUET = os.path.join(PROCESSED_DIR, "users_clean.parquet")
EVENTS_CLEAN_PARQUET = os.path.join(PROCESSED_DIR, "events_clean.parquet")
FEATURES_PARQUET = os.path.join(PROCESSED_DIR, "features.parquet")
ROLE_BASELINES_JSON = os.path.join(PROCESSED_DIR, "role_baselines.json")
PRIVILEGE_GRAPH_GPICKLE = os.path.join(PROCESSED_DIR, "privilege_graph.gpickle")

USERS_SCORED_PARQUET = os.path.join(PROCESSED_DIR, "users_scored.parquet")
EVENTS_SCORED_PARQUET = os.path.join(PROCESSED_DIR, "events_scored.parquet")

OUTPUT_DIR = os.path.join(DATA_DIR, "output")
REPORTS_DIR = os.path.join(OUTPUT_DIR, "risk_reports")
FINAL_OUTPUT_JSON = os.path.join(PROJECT_ROOT, "output.json")
FEEDBACK_CSV = os.path.join(DATA_DIR, "feedback.csv")

MODELS_DIR = os.path.join(PROJECT_ROOT, "models")

# Detection Thresholds
STALE_DAYS_STANDARD = 30
STALE_DAYS_CONTRACTOR = 90
NEW_HIRE_GRACE_DAYS = 60
ROLE_CHANGE_GRACE_DAYS = 30
BULK_ACCESS_DAILY_LIMIT = 10

# Sensitivity Weights (3x for critical systems, 1x for others)
SYSTEM_SENSITIVITY_WEIGHTS = {
    "PROD_DB": 3,
    "SIEM": 3,
    "ADMIN_SYS": 3,
    "AD": 3,
    "GCP": 3,
    "Azure_AD": 3,
    "AWS_IAM": 3,
    "Okta": 3,
}
DEFAULT_SYSTEM_WEIGHT = 1

# Isolation Forest configurations
IForest_USER_CONTAMINATION = 0.20
IForest_EVENT_CONTAMINATION = 0.40

# Score Fusion Weights
MAX_RULE_SCORE = 60
MAX_IF_SCORE = 30
MAX_GRAPH_SCORE = 20

# C-Suite Job Title Keywords
CSUITE_KEYWORDS = ["cto", "cfo", "ceo", "vp", "chief", "executive", "director"]

# Ensure directories exist
for directory in [DATA_DIR, PROCESSED_DIR, OUTPUT_DIR, REPORTS_DIR, MODELS_DIR]:
    os.makedirs(directory, exist_ok=True)
