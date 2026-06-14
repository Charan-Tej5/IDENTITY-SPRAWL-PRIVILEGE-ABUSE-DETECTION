import time
import os
import json
import sys
import importlib

# Add the project root to sys.path so we can import src package
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from src import config

# Import numeric-prefix modules using importlib
ingest = importlib.import_module("src.pipeline.01_ingest")
features = importlib.import_module("src.pipeline.02_features")
detect = importlib.import_module("src.pipeline.03_detect")
context_resolve = importlib.import_module("src.pipeline.04_context")
llm_output = importlib.import_module("src.pipeline.05_llm_output")

def main():
    start_time = time.time()
    print("=========================================================")
    print("STARTING IDENTITY SPRAWL & PRIVILEGE ABUSE DETECTION")
    print("=========================================================")
    
    # Run pipeline stages
    users_clean, events_clean = ingest.run()
    users_feat, _ = features.run(users_clean, events_clean)
    users_scored, _ = detect.run(users_feat, events_clean)
    users_resolved = context_resolve.run(users_scored)
    reports = llm_output.run(users_resolved)
    
    # Calculate metadata
    total_users = len(users_clean)
    risks_detected = len([r for r in reports if r['risk_level'] in ['CRITICAL', 'HIGH', 'MEDIUM']])
    runtime = round(time.time() - start_time, 2)
    avg_score = round(sum(r['risk_score'] for r in reports) / len(reports), 1) if reports else 0.0
    
    output = {
        "findings": reports,
        "metadata": {
            "total_users": total_users,
            "risks_detected": risks_detected,
            "runtime_seconds": runtime,
            "avg_risk_score": avg_score
        }
    }
    
    # Write combined output.json
    with open(config.FINAL_OUTPUT_JSON, 'w') as f:
        json.dump(output, f, indent=2)
        
    print("=========================================================")
    print(f"Pipeline executed successfully in {runtime} seconds.")
    print(f"Total Users: {total_users}")
    print(f"Risks Flagged (Medium/High/Critical): {risks_detected}")
    print(f"Average Risk Score: {avg_score}")
    print(f"Full report output written to: {config.FINAL_OUTPUT_JSON}")
    print("=========================================================")

if __name__ == '__main__':
    main()
