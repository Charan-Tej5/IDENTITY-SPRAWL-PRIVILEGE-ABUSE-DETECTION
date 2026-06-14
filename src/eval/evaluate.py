import os
import pandas as pd
from sklearn.metrics import precision_score, recall_score, f1_score, classification_report
from src import config

def evaluate(threshold=40):
    print("=========================================================")
    print("EVALUATION MODULE")
    print("=========================================================")
    
    # Load scored users
    if not os.path.exists(config.USERS_SCORED_PARQUET):
        print(f"Scored users file not found: {config.USERS_SCORED_PARQUET}")
        print("Please run solution.py first to generate results.")
        return
        
    scored = pd.read_parquet(config.USERS_SCORED_PARQUET)
    
    # Check if raw events CSV has anomaly_marker or separate labels exist
    events_raw = pd.read_csv(config.RAW_EVENTS_CSV)
    
    has_anomaly_column = 'anomaly_marker' in events_raw.columns
    user_label_file = os.path.join(config.PROJECT_ROOT, 'sample_data', 'identity_users_labels.csv')
    has_label_file = os.path.exists(user_label_file)
    
    # Flagged users in our predictions
    scored['predicted_anomaly'] = scored['adjusted_risk_score'] >= threshold
    y_pred = scored['predicted_anomaly'].astype(int)
    
    print(f"Configured Threshold for anomaly: {threshold}")
    print(f"Total Users: {len(scored)}")
    print(f"Predicted Anomalies (score >= {threshold}): {y_pred.sum()} ({y_pred.sum()/len(scored):.1%})")
    
    # Show stats of predicted anomalies
    print("\n--- Predictions Statistics ---")
    print("Predicted Anomaly Counts by Department:")
    dept_counts = scored[scored['predicted_anomaly']]['department'].value_counts()
    for dept, count in dept_counts.items():
        print(f" - {dept}: {count}")
        
    print("\nPredicted Anomaly Counts by Privilege Level:")
    priv_counts = scored[scored['predicted_anomaly']]['privilege_level'].value_counts()
    for priv, count in priv_counts.items():
        print(f" - {priv}: {count}")
        
    print("\nTop 5 Flagged Risk Users:")
    top_5 = scored.sort_values(by='adjusted_risk_score', ascending=False).head(5)
    for idx, row in top_5.iterrows():
        print(f" - {row['user_id']} ({row['username']}): Score {row['adjusted_risk_score']} | Role: {row['job_title']} | Level: {row['privilege_level']}")
        
    # Check if we can perform ground truth comparison
    if has_anomaly_column:
        print("\n--- Ground Truth Comparison (from event anomaly_marker) ---")
        # Extract ground truth anomalies from raw events
        # In raw events, non-empty anomaly_marker means anomaly
        anom_events = events_raw[events_raw['anomaly_marker'].notna() & (events_raw['anomaly_marker'] != '')]
        anomalous_user_ids = anom_events['user_id'].unique()
        
        scored['is_anomaly'] = scored['user_id'].isin(anomalous_user_ids)
        y_true = scored['is_anomaly'].astype(int)
        
        precision = precision_score(y_true, y_pred, zero_division=0)
        recall = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)
        
        print(f"True Anomalies Count: {y_true.sum()}")
        print(f"Precision: {precision:.2%}")
        print(f"Recall:    {recall:.2%}")
        print(f"F1 Score:  {f1:.2f}")
        print("\nClassification Report:")
        print(classification_report(y_true, y_pred, zero_division=0))
        
    elif has_label_file:
        print("\n--- Ground Truth Comparison (from identity_users_labels.csv) ---")
        labels = pd.read_csv(user_label_file)
        merged = labels.merge(scored[['user_id', 'predicted_anomaly', 'adjusted_risk_score']], on='user_id')
        y_true = merged['is_anomaly'].astype(int)
        y_pred_m = merged['predicted_anomaly'].astype(int)
        
        precision = precision_score(y_true, y_pred_m, zero_division=0)
        recall = recall_score(y_true, y_pred_m, zero_division=0)
        f1 = f1_score(y_true, y_pred_m, zero_division=0)
        
        print(f"True Anomalies Count: {y_true.sum()}")
        print(f"Precision: {precision:.2%}")
        print(f"Recall:    {recall:.2%}")
        print(f"F1 Score:  {f1:.2f}")
        print("\nClassification Report:")
        print(classification_report(y_true, y_pred_m, zero_division=0))
        
    else:
        print("\n[NOTE] Ground truth labels (anomaly_marker in events or user label files) not found.")
        print("Predictions cannot be verified against ground truth because the dataset is unlabeled.")
        print("To verify correctness, use the CLI/Web Dashboard to manually review flagged anomalies.")
    print("=========================================================")

if __name__ == '__main__':
    evaluate()
