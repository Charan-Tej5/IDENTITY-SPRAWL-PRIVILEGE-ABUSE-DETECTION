import os
import json
import pandas as pd
import pickle
import networkx as nx
from flask import Flask, render_template, jsonify, request, send_from_directory
from pyvis.network import Network
from src import config

app = Flask(__name__)

def generate_pyvis_graph():
    # Load NetworkX graph
    graph_path = config.PRIVILEGE_GRAPH_GPICKLE
    if not os.path.exists(graph_path):
        return "Graph pickle not found. Run pipeline first."
        
    with open(graph_path, 'rb') as f:
        G = pickle.load(f)
        
    # Load scored users to color them by risk
    scored_path = config.USERS_SCORED_PARQUET
    scored_df = pd.DataFrame()
    if os.path.exists(scored_path):
        scored_df = pd.read_parquet(scored_path)
        
    user_risk_map = {}
    if not scored_df.empty:
        user_risk_map = scored_df.set_index('user_id')['adjusted_risk_score'].to_dict()
        user_level_map = scored_df.set_index('user_id')['risk_level'].to_dict()

    # Create PyVis Network
    net = Network(height="600px", width="100%", bgcolor="#0f172a", font_color="#e2e8f0", directed=True)
    
    # Configure physics for better clustering
    net.barnes_hut(gravity=-3000, central_gravity=0.3, spring_length=95, spring_strength=0.04, damping=0.09)
    
    for node, data in G.nodes(data=True):
        ntype = data.get('type')
        if ntype == 'user':
            uid = node.split(":")[-1]
            score = user_risk_map.get(uid, 0.0)
            level = user_level_map.get(uid, 'LOW')
            username = data.get('username', uid)
            title = data.get('job_title', 'Employee')
            dept = data.get('dept', 'N/A')
            
            # Size node by centrality and score by color
            size = 15 + (score / 10)
            
            if level == 'CRITICAL':
                color = '#ef4444' # Red
            elif level == 'HIGH':
                color = '#f97316' # Orange
            elif level == 'MEDIUM':
                color = '#eab308' # Yellow
            else:
                color = '#3b82f6' # Blue
                
            label = f"{username} ({uid})"
            title_hover = f"User: {username}<br>ID: {uid}<br>Job: {title}<br>Dept: {dept}<br>Risk Score: {score}<br>Level: {level}"
            net.add_node(node, label=label, size=size, color=color, title=title_hover, shape='dot')
        else:
            sys_name = node.split(":")[-1]
            # Systems are grey/green squares
            title_hover = f"System: {sys_name}"
            net.add_node(node, label=sys_name, size=20, color='#10b981', title=title_hover, shape='triangle')
            
    for u, v in G.edges():
        net.add_edge(u, v, color='#475569', arrowStrikethrough=False)
        
    output_path = os.path.join(config.PROCESSED_DIR, "privilege_graph.html")
    net.write_html(output_path, open_browser=False)
    return output_path

@app.route('/')
def index():
    if not os.path.exists(config.USERS_SCORED_PARQUET):
        return render_template('error.html', error="Pipeline has not been executed yet. Run 'python solution.py' first.")
        
    users_df = pd.read_parquet(config.USERS_SCORED_PARQUET)
    
    # Sort by risk score descending
    users_sorted = users_df.sort_values(by='adjusted_risk_score', ascending=False)
    
    # Calculate stats
    total_users = len(users_sorted)
    critical_count = len(users_sorted[users_sorted['risk_level'] == 'CRITICAL'])
    high_count = len(users_sorted[users_sorted['risk_level'] == 'HIGH'])
    medium_count = len(users_sorted[users_sorted['risk_level'] == 'MEDIUM'])
    low_count = len(users_sorted[users_sorted['risk_level'] == 'LOW'])
    avg_score = round(users_sorted['adjusted_risk_score'].mean(), 1) if total_users > 0 else 0.0
    
    # Load feedback status
    feedback_map = {}
    if os.path.exists(config.FEEDBACK_CSV):
        try:
            fb_df = pd.read_csv(config.FEEDBACK_CSV)
            # Get last status for each user
            fb_df = fb_df.sort_values(by='timestamp')
            feedback_map = fb_df.set_index('user_id')['status'].to_dict()
        except Exception:
            pass
            
    users_list = []
    for idx, row in users_sorted.iterrows():
        uid = row['user_id']
        users_list.append({
            "user_id": uid,
            "username": row['username'],
            "department": row['department'],
            "job_title": row['job_title'],
            "privilege_level": row['privilege_level'],
            "days_inactive": row['days_inactive_computed'],
            "system_count": row['system_count'],
            "risk_score": row['adjusted_risk_score'],
            "risk_level": row['risk_level'],
            "feedback": feedback_map.get(uid, "PENDING")
        })
        
    return render_template('index.html', 
                           users=users_list, 
                           stats={
                               "total": total_users,
                               "critical": critical_count,
                               "high": high_count,
                               "medium": medium_count,
                               "low": low_count,
                               "avg_score": avg_score
                           })

@app.route('/user/<user_id>')
def user_detail(user_id):
    path = os.path.join(config.REPORTS_DIR, f"{user_id}.json")
    if not os.path.exists(path):
        return jsonify({"error": f"Report for user {user_id} not found"}), 404
        
    with open(path, 'r') as f:
        report = json.load(f)
        
    # Enrich with raw statistics
    try:
        users_df = pd.read_parquet(config.USERS_SCORED_PARQUET)
        user_row = users_df[users_df['user_id'] == user_id]
        if not user_row.empty:
            row = user_row.iloc[0]
            report['raw_stats'] = {
                "days_inactive": int(row['days_inactive_computed']),
                "system_count": int(row['system_count']),
                "systems_list": list(row['systems_access_list']),
                "off_hours_ratio": float(row['off_hours_ratio']),
                "failed_login_count": int(row['failed_login_count']),
                "sensitive_resource_count": int(row['sensitive_resource_count']),
                "account_type": str(row['account_type']),
                "is_active": str(row['is_active']).lower() == 'true',
                "department": str(row['department']),
                "job_title": str(row['job_title']),
                "privilege_level": str(row['privilege_level'])
            }
    except Exception as e:
        print(f"Error enriching report: {e}")
        
    return jsonify(report)

@app.route('/graph')
def graph_view():
    generate_pyvis_graph()
    graph_file = os.path.join(config.PROCESSED_DIR, "privilege_graph.html")
    if not os.path.exists(graph_file):
        return "Graph HTML not found", 404
    return send_from_directory(config.PROCESSED_DIR, "privilege_graph.html")

@app.route('/feedback', methods=['POST'])
def submit_feedback():
    user_id = request.form.get('user_id')
    status = request.form.get('status') # CONFIRMED | FALSE_POSITIVE
    comments = request.form.get('comments', '')
    
    if not user_id or not status:
        return jsonify({"error": "Missing user_id or status"}), 400
        
    import datetime
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    feedback_row = pd.DataFrame([{
        "timestamp": timestamp,
        "user_id": user_id,
        "status": status,
        "comments": comments
    }])
    
    # Append to feedback.csv
    file_exists = os.path.exists(config.FEEDBACK_CSV)
    feedback_row.to_csv(config.FEEDBACK_CSV, mode='a', header=not file_exists, index=False)
    
    print(f"Logged feedback for {user_id}: Status {status}")
    return jsonify({"success": True, "message": f"Feedback logged for {user_id}"})

if __name__ == '__main__':
    # Generate the graph initial view
    try:
        generate_pyvis_graph()
    except Exception as e:
        print(f"Error generating initial graph: {e}")
    app.run(host='0.0.0.0', port=5001, debug=True)
