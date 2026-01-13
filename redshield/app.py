import os
import sqlite3
import json
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from celery import Celery

app = Flask(__name__)
CORS(app)

# Configuration from Environment
REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379/0')
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
#DB_PATH = os.path.join(BASE_DIR, 'redshield.db')

# Use the volume mount point
DB_PATH = '/app/data/redshield.db'

# Ensure the directory exists (Docker usually handles this, but safety first)
os.makedirs('/app/data', exist_ok=True)

# Setup Celery Client
celery_app = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'index.html')

@app.route('/run-scan', methods=['POST'])
def run_scan():
    data = request.get_json()
    target = data.get('target_url', '').strip()
    if not target:
        return jsonify({"status": "error", "message": "No target provided"}), 400
    
    # Send to background worker
    task = celery_app.send_task('tasks.execute_security_scan', args=[target])
    return jsonify({"status": "pending", "task_id": task.id})

@app.route('/status/<task_id>')
def get_status(task_id):
    result = celery_app.AsyncResult(task_id)
    if result.ready():
        return jsonify({"status": "completed", "results": result.result})
    return jsonify({"status": result.state.lower()})

# API to fetch past scans
@app.route('/api/history', methods=['GET'])
def get_history():
    if not os.path.exists(DB_PATH):
        return jsonify([])
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10")
    history = [dict(row) for row in c.fetchall()]
    conn.close()
    return jsonify(history)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)