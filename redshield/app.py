import os
import sqlite3
import json
from flask import Flask, request, jsonify, send_from_directory, send_file
from flask_cors import CORS
from celery import Celery

app = Flask(__name__)
CORS(app)

# Configuration from Environment
REDIS_URL = os.getenv('REDIS_URL', 'redis://redis:6379/0')
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Use the volume mount point
DB_PATH = '/app/data/redshield.db'
REPORTS_DIR = '/app/data/reports'

os.makedirs('/app/data', exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

celery_app = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'index_updated.html')

@app.route('/run-scan', methods=['POST'])
def run_scan():
    data = request.get_json()
    target = data.get('target_url', '').strip()
    if not target:
        return jsonify({"status": "error", "message": "No target provided"}), 400
    
    task = celery_app.send_task('tasks.execute_security_scan', args=[target])
    return jsonify({"status": "pending", "task_id": task.id})

@app.route('/status/<task_id>')
def get_status(task_id):
    result = celery_app.AsyncResult(task_id)
    
    if result.state == 'SUCCESS':
        response = {
            'status': 'completed',
            'results': result.get(),
            'progress': 100
        }
    elif result.state == 'PROGRESS':
        response = {
            'status': 'progress',
            'progress': result.info.get('progress', 0),
            'message': result.info.get('status', ''),
            'logs': result.info.get('logs', [])  # Added this line
        }
    elif result.state == 'FAILURE':
        response = {'status': 'failed', 'progress': 0, 'message': str(result.info)}
    else:
        response = {'status': result.state.lower(), 'progress': 0, 'message': 'Processing...'}
    
    return jsonify(response)

@app.route('/api/history', methods=['GET'])
def get_history():
    if not os.path.exists(DB_PATH): return jsonify([])
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    history = [dict(row) for row in conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10").fetchall()]
    conn.close()
    return jsonify(history)

@app.route('/download/<filename>')
def download_report(filename):
    file_path = os.path.join(REPORTS_DIR, os.path.basename(filename))
    return send_file(file_path, mimetype='application/pdf', as_attachment=True)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)