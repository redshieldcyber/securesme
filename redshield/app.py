from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from celery import Celery
import os
import sys

# Maintain directory visibility
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.append(BASE_DIR)
from scanner import RedShieldScanner

app = Flask(__name__)
CORS(app)

# Celery / Redis Config
REDIS_URL = 'redis://localhost:6379/0'
app.config.update(
    broker_url=REDIS_URL,
    result_backend=REDIS_URL,
    broker_connection_retry_on_startup=True
)

celery = Celery(app.import_name, broker=app.config['broker_url'])
celery.conf.update(app.config)

# Explicitly named to match the worker's expectation
@celery.task(bind=True, name='app.execute_security_scan')
def execute_security_scan(self, target):
    try:
        scanner = RedShieldScanner(target)
        return scanner.run_full_scan()
    except Exception as e:
        return {"error": str(e), "status": "failed"}

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'index.html')

@app.route('/run-scan', methods=['POST'])
def run_scan():
    data = request.get_json()
    target = data.get('target_url', '').strip()
    if not target:
        return jsonify({"status": "error", "message": "No target provided"}), 400
    
    task = execute_security_scan.delay(target)
    return jsonify({"status": "pending", "task_id": task.id})

@app.route('/status/<task_id>')
def get_status(task_id):
    task = execute_security_scan.AsyncResult(task_id)
    
    if task.state == 'PENDING':
        return jsonify({"status": "pending"})
    elif task.state == 'SUCCESS':
        return jsonify({"status": "completed", "results": task.result})
    elif task.state == 'FAILURE':
        return jsonify({"status": "error", "message": "Backend task crashed"})
    
    return jsonify({"status": task.state})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5500)