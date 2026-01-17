import os
import sqlite3
import json
from flask import Flask, request, jsonify, send_from_directory, send_file
from flask_cors import CORS
from celery import Celery
from datetime import datetime


app = Flask(__name__)
CORS(app)

# Configuration from Environment
REDIS_URL = os.getenv('REDIS_URL', 'redis://redis:6379/0')
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Use the volume mount point
DB_PATH = '/app/data/redshield.db'
REPORTS_DIR = '/app/data/reports'

# Ensure the directories exist
os.makedirs('/app/data', exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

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
    
    if result.state == 'PENDING':
        response = {
            'status': 'pending',
            'progress': 0,
            'message': 'Waiting to start...',
            'logs': []
        }
    elif result.state == 'PROGRESS':
        response = {
            'status': 'progress',
            'progress': result.info.get('progress', 0),
            'message': result.info.get('status', ''),
            'logs': result.info.get('logs', []) # Critical for Live Logs
        }
    elif result.state == 'SUCCESS':
        response = {
            'status': 'completed',
            'progress': 100,
            'results': result.result
        }
    elif result.state == 'FAILURE':
        response = {
            'status': 'failed',
            'progress': 0,
            'message': str(result.info)
        }
    else:
        response = {
            'status': result.state.lower(),
            'progress': 0,
            'message': 'Processing...'
        }
    
    return jsonify(response)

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

# Download PDF report
@app.route('/download/<filename>')
def download_report(filename):
    """Download PDF report with proper error handling"""
    try:
        # Security: Prevent directory traversal
        safe_filename = os.path.basename(filename)
        
        # Ensure filename ends with .pdf
        if not safe_filename.endswith('.pdf'):
            safe_filename += '.pdf'
        
        file_path = os.path.join(REPORTS_DIR, safe_filename)
        
        print(f"[*] Download request for: {safe_filename}")
        print(f"[*] Looking in: {REPORTS_DIR}")
        print(f"[*] Full path: {file_path}")
        print(f"[*] File exists: {os.path.exists(file_path)}")
        
        if not os.path.exists(file_path):
            # List available files for debugging
            available = os.listdir(REPORTS_DIR) if os.path.exists(REPORTS_DIR) else []
            print(f"[!] File not found. Available files: {available}")
            return jsonify({
                "error": "Report not found",
                "requested": safe_filename,
                "available_files": available
            }), 404
        
        return send_file(
            file_path,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=safe_filename
        )
    except Exception as e:
        print(f"[!] Download error: {str(e)}")
        import traceback
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500

from datetime import datetime

@app.route('/api/contact', methods=['POST'])
def submit_contact():
    """Handle contact form submissions"""
    try:
        data = request.get_json()
        
        # Validate required fields
        required_fields = ['full_name', 'company', 'email', 'message']
        for field in required_fields:
            if not data.get(field):
                return jsonify({
                    'status': 'error',
                    'message': f'{field.replace("_", " ").title()} is required'
                }), 400
        
        # Extract form data
        full_name = data.get('full_name', '').strip()
        company = data.get('company', '').strip()
        email = data.get('email', '').strip()
        phone = data.get('phone', '').strip()
        service_interest = data.get('service_interest', '').strip()
        message = data.get('message', '').strip()
        submitted_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        print(f"[+] Contact form submission from: {full_name} ({email})")
        
        # Save to database
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        
        # Ensure table exists
        c.execute('''CREATE TABLE IF NOT EXISTS contacts
                    (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     full_name TEXT NOT NULL,
                     company TEXT NOT NULL,
                     email TEXT NOT NULL,
                     phone TEXT,
                     service_interest TEXT,
                     message TEXT NOT NULL,
                     submitted_at TEXT NOT NULL,
                     status TEXT DEFAULT 'new')''')
        
        # Insert contact
        c.execute("""INSERT INTO contacts 
                     (full_name, company, email, phone, service_interest, message, submitted_at, status)
                     VALUES (?, ?, ?, ?, ?, ?, ?, 'new')""",
                  (full_name, company, email, phone, service_interest, message, submitted_at))
        
        contact_id = c.lastrowid
        conn.commit()
        conn.close()
        
        print(f"[✓] Contact saved (ID: {contact_id})")
        
        # TODO: Send email notification here
        
        return jsonify({
            'status': 'success',
            'message': 'Thank you! We will contact you within 2 hours.',
            'contact_id': contact_id
        })
        
    except Exception as e:
        print(f"[!] Contact form error: {str(e)}")
        import traceback
        traceback.print_exc()
        return jsonify({
            'status': 'error',
            'message': 'Failed to submit form. Please try again.'
        }), 500


@app.route('/api/contacts', methods=['GET'])
def list_contacts():
    """Get all contact form submissions (admin only)"""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute("SELECT * FROM contacts ORDER BY submitted_at DESC LIMIT 50")
        contacts = [dict(row) for row in c.fetchall()]
        conn.close()
        
        return jsonify({
            'status': 'success',
            'total': len(contacts),
            'contacts': contacts
        })
        
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500
    
    
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)