"""
RedShield Cyber - Production Flask Application
Clean, simple, reliable backend with essential security
"""

import os
import re
import sqlite3
import json
from flask import Flask, request, jsonify, send_from_directory, send_file, Response
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from celery import Celery
from datetime import datetime
from functools import wraps
from markupsafe import escape

# Import validators for security
from validators import validate_scan_target, validate_filename, ValidationError

# ============================================================================
# APP CONFIGURATION
# ============================================================================

app = Flask(__name__)
CORS(app)

# SECURITY: Secret key — MUST be set via environment in production
_secret_key = os.getenv('SECRET_KEY')
if not _secret_key:
    import sys
    _secret_key = 'dev-only-insecure-key-change-me'
    print('[WARNING] SECRET_KEY not set. Using insecure default. Set SECRET_KEY env var in production!', file=sys.stderr)
app.secret_key = _secret_key

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = '/app/data/redshield.db'
REPORTS_DIR = '/app/data/reports'

# Ensure directories exist
os.makedirs('/app/data', exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# Redis/Celery
REDIS_URL = os.getenv('REDIS_URL', 'redis://redis:6379/0')
celery_app = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

# Admin credentials — set via env vars; warn if using defaults
ADMIN_USER = os.getenv('ADMIN_USER', 'admin')
ADMIN_PASS = os.getenv('ADMIN_PASS', '')
if not ADMIN_PASS:
    import sys
    ADMIN_PASS = 'changeme'
    print('[WARNING] ADMIN_PASS not set. Admin endpoint is using default password. Set ADMIN_PASS env var!', file=sys.stderr)

# Rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=REDIS_URL
)

# ============================================================================
# AUTHENTICATION
# ============================================================================

def check_auth(username, password):
    """Simple HTTP Basic Auth"""
    return username == ADMIN_USER and password == ADMIN_PASS

def authenticate():
    """Request authentication"""
    return Response(
        'Authentication required', 401,
        {'WWW-Authenticate': 'Basic realm="Admin Area"'}
    )

def requires_auth(f):
    """Decorator for admin routes"""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not check_auth(auth.username, auth.password):
            return authenticate()
        return f(*args, **kwargs)
    return decorated

# ============================================================================
# ROUTES
# ============================================================================

@app.route('/')
def index():
    """Serve main page"""
    return send_from_directory(BASE_DIR, 'index.html')


@app.route('/run-scan', methods=['POST'])
@limiter.limit("3 per minute")
def run_scan():
    """
    Start security scan
    Accepts: {target_url, session_id}
    Returns: {status, task_id, session_id}
    """
    data = request.get_json() or {}
    target = data.get('target_url', '').strip()
    session_id = data.get('session_id', '').strip()
    
    if not target:
        return jsonify({"error": "No target provided"}), 400
    
    # Validate target (prevent SSRF, injection)
    try:
        safe_target = validate_scan_target(target)
    except ValidationError as e:
        return jsonify({"error": str(e)}), 400
    
    # Start background task
    task = celery_app.send_task(
        'tasks.execute_security_scan',
        args=[safe_target, session_id]
    )
    
    return jsonify({
        "status": "pending",
        "task_id": task.id,
        "session_id": session_id
    })


@app.route('/status/<task_id>')
@limiter.limit("60 per minute")
def get_status(task_id):
    """
    Get scan status
    Returns: {state, status, progress, status_message, results, pdf_filename, logs}
    """
    result = celery_app.AsyncResult(task_id)
    
    if result.state == 'PENDING':
        return jsonify({
            'state': 'PENDING',
            'status': 'pending',
            'progress': 0,
            'status_message': 'Waiting to start...',
            'logs': []
        })
    
    elif result.state == 'PROGRESS':
        info = result.info or {}
        return jsonify({
            'state': 'PROGRESS',
            'status': 'progress',
            'progress': info.get('progress', 0),
            'status_message': info.get('status', 'Running...'),
            'logs': info.get('logs', [])
        })
    
    elif result.state == 'SUCCESS':
        data = result.result or {}
        return jsonify({
            'state': 'SUCCESS',
            'status': 'completed',
            'progress': 100,
            'status_message': 'Scan completed!',
            'results': data.get('results', {}),
            'pdf_filename': data.get('pdf_filename'),
            'logs': data.get('logs', [])
        })
    
    elif result.state == 'FAILURE':
        return jsonify({
            'state': 'FAILURE',
            'status': 'failed',
            'progress': 0,
            'status_message': 'Scan failed',
            'error': str(result.info)
        })
    
    else:
        return jsonify({
            'state': result.state,
            'status': 'unknown',
            'progress': 0,
            'status_message': 'Processing...'
        })


@app.route('/api/history')
@limiter.limit("20 per minute")
def get_history():
    """
    Get scan history for session
    Query params: ?session_id=xxx
    Returns: [scan1, scan2, ...]
    """
    session_id = request.args.get('session_id', '').strip()
    
    if not session_id:
        return jsonify([])
    
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute(
            "SELECT * FROM scans WHERE session_id = ? ORDER BY id DESC LIMIT 10",
            (session_id,)
        )
        
        history = [dict(row) for row in c.fetchall()]
        conn.close()
        
        return jsonify(history)
    
    except Exception as e:
        print(f"[ERROR] History fetch failed: {e}")
        return jsonify([])


@app.route('/download/<filename>')
@limiter.limit("10 per minute")
def download_report(filename):
    """
    Download PDF report
    Security: Validates filename, prevents path traversal
    """
    try:
        # Validate filename
        safe_filename = validate_filename(filename)
        
        # Ensure .pdf extension
        if not safe_filename.endswith('.pdf'):
            safe_filename += '.pdf'
        
        file_path = os.path.join(REPORTS_DIR, safe_filename)
        
        # Check file exists
        if not os.path.exists(file_path):
            return jsonify({"error": "Report not found"}), 404
        
        # Send file
        return send_file(
            file_path,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=safe_filename
        )
    
    except ValidationError:
        return jsonify({"error": "Invalid filename"}), 400
    
    except Exception as e:
        print(f"[ERROR] Download failed: {e}")
        return jsonify({"error": "Download failed"}), 500


@app.route('/api/contact', methods=['POST'])
@limiter.limit("5 per hour")
def submit_contact():
    """
    Handle contact form submissions
    """
    try:
        data = request.get_json() or {}
        
        # Extract fields
        full_name = data.get('full_name', '').strip()
        company = data.get('company', '').strip()
        email = data.get('email', '').strip()
        phone = data.get('phone', '').strip()
        service = data.get('service_interest', '').strip()
        message = data.get('message', '').strip()
        
        # Basic validation
        if not all([full_name, company, email, message]):
            return jsonify({"error": "Missing required fields"}), 400
        
        # Email format validation
        if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
            return jsonify({"error": "Invalid email address"}), 400
        
        if len(message) > 1000:
            return jsonify({"error": "Message too long"}), 400
        
        # Save to database
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        
        c.execute('''CREATE TABLE IF NOT EXISTS contacts
                    (id INTEGER PRIMARY KEY AUTOINCREMENT,
                     full_name TEXT,
                     company TEXT,
                     email TEXT,
                     phone TEXT,
                     service_interest TEXT,
                     message TEXT,
                     submitted_at TEXT,
                     status TEXT DEFAULT 'new')''')
        
        c.execute("""INSERT INTO contacts 
                     (full_name, company, email, phone, service_interest, message, submitted_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?)""",
                  (full_name, company, email, phone, service,
                   message, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
        
        conn.commit()
        conn.close()
        
        return jsonify({
            "status": "success",
            "message": "Thank you! We'll contact you soon."
        })
    
    except Exception as e:
        print(f"[ERROR] Contact form failed: {e}")
        return jsonify({"error": "Submission failed"}), 500


@app.route('/admin/contacts')
@requires_auth
def admin_contacts():
    """
    View contact submissions (admin only)
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM contacts ORDER BY submitted_at DESC")
        contacts = [dict(row) for row in c.fetchall()]
        conn.close()
        
        # Simple HTML table
        html = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <title>Contact Submissions</title>
            <style>
                body {{ font-family: Arial; padding: 20px; background: #0a0a0a; color: white; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
                th, td {{ padding: 12px; border: 1px solid #333; text-align: left; }}
                th {{ background: #dc2626; color: white; }}
                tr:hover {{ background: #1a1a1a; }}
            </style>
        </head>
        <body>
            <h1>Contact Submissions ({len(contacts)})</h1>
            <table>
                <tr>
                    <th>Date</th><th>Name</th><th>Company</th>
                    <th>Email</th><th>Message</th>
                </tr>
                {''.join([f"<tr><td>{escape(str(c['submitted_at']))}</td><td>{escape(str(c['full_name']))}</td><td>{escape(str(c['company']))}</td><td>{escape(str(c['email']))}</td><td>{escape(str(c['message'])[:100])}</td></tr>" for c in contacts])}
            </table>
        </body>
        </html>
        '''
        return html
    
    except Exception as e:
        return f"<h1>Error: {e}</h1>", 500


@app.errorhandler(429)
def ratelimit_handler(e):
    """Rate limit exceeded"""
    return jsonify({"error": "Rate limit exceeded"}), 429


@app.errorhandler(500)
def internal_error(e):
    """Internal server error"""
    print(f"[ERROR] Internal error: {e}")
    return jsonify({"error": "Internal server error"}), 500


# ============================================================================
# RUN
# ============================================================================

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)