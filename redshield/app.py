import os
import sqlite3
import json
from flask import Flask, request, jsonify, send_from_directory, send_file, Response
from flask_cors import CORS
from celery import Celery
from datetime import datetime
from functools import wraps


app = Flask(__name__)
CORS(app)

# Get credentials from environment variables (fallback to None for safety)
ADMIN_USER = os.getenv('ADMIN_USER')
ADMIN_PASS = os.getenv('ADMIN_PASS')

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


# Basic Auth for Admin Routes
def check_auth(username, password):
    """Check if a username/password combination is valid."""
    # Ensure variables exist before comparing
    if not ADMIN_USER or not ADMIN_PASS:
        print("⚠️ Warning: Admin credentials not set in environment!")
        return False
    return username == ADMIN_USER and password == ADMIN_PASS

def authenticate():
    """Sends a 401 response that enables basic auth"""
    return Response(
    'Could not verify your access level for that URL.\n'
    'You have to login with proper credentials', 401,
    {'WWW-Authenticate': 'Basic realm="Login Required"'})

def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not check_auth(auth.username, auth.password):
            return authenticate()
        return f(*args, **kwargs)
    return decorated

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'index.html')

@app.route('/run-scan', methods=['POST'])
def run_scan():
    data = request.get_json()
    target = data.get('target_url', '').strip()
    session_id = data.get('session_id')

    if not target:
        return jsonify({"status": "error", "message": "No target provided"}), 400
    
    # Send to background worker
    task = celery_app.send_task('tasks.execute_security_scan', args=[target, session_id])
    return jsonify({"status": "pending", "task_id": task.id})

@app.route('/status/<task_id>')
def get_status(task_id):
    result = celery_app.AsyncResult(task_id)

    if result.state == 'PENDING':
        response = {
            'state': 'PENDING',  # Added 'state' field for frontend compatibility
            'status': 'pending',
            'progress': 0,
            'status_message': 'Waiting to start...',  # Changed to status_message
            'logs': []
        }
    elif result.state == 'PROGRESS':
        response = {
            'state': 'PROGRESS',  # Added 'state' field
            'status': 'progress',
            'progress': result.info.get('progress', 0),
            'status_message': result.info.get('status', ''),  # Changed to status_message
            'logs': result.info.get('logs', [])
        }
    elif result.state == 'SUCCESS':
        # FIXED: Extract pdf_filename from result.result, not result.info
        result_data = result.result or {}
        pdf_filename = result_data.get('pdf_filename')
        
        response = {
            'state': 'SUCCESS',  # Added 'state' field for frontend
            'status': 'completed',
            'progress': 100,
            'results': result_data.get('results', result_data),
            'pdf_filename': pdf_filename,
            'status_message': 'Scan completed successfully!',
            'logs': result_data.get('logs', [])
        }
    elif result.state == 'FAILURE':
        response = {
            'state': 'FAILURE',  # Added 'state' field
            'status': 'failed',
            'progress': 0,
            'status_message': str(result.info)
        }
    else:
        response = {
            'state': result.state,  # Added 'state' field
            'status': result.state.lower(),
            'progress': 0,
            'status_message': 'Processing...'
        }

    return jsonify(response)

# API to fetch past scans
@app.route('/api/history', methods=['GET'])
def get_history():
    """if not os.path.exists(DB_PATH):
        return jsonify([])"""
    # Filter history by session_id passed as a query parameter
    session_id = request.args.get('session_id')
    if not session_id:
        return jsonify([])
    
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM scans WHERE session_id = ? ORDER BY id DESC LIMIT 10", (session_id,))    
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
    
@app.route('/admin/contacts')
@requires_auth  # <--- Add this line here
def admin_contacts():
    """Simple admin page to view contact submissions"""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM contacts ORDER BY submitted_at DESC")
        contacts = [dict(row) for row in c.fetchall()]
        conn.close()
        
        # Generate simple HTML table
        # Fix: Use double quotes for the inner f-string inside .join()
        html = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <title>Contact Submissions - RedShield Cyber</title>
            <style>
                body {{ font-family: Arial; padding: 20px; background: #0a0a0a; color: white; }}
                table {{ width: 100%; border-collapse: collapse; }}
                th, td {{ padding: 12px; border: 1px solid #333; text-align: left; }}
                th {{ background: #dc2626; color: white; }}
                tr:hover {{ background: #1a1a1a; }}
                .new {{ background: #16a34a; color: white; padding: 4px 8px; border-radius: 4px; }}
            </style>
        </head>
        <body>
            <h1>🛡️ Contact Form Submissions ({len(contacts)})</h1>
            <table>
                <tr>
                    <th>ID</th>
                    <th>Date</th>
                    <th>Name</th>
                    <th>Company</th>
                    <th>Email</th>
                    <th>Phone</th>
                    <th>Service</th>
                    <th>Message</th>
                    <th>Status</th>
                </tr>
                {"".join([f"<tr><td>{c['id']}</td><td>{c['submitted_at']}</td><td>{c['full_name']}</td><td>{c['company']}</td><td>{c['email']}</td><td>{c.get('phone', 'N/A')}</td><td>{c.get('service_interest', 'N/A')}</td><td>{c['message'][:100]}...</td><td><span class='{c['status']}'>{c['status']}</span></td></tr>" for c in contacts])}
            </table>
        </body>
        </html>
        '''
        return html
        
    except Exception as e:
        return f"<h1>Error: {str(e)}</h1>", 500
    

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)