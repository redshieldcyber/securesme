"""
RedShield Cyber - Production Flask Application
Week 1 + 2: Auth system, customer model, target management
"""

import os
import re
import sys
import json
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (Flask, request, jsonify, send_from_directory,
                   send_file, Response, redirect, url_for,
                   render_template)
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import (LoginManager, UserMixin, login_user,
                         logout_user, login_required, current_user)
from flask_talisman import Talisman
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash
from markupsafe import escape
from celery import Celery

from validators import validate_scan_target, validate_filename, ValidationError


# ============================================================================
# APP SETUP
# ============================================================================

app = Flask(__name__, template_folder='templates')
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ── Secret key ──────────────────────────────────────────────────────────────
_secret = os.getenv('SECRET_KEY')
if not _secret:
    _secret = 'dev-only-insecure-change-me'
    print('[WARNING] SECRET_KEY not set — using insecure default!', file=sys.stderr)
app.secret_key = _secret

# ── CORS — restrict to your own origin ──────────────────────────────────────
_allowed_origin = os.getenv('ALLOWED_ORIGIN', 'http://localhost:8000')
CORS(app, origins=[_allowed_origin], supports_credentials=True)

# ── Security headers via Talisman ────────────────────────────────────────────
_is_prod = os.getenv('FLASK_ENV') == 'production'
_csp = {
    'default-src': ["'self'"],
    'script-src':  ["'self'", "'unsafe-inline'", "https://cdn.tailwindcss.com"],
    'style-src':   ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    'font-src':    ["'self'", "https://fonts.gstatic.com"],
    'img-src':     ["'self'", "data:"],
    'connect-src': ["'self'"],
}
Talisman(
    app,
    content_security_policy=_csp,
    force_https=_is_prod,
    strict_transport_security=_is_prod,
    frame_options='DENY',
)

# ── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
DB_PATH     = '/app/data/redshield.db'
REPORTS_DIR = '/app/data/reports'
os.makedirs('/app/data', exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# ── Redis / Celery ───────────────────────────────────────────────────────────
REDIS_URL = os.getenv('REDIS_URL', 'redis://redis:6379/0')
celery_app = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

# ── Rate limiter (trusts proxy via ProxyFix above) ───────────────────────────
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=REDIS_URL,
)

# ── Admin credentials for the /admin/contacts page ──────────────────────────
_admin_user = os.getenv('ADMIN_USER', 'admin')
_admin_pass = os.getenv('ADMIN_PASS', '')
if not _admin_pass:
    _admin_pass = 'changeme'
    print('[WARNING] ADMIN_PASS not set — using default!', file=sys.stderr)


# ============================================================================
# AUTH (Flask-Login)
# ============================================================================

login_manager = LoginManager(app)
login_manager.login_view = 'login_page'
login_manager.login_message = 'Please log in to access your dashboard.'
login_manager.login_message_category = 'info'


class User(UserMixin):
    def __init__(self, id, email, org_id, org_name):
        self.id       = str(id)
        self.email    = email
        self.org_id   = org_id
        self.org_name = org_name


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@login_manager.user_loader
def load_user(user_id):
    try:
        conn = get_db()
        row = conn.execute(
            """SELECT u.id, u.email, u.org_id, o.name
               FROM users u
               JOIN organizations o ON u.org_id = o.id
               WHERE u.id = ?""",
            (user_id,)
        ).fetchone()
        conn.close()
        if row:
            return User(row['id'], row['email'], row['org_id'], row['name'])
    except Exception as e:
        print(f'[ERROR] load_user: {e}')
    return None


# ============================================================================
# AUTH ROUTES
# ============================================================================

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login_page():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    error = None
    if request.method == 'POST':
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if not email or not password:
            error = 'Email and password are required.'
        else:
            try:
                conn = get_db()
                row  = conn.execute(
                    "SELECT id, password_hash FROM users WHERE email = ?",
                    (email,)
                ).fetchone()
                conn.close()

                if row and check_password_hash(row['password_hash'], password):
                    user = load_user(row['id'])
                    login_user(user, remember=True)
                    next_page = request.args.get('next')
                    # Validate next URL is relative (prevent open redirect)
                    if next_page and not next_page.startswith('/'):
                        next_page = None
                    return redirect(next_page or url_for('dashboard'))
                else:
                    error = 'Invalid email or password.'
            except Exception as e:
                print(f'[ERROR] login: {e}')
                error = 'Login failed — please try again.'

    return render_template('login.html', error=error)


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per hour")
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    errors = {}
    form   = {}

    if request.method == 'POST':
        form = {
            'full_name': request.form.get('full_name', '').strip(),
            'company':   request.form.get('company', '').strip(),
            'email':     request.form.get('email', '').strip().lower(),
            'password':  request.form.get('password', ''),
            'confirm':   request.form.get('confirm', ''),
        }

        # ── Validate ────────────────────────────────────────────────────────
        if not form['full_name'] or len(form['full_name']) < 2:
            errors['full_name'] = 'Full name is required.'
        if not form['company'] or len(form['company']) < 2:
            errors['company'] = 'Company name is required.'
        if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', form['email']):
            errors['email'] = 'Enter a valid email address.'
        if len(form['password']) < 8:
            errors['password'] = 'Password must be at least 8 characters.'
        elif form['password'] != form['confirm']:
            errors['confirm'] = 'Passwords do not match.'

        if not errors:
            try:
                conn = get_db()

                # Check email not already taken
                existing = conn.execute(
                    "SELECT id FROM users WHERE email = ?", (form['email'],)
                ).fetchone()

                if existing:
                    errors['email'] = 'An account with this email already exists.'
                    conn.close()
                else:
                    now = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')

                    # Create org + user in one transaction
                    cur = conn.cursor()
                    cur.execute(
                        "INSERT INTO organizations (name, created_at) VALUES (?, ?)",
                        (form['company'], now)
                    )
                    org_id = cur.lastrowid

                    from werkzeug.security import generate_password_hash
                    pw_hash = generate_password_hash(form['password'])
                    cur.execute(
                        """INSERT INTO users
                           (org_id, email, password_hash, is_admin, created_at)
                           VALUES (?, ?, ?, 1, ?)""",
                        (org_id, form['email'], pw_hash, now)
                    )
                    user_id = cur.lastrowid
                    conn.commit()
                    conn.close()

                    # Log in immediately
                    user = load_user(user_id)
                    login_user(user, remember=True)
                    return redirect(url_for('dashboard'))

            except Exception as e:
                print(f'[ERROR] register: {e}')
                errors['general'] = 'Registration failed — please try again.'

    return render_template('register.html', errors=errors, form=form)


# ============================================================================
# PUBLIC ROUTES
# ============================================================================

@app.route('/')
def index():
    """Public landing page"""
    return render_template('index.html')


# ============================================================================
# DASHBOARD (protected)
# ============================================================================

@app.route('/dashboard')
@login_required
def dashboard():
    """Main authenticated dashboard"""
    conn = get_db()

    targets = conn.execute(
        """SELECT * FROM targets
           WHERE org_id = ?
           ORDER BY added_at DESC""",
        (current_user.org_id,)
    ).fetchall()

    scans = conn.execute(
        """SELECT * FROM scans
           WHERE org_id = ?
           ORDER BY id DESC
           LIMIT 20""",
        (current_user.org_id,)
    ).fetchall()

    conn.close()

    return render_template(
        'dashboard.html',
        user=current_user,
        targets=[dict(t) for t in targets],
        scans=[dict(s) for s in scans],
    )


# ============================================================================
# TARGET MANAGEMENT (protected)
# ============================================================================

@app.route('/targets/add', methods=['POST'])
@login_required
@limiter.limit("20 per hour")
def add_target():
    domain = request.form.get('domain', '').strip()
    if not domain:
        return redirect(url_for('dashboard'))

    try:
        safe_domain = validate_scan_target(domain)
    except ValidationError as e:
        # Return to dashboard with error flag
        return redirect(url_for('dashboard') + '?error=' + str(e))

    try:
        conn = get_db()
        conn.execute(
            """INSERT OR IGNORE INTO targets
               (org_id, domain, added_at, status)
               VALUES (?, ?, ?, 'pending')""",
            (current_user.org_id, safe_domain,
             datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'))
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] add_target: {e}')

    return redirect(url_for('dashboard'))


@app.route('/targets/delete/<int:target_id>', methods=['POST'])
@login_required
def delete_target(target_id):
    try:
        conn = get_db()
        # Only delete if it belongs to this org
        conn.execute(
            "DELETE FROM targets WHERE id = ? AND org_id = ?",
            (target_id, current_user.org_id)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] delete_target: {e}')

    return redirect(url_for('dashboard'))


# ============================================================================
# SCAN API (protected)
# ============================================================================

@app.route('/run-scan', methods=['POST'])
@login_required
@limiter.limit("5 per minute")
def run_scan():
    """Start a security scan — requires authentication"""
    data      = request.get_json() or {}
    target    = data.get('target_url', '').strip()
    target_id = data.get('target_id')   # optional — links scan to saved target

    if not target:
        return jsonify({"error": "No target provided"}), 400

    try:
        safe_target = validate_scan_target(target)
    except ValidationError as e:
        return jsonify({"error": str(e)}), 400

    task = celery_app.send_task(
        'tasks.execute_security_scan',
        args=[safe_target, None, current_user.org_id, target_id]
    )

    return jsonify({
        "status":   "pending",
        "task_id":  task.id,
        "org_id":   current_user.org_id,
    })


@app.route('/status/<task_id>')
@login_required
@limiter.limit("120 per minute")
def get_status(task_id):
    result = celery_app.AsyncResult(task_id)

    if result.state == 'PENDING':
        return jsonify({
            'state': 'PENDING', 'progress': 0,
            'status_message': 'Waiting to start…', 'logs': []
        })

    elif result.state == 'PROGRESS':
        info = result.info or {}
        return jsonify({
            'state':          'PROGRESS',
            'progress':       info.get('progress', 0),
            'status_message': info.get('status', 'Running…'),
            'logs':           info.get('logs', [])
        })

    elif result.state == 'SUCCESS':
        data = result.result or {}
        return jsonify({
            'state':          'SUCCESS',
            'progress':       100,
            'status_message': 'Scan completed!',
            'results':        data.get('results', {}),
            'pdf_filename':   data.get('pdf_filename'),
            'logs':           data.get('logs', [])
        })

    elif result.state == 'FAILURE':
        return jsonify({
            'state':          'FAILURE',
            'progress':       0,
            'status_message': 'Scan failed',
            'error':          str(result.info)
        })

    return jsonify({
        'state': result.state, 'progress': 0,
        'status_message': 'Processing…'
    })


# ============================================================================
# HISTORY API (protected)
# ============================================================================

@app.route('/api/history')
@login_required
@limiter.limit("30 per minute")
def get_history():
    """Returns scan history for the current user's org"""
    try:
        conn  = get_db()
        rows  = conn.execute(
            """SELECT target, date, risk_level, risk_score,
                      findings_count, pdf_filename
               FROM scans
               WHERE org_id = ?
               ORDER BY id DESC
               LIMIT 20""",
            (current_user.org_id,)
        ).fetchall()
        conn.close()
        return jsonify([dict(r) for r in rows])
    except Exception as e:
        print(f'[ERROR] history: {e}')
        return jsonify([])


# ============================================================================
# DOWNLOAD (protected)
# ============================================================================

@app.route('/download/<filename>')
@login_required
@limiter.limit("20 per minute")
def download_report(filename):
    try:
        safe_name = validate_filename(filename)
        if not safe_name.endswith('.pdf'):
            safe_name += '.pdf'

        file_path = os.path.join(REPORTS_DIR, safe_name)
        if not os.path.exists(file_path):
            return jsonify({"error": "Report not found"}), 404

        # Verify the scan belongs to this org before serving
        conn = get_db()
        row  = conn.execute(
            "SELECT id FROM scans WHERE pdf_filename = ? AND org_id = ?",
            (safe_name, current_user.org_id)
        ).fetchone()
        conn.close()

        if not row:
            return jsonify({"error": "Access denied"}), 403

        return send_file(
            file_path,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=safe_name,
        )

    except ValidationError:
        return jsonify({"error": "Invalid filename"}), 400
    except Exception as e:
        print(f'[ERROR] download: {e}')
        return jsonify({"error": "Download failed"}), 500


# ============================================================================
# CONTACT (public — lead capture on landing page)
# ============================================================================

@app.route('/api/contact', methods=['POST'])
@limiter.limit("5 per hour")
def submit_contact():
    try:
        data = request.get_json() or {}

        full_name = data.get('full_name', '').strip()
        company   = data.get('company', '').strip()
        email     = data.get('email', '').strip()
        phone     = data.get('phone', '').strip()
        service   = data.get('service_interest', '').strip()
        message   = data.get('message', '').strip()

        if not all([full_name, company, email, message]):
            return jsonify({"error": "Missing required fields"}), 400

        if len(message) > 1000:
            return jsonify({"error": "Message too long"}), 400

        if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
            return jsonify({"error": "Invalid email address"}), 400

        conn = get_db()
        conn.execute(
            """INSERT INTO contacts
               (full_name, company, email, phone, service_interest, message, submitted_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (full_name, company, email, phone, service,
             message, datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'))
        )
        conn.commit()
        conn.close()

        return jsonify({"status": "success",
                        "message": "Thank you! We'll contact you soon."})

    except Exception as e:
        print(f'[ERROR] contact: {e}')
        return jsonify({"error": "Submission failed"}), 500


# ============================================================================
# ADMIN (HTTP Basic Auth — internal use only)
# ============================================================================

def _check_admin_auth(username, password):
    return username == _admin_user and password == _admin_pass


def _requires_admin_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not _check_admin_auth(auth.username, auth.password):
            return Response(
                'Admin authentication required', 401,
                {'WWW-Authenticate': 'Basic realm="Admin"'}
            )
        return f(*args, **kwargs)
    return decorated


@app.route('/admin/contacts')
@_requires_admin_auth
def admin_contacts():
    try:
        conn     = get_db()
        contacts = conn.execute(
            "SELECT * FROM contacts ORDER BY submitted_at DESC"
        ).fetchall()
        conn.close()

        rows_html = ''.join([
            f"<tr>"
            f"<td>{escape(str(c['submitted_at']))}</td>"
            f"<td>{escape(str(c['full_name']))}</td>"
            f"<td>{escape(str(c['company']))}</td>"
            f"<td>{escape(str(c['email']))}</td>"
            f"<td>{escape(str(c['message'])[:100])}</td>"
            f"</tr>"
            for c in contacts
        ])

        return f"""<!DOCTYPE html>
<html><head><title>Contacts</title>
<style>
  body{{font-family:Arial;padding:20px;background:#0a0a0a;color:white}}
  table{{width:100%;border-collapse:collapse;margin-top:20px}}
  th,td{{padding:12px;border:1px solid #333;text-align:left}}
  th{{background:#dc2626;color:white}}
  tr:hover{{background:#1a1a1a}}
</style></head>
<body>
<h1>Contact Submissions ({len(contacts)})</h1>
<table>
  <tr><th>Date</th><th>Name</th><th>Company</th><th>Email</th><th>Message</th></tr>
  {rows_html}
</table></body></html>"""

    except Exception as e:
        return f"<h1>Error: {escape(str(e))}</h1>", 500


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({"error": "Rate limit exceeded — slow down"}), 429


@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Not found"}), 404


@app.errorhandler(500)
def internal_error(e):
    # Never leak internal details to client
    print(f'[ERROR] 500: {e}')
    return jsonify({"error": "Internal server error"}), 500


# ============================================================================
# RUN
# ============================================================================

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)