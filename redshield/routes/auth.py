"""
RedShield Compliance OS — Auth Routes
Extracted from monolithic app.py into its own blueprint.
Handles: login, logout, register
"""

import re
from datetime import datetime
from functools import wraps

from flask import (Blueprint, render_template, redirect, url_for,
                   request, current_app)
from flask_login import (LoginManager, UserMixin, login_user,
                         logout_user, login_required, current_user)
from werkzeug.security import check_password_hash, generate_password_hash

auth_bp = Blueprint('auth', __name__)

# ── Login manager — initialised in app factory, configured here ───────────────
login_manager = LoginManager()
login_manager.login_view    = 'auth.login_page'
login_manager.login_message = 'Please log in to access your dashboard.'
login_manager.login_message_category = 'info'


# =============================================================================
# USER MODEL
# =============================================================================

class User(UserMixin):
    def __init__(self, id, email, org_id, org_name, plan='free', role='assessor'):
        self.id       = str(id)
        self.email    = email
        self.org_id   = org_id
        self.org_name = org_name
        self.plan     = plan or 'free'
        self.role     = role or 'assessor'

    @property
    def is_paid(self):
        return self.plan in ('starter', 'business', 'compliance')

    @property
    def is_pro(self):
        """Legacy alias — kept for template compatibility."""
        return self.is_paid

    @property
    def is_admin_role(self):
        return self.role == 'admin'

    @property
    def plan_label(self):
        return {
            'free':       'Free',
            'starter':    'Starter',
            'business':   'Business Audit',
            'compliance': 'Compliance Ready',
        }.get(self.plan, self.plan.title())

    @property
    def scan_limit(self):
        return 100 if self.is_paid else 10


def _get_db():
    """Local import to avoid circular dependency with app factory."""
    import sqlite3
    db_path = current_app.config['DB_PATH']
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


@login_manager.user_loader
def load_user(user_id):
    try:
        conn = _get_db()
        row  = conn.execute(
            """SELECT u.id, u.email, u.org_id, u.role, o.name, o.plan
               FROM users u
               JOIN organizations o ON u.org_id = o.id
               WHERE u.id = ?""",
            (user_id,)
        ).fetchone()
        conn.close()
        if row:
            return User(row['id'], row['email'], row['org_id'],
                        row['name'], row['plan'],
                        row['role'] if row['role'] else 'assessor')
    except Exception as e:
        print(f'[ERROR] load_user: {e}')
    return None


# =============================================================================
# ROUTES
# =============================================================================

@auth_bp.route('/login', methods=['GET', 'POST'])
def login_page():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard.dashboard'))

    error = None
    if request.method == 'POST':
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if not email or not password:
            error = 'Email and password are required.'
        else:
            try:
                conn = _get_db()
                row  = conn.execute(
                    "SELECT id, password_hash FROM users WHERE email = ?",
                    (email,)
                ).fetchone()
                conn.close()

                if row and check_password_hash(row['password_hash'], password):
                    user = load_user(row['id'])
                    login_user(user, remember=True)
                    next_page = request.args.get('next')
                    # Prevent open redirect — only allow relative URLs
                    if next_page and not next_page.startswith('/'):
                        next_page = None
                    return redirect(next_page or url_for('dashboard.dashboard'))
                else:
                    error = 'Invalid email or password.'
            except Exception as e:
                print(f'[ERROR] login: {e}')
                error = 'Login failed — please try again.'

    return render_template('login.html', error=error)


@auth_bp.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('public.index'))


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard.dashboard'))

    errors = {}

    if request.method == 'POST':
        full_name = request.form.get('full_name', '').strip()
        company   = request.form.get('company',   '').strip()
        email     = request.form.get('email',     '').strip().lower()
        password  = request.form.get('password',  '')
        confirm   = request.form.get('confirm',   '')

        if len(full_name) < 2:
            errors['full_name'] = 'Name must be at least 2 characters.'
        if not company:
            errors['company'] = 'Company name is required.'
        if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
            errors['email'] = 'Please enter a valid email address.'
        if len(password) < 8:
            errors['password'] = 'Password must be at least 8 characters.'
        if password != confirm:
            errors['confirm'] = 'Passwords do not match.'

        if not errors:
            try:
                conn = _get_db()
                existing = conn.execute(
                    "SELECT id FROM users WHERE email = ?", (email,)
                ).fetchone()

                if existing:
                    errors['email'] = 'An account with this email already exists.'
                    conn.close()
                else:
                    now     = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
                    pw_hash = generate_password_hash(password)
                    cur     = conn.cursor()

                    cur.execute(
                        "INSERT INTO organizations (name, created_at, plan) VALUES (?,?,'free')",
                        (company, now)
                    )
                    org_id = cur.lastrowid
                    cur.execute(
                        """INSERT INTO users (org_id, email, password_hash, is_admin, created_at)
                           VALUES (?,?,?,1,?)""",
                        (org_id, email, pw_hash, now)
                    )
                    user_id = cur.lastrowid
                    conn.commit()
                    conn.close()

                    user = load_user(user_id)
                    login_user(user, remember=True)
                    return redirect(url_for('dashboard.dashboard'))

            except Exception as e:
                print(f'[ERROR] register: {e}')
                errors['general'] = 'Registration failed — please try again.'

    return render_template('register.html', errors=errors, form=request.form)
