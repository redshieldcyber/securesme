"""
RedShield Compliance OS — Admin Routes
Handles: super admin dashboard, plan management, org deletion, contact leads.
All views use proper templates — no inline HTML strings.
Protected by HTTP Basic Auth (separate from Flask-Login).
"""

from datetime import datetime
from functools import wraps

from flask import (Blueprint, render_template, redirect, url_for,
                   request, jsonify, Response, current_app)
from markupsafe import escape

admin_bp = Blueprint('admin', __name__)


# =============================================================================
# HTTP BASIC AUTH GUARD
# =============================================================================

def _check_admin_auth(username, password):
    return (username == current_app.config['ADMIN_USER'] and
            password == current_app.config['ADMIN_PASS'])


def _requires_admin_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not _check_admin_auth(auth.username, auth.password):
            return Response(
                'Admin authentication required', 401,
                {'WWW-Authenticate': 'Basic realm="RedShield Admin"'}
            )
        return f(*args, **kwargs)
    return decorated


def _get_db():
    import sqlite3
    conn = sqlite3.connect(current_app.config['DB_PATH'])
    conn.row_factory = sqlite3.Row
    return conn


# =============================================================================
# SUPER ADMIN DASHBOARD
# =============================================================================

@admin_bp.route('/superadmin')
@_requires_admin_auth
def superadmin_dashboard():
    try:
        conn = _get_db()

        orgs = conn.execute("""
            SELECT o.id, o.name, o.plan, o.plan_expires_at,
                   o.stripe_customer_id, o.stripe_subscription_id,
                   o.paid_at, o.payment_ref, o.created_at,
                   COUNT(u.id) as user_count
            FROM organizations o
            LEFT JOIN users u ON u.org_id = o.id
            GROUP BY o.id
            ORDER BY o.created_at DESC
        """).fetchall()

        users = conn.execute("""
            SELECT u.id, u.email, u.org_id, u.is_admin, u.created_at,
                   o.name as org_name, o.plan
            FROM users u
            JOIN organizations o ON u.org_id = o.id
            ORDER BY u.created_at DESC
        """).fetchall()

        scan_counts = conn.execute(
            "SELECT org_id, COUNT(*) as cnt FROM scans GROUP BY org_id"
        ).fetchall()
        scan_map = {r['org_id']: r['cnt'] for r in scan_counts}

        contact_count = conn.execute(
            "SELECT COUNT(*) as cnt FROM contacts"
        ).fetchone()
        conn.close()

        return render_template('admin_dashboard.html',
            orgs=[dict(o) for o in orgs],
            users=[dict(u) for u in users],
            scan_map=scan_map,
            contact_count=contact_count['cnt'] if contact_count else 0,
        )
    except Exception as e:
        return f"<h1>Admin error: {escape(str(e))}</h1>", 500


@admin_bp.route('/superadmin/set-plan', methods=['POST'])
@_requires_admin_auth
def superadmin_set_plan():
    org_id  = request.form.get('org_id', type=int)
    plan    = request.form.get('plan', 'free')
    pay_ref = request.form.get('payment_ref', '').strip()

    valid_plans = ('free', 'starter', 'business', 'compliance')
    if not org_id or plan not in valid_plans:
        return jsonify({"error": "Invalid input"}), 400

    try:
        now  = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        conn = _get_db()
        conn.execute("""
            UPDATE organizations
            SET plan=?,
                paid_at    = CASE WHEN ? != 'free' THEN ? ELSE NULL END,
                payment_ref= CASE WHEN ? != 'free' THEN ? ELSE NULL END
            WHERE id=?
        """, (plan, plan, now, plan,
              pay_ref or f'manual-admin-{now[:10]}', org_id))
        conn.commit()
        conn.close()
        return redirect(url_for('admin.superadmin_dashboard'))
    except Exception as e:
        print(f'[ERROR] superadmin_set_plan: {e}')
        return jsonify({"error": str(e)}), 500


@admin_bp.route('/superadmin/delete-org/<int:org_id>', methods=['POST'])
@_requires_admin_auth
def superadmin_delete_org(org_id):
    try:
        conn = _get_db()
        for table in ('scans', 'targets', 'assets', 'users'):
            conn.execute(f"DELETE FROM {table} WHERE org_id=?", (org_id,))
        conn.execute("DELETE FROM organizations WHERE id=?", (org_id,))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] delete_org: {e}')
    return redirect(url_for('admin.superadmin_dashboard'))


# =============================================================================
# CONTACTS (uses proper template — no more inline HTML)
# =============================================================================

@admin_bp.route('/admin/contacts')
@_requires_admin_auth
def admin_contacts():
    try:
        conn     = _get_db()
        contacts = conn.execute(
            "SELECT * FROM contacts ORDER BY submitted_at DESC"
        ).fetchall()
        conn.close()
        return render_template('admin/contacts.html',
                               contacts=[dict(c) for c in contacts],
                               filter_status='',
                               filter_interest='')
    except Exception as e:
        return f"<h1>Error: {escape(str(e))}</h1>", 500


@admin_bp.route('/admin/contacts/<int:contact_id>/status', methods=['POST'])
@_requires_admin_auth
def contact_update_status(contact_id):
    status = request.form.get('status', 'new')
    valid  = ('new', 'contacted', 'converted', 'closed')
    if status not in valid:
        return jsonify({"error": "Invalid status"}), 400
    try:
        conn = _get_db()
        conn.execute(
            "UPDATE contacts SET status=? WHERE id=?", (status, contact_id)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] contact_update_status: {e}')
    return redirect(url_for('admin.admin_contacts'))


@admin_bp.route('/admin/contacts/<int:contact_id>/note', methods=['POST'])
@_requires_admin_auth
def contact_save_note(contact_id):
    note = request.form.get('note', '').strip()
    try:
        conn = _get_db()
        # Add admin_note column if it doesn't exist (safe migration)
        try:
            conn.execute("ALTER TABLE contacts ADD COLUMN admin_note TEXT")
            conn.commit()
        except Exception:
            pass  # Column already exists
        conn.execute(
            "UPDATE contacts SET admin_note=? WHERE id=?", (note, contact_id)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] contact_save_note: {e}')
    return redirect(url_for('admin.admin_contacts'))


@admin_bp.route('/admin/contacts/<int:contact_id>/delete', methods=['POST'])
@_requires_admin_auth
def contact_delete(contact_id):
    try:
        conn = _get_db()
        conn.execute("DELETE FROM contacts WHERE id=?", (contact_id,))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] contact_delete: {e}')
    return redirect(url_for('admin.admin_contacts'))


# =============================================================================
# USER ROLE MANAGEMENT
# =============================================================================

@admin_bp.route('/superadmin/users')
@_requires_admin_auth
def superadmin_users():
    """List all users with their roles — allows admins to promote/demote."""
    try:
        conn = _get_db()
        users = conn.execute("""
            SELECT u.id, u.email, u.is_admin, u.role, u.created_at,
                   o.name as org_name, o.plan, o.id as org_id
            FROM users u
            JOIN organizations o ON u.org_id = o.id
            ORDER BY o.name, u.email
        """).fetchall()
        conn.close()
        return render_template('admin/users.html',
                               users=[dict(u) for u in users])
    except Exception as e:
        return f"<h1>Error: {escape(str(e))}</h1>", 500


@admin_bp.route('/superadmin/users/<int:user_id>/set-role', methods=['POST'])
@_requires_admin_auth
def superadmin_set_role(user_id):
    """Change a user's compliance role."""
    role = request.form.get('role', 'assessor')
    valid_roles = ('assessor', 'reviewer', 'approver', 'admin')
    if role not in valid_roles:
        return jsonify({'error': 'Invalid role'}), 400
    try:
        conn = _get_db()
        conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] set_role: {e}')
    # Return to referrer or users page
    return redirect(request.referrer or url_for('admin.superadmin_users'))


@admin_bp.route('/superadmin/users/<int:user_id>/delete', methods=['POST'])
@_requires_admin_auth
def superadmin_delete_user(user_id):
    """Remove a user (cannot delete last admin of an org)."""
    try:
        conn = _get_db()
        row = conn.execute("SELECT org_id, is_admin FROM users WHERE id=?",
                           (user_id,)).fetchone()
        if row and row['is_admin']:
            count = conn.execute(
                "SELECT COUNT(*) FROM users WHERE org_id=? AND is_admin=1",
                (row['org_id'],)
            ).fetchone()[0]
            if count <= 1:
                conn.close()
                return jsonify({'error': 'Cannot delete the last admin of an organisation'}), 400
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] delete_user: {e}')
    return redirect(url_for('admin.superadmin_users'))
