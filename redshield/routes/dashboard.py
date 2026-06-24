"""
RedShield Compliance OS — Dashboard Routes
Handles: main dashboard, target management, scan execution,
         scan status polling, asset discovery API, scan usage.
"""

import json
from datetime import datetime

from flask import (Blueprint, render_template, redirect, url_for,
                   request, jsonify, current_app)
from flask_login import login_required, current_user

from validators import validate_scan_target, ValidationError

dashboard_bp = Blueprint('dashboard', __name__)


def _get_db():
    import sqlite3
    conn = sqlite3.connect(current_app.config['DB_PATH'])
    conn.row_factory = sqlite3.Row
    return conn


def _celery():
    from celery import Celery
    return Celery('tasks', broker=current_app.config['REDIS_URL'],
                  backend=current_app.config['REDIS_URL'])


# =============================================================================
# MAIN DASHBOARD
# =============================================================================

@dashboard_bp.route('/dashboard')
@login_required
def dashboard():
    conn    = _get_db()
    targets = conn.execute(
        "SELECT * FROM targets WHERE org_id=? ORDER BY added_at DESC",
        (current_user.org_id,)
    ).fetchall()
    scans   = conn.execute(
        "SELECT * FROM scans WHERE org_id=? ORDER BY id DESC LIMIT 20",
        (current_user.org_id,)
    ).fetchall()
    conn.close()

    return render_template(
        'dashboard.html',
        user=current_user,
        targets=[dict(t) for t in targets],
        scans=[dict(s) for s in scans],
        plan=current_user.plan,
        plan_label=current_user.plan_label,
        is_pro=current_user.is_pro,
        is_paid=current_user.is_paid,
        scan_limit=current_user.scan_limit,
        stripe_key=current_app.config.get('STRIPE_PUBLISHABLE_KEY', ''),
    )


# =============================================================================
# TARGET MANAGEMENT
# =============================================================================

@dashboard_bp.route('/targets/add', methods=['POST'])
@login_required
def add_target():
    domain = request.form.get('domain', '').strip()
    if not domain:
        return redirect(url_for('dashboard.dashboard'))
    try:
        safe_domain = validate_scan_target(domain)
    except ValidationError as e:
        return redirect(url_for('dashboard.dashboard') + '?error=' + str(e))
    try:
        conn = _get_db()
        conn.execute(
            """INSERT OR IGNORE INTO targets (org_id, domain, added_at, status)
               VALUES (?,?,?,'pending')""",
            (current_user.org_id, safe_domain,
             datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'))
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] add_target: {e}')
    return redirect(url_for('dashboard.dashboard'))


@dashboard_bp.route('/targets/delete/<int:target_id>', methods=['POST'])
@login_required
def delete_target(target_id):
    try:
        conn = _get_db()
        conn.execute(
            "DELETE FROM targets WHERE id=? AND org_id=?",
            (target_id, current_user.org_id)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f'[ERROR] delete_target: {e}')
    return redirect(url_for('dashboard.dashboard'))


# =============================================================================
# SCAN API
# =============================================================================

@dashboard_bp.route('/run-scan', methods=['POST'])
@login_required
def run_scan():
    data      = request.get_json() or {}
    target    = data.get('target_url', '').strip()
    target_id = data.get('target_id')

    if not target:
        return jsonify({"error": "No target provided"}), 400

    # Free-tier daily sub-limit
    if not current_user.is_paid:
        try:
            today = datetime.utcnow().strftime('%Y-%m-%d')
            conn  = _get_db()
            row   = conn.execute(
                "SELECT COUNT(*) as cnt FROM scans WHERE org_id=? AND date LIKE ?",
                (current_user.org_id, today + '%')
            ).fetchone()
            conn.close()
            if (row['cnt'] if row else 0) >= 10:
                return jsonify({
                    "error":       "rate_limited",
                    "title":       "Daily Scan Limit Reached",
                    "message":     "Free plan allows 10 scans/day. Upgrade for 100/day.",
                    "limit":       10,
                    "is_paid":     False,
                    "upgrade_url": "/billing",
                }), 429
        except Exception as e:
            print(f'[WARNING] Free-tier limit check failed: {e}')

    try:
        safe_target = validate_scan_target(target)
    except ValidationError as e:
        return jsonify({"error": str(e)}), 400

    celery_app = _celery()
    task = celery_app.send_task(
        'tasks.execute_security_scan',
        args=[safe_target, None, current_user.org_id,
              target_id, current_user.plan]
    )
    return jsonify({"status": "pending", "task_id": task.id,
                    "org_id": current_user.org_id})


@dashboard_bp.route('/status/<task_id>')
@login_required
def get_status(task_id):
    celery_app = _celery()
    result     = celery_app.AsyncResult(task_id)

    if result.state == 'PENDING':
        return jsonify({'state': 'PENDING', 'progress': 0,
                        'status_message': 'Waiting to start…', 'logs': []})
    elif result.state == 'PROGRESS':
        info = result.info or {}
        return jsonify({'state': 'PROGRESS',
                        'progress': info.get('progress', 0),
                        'status_message': info.get('status', 'Running…'),
                        'logs': info.get('logs', [])})
    elif result.state == 'SUCCESS':
        data = result.result or {}
        return jsonify({'state': 'SUCCESS', 'progress': 100,
                        'status_message': 'Scan completed!',
                        'results': data.get('results', {}),
                        'pdf_filename': data.get('pdf_filename'),
                        'logs': data.get('logs', [])})
    elif result.state == 'FAILURE':
        return jsonify({'state': 'FAILURE', 'progress': 0,
                        'status_message': 'Scan failed',
                        'error': str(result.info)})
    return jsonify({'state': result.state, 'progress': 0,
                    'status_message': 'Processing…'})


# =============================================================================
# USAGE + HISTORY APIs
# =============================================================================

@dashboard_bp.route('/api/scan-usage')
@login_required
def scan_usage():
    try:
        today = datetime.utcnow().strftime('%Y-%m-%d')
        conn  = _get_db()
        row   = conn.execute(
            "SELECT COUNT(*) as cnt FROM scans WHERE org_id=? AND date LIKE ?",
            (current_user.org_id, today + '%')
        ).fetchone()
        conn.close()
        used  = row['cnt'] if row else 0
        limit = current_user.scan_limit
        return jsonify({
            'used': used, 'limit': limit,
            'remaining': max(0, limit - used),
            'plan': current_user.plan,
            'plan_label': current_user.plan_label,
            'pct': min(100, int((used / max(limit, 1)) * 100)),
        })
    except Exception as e:
        print(f'[ERROR] scan_usage: {e}')
        return jsonify({'used': 0, 'limit': 10, 'remaining': 10,
                        'plan': 'free', 'plan_label': 'Free', 'pct': 0})


@dashboard_bp.route('/api/history')
@login_required
def get_history():
    try:
        conn = _get_db()
        rows = conn.execute(
            """SELECT target, date, risk_level, risk_score,
                      findings_count, pdf_filename
               FROM scans WHERE org_id=? ORDER BY id DESC LIMIT 20""",
            (current_user.org_id,)
        ).fetchall()
        conn.close()
        return jsonify([dict(r) for r in rows])
    except Exception as e:
        print(f'[ERROR] history: {e}')
        return jsonify([])


# =============================================================================
# ASSETS API (pro feature)
# =============================================================================

@dashboard_bp.route('/api/assets/<int:target_id>')
@login_required
def get_assets(target_id):
    if not current_user.is_pro:
        return jsonify({"error": "Pro plan required", "upgrade": True}), 403
    try:
        conn = _get_db()
        t = conn.execute(
            "SELECT id FROM targets WHERE id=? AND org_id=?",
            (target_id, current_user.org_id)
        ).fetchone()
        if not t:
            conn.close()
            return jsonify({"error": "Target not found"}), 404

        rows = conn.execute(
            """SELECT subdomain, ip, status_code, tech_stack, title, last_seen
               FROM assets WHERE target_id=? AND org_id=?
               ORDER BY status_code ASC, subdomain ASC""",
            (target_id, current_user.org_id)
        ).fetchall()
        conn.close()

        assets = []
        for r in rows:
            d = dict(r)
            try:    d['tech_stack'] = json.loads(d['tech_stack'] or '[]')
            except: d['tech_stack'] = []
            assets.append(d)
        return jsonify(assets)
    except Exception as e:
        print(f'[ERROR] get_assets: {e}')
        return jsonify({"error": "Failed to fetch assets"}), 500


# =============================================================================
# DOWNLOAD
# =============================================================================

@dashboard_bp.route('/download/<filename>')
@login_required
def download_report(filename):
    import os
    from flask import send_file
    from validators import validate_filename, ValidationError as VE
    try:
        safe_name = validate_filename(filename)
        file_path = os.path.join(current_app.config['REPORTS_DIR'], safe_name)
        if not os.path.exists(file_path):
            return jsonify({"error": "Report not found"}), 404

        conn = _get_db()
        row  = conn.execute(
            "SELECT id FROM scans WHERE pdf_filename=? AND org_id=?",
            (safe_name, current_user.org_id)
        ).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Access denied"}), 403

        return send_file(file_path, mimetype='application/pdf',
                         as_attachment=True, download_name=safe_name)
    except VE:
        return jsonify({"error": "Invalid filename"}), 400
    except Exception as e:
        print(f'[ERROR] download: {e}')
        return jsonify({"error": "Download failed"}), 500
