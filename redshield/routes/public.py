"""
RedShield Compliance OS — Public Routes
Landing page, contact form submission.
"""

import re
from datetime import datetime

from flask import (Blueprint, render_template, request, jsonify,
                   current_app)

public_bp = Blueprint('public', __name__)


def _get_db():
    import sqlite3
    conn = sqlite3.connect(current_app.config['DB_PATH'])
    conn.row_factory = sqlite3.Row
    return conn


@public_bp.route('/')
def index():
    return render_template('index.html')


@public_bp.route('/contact')
def contact_page():
    return render_template('contact.html')


@public_bp.route('/api/contact', methods=['POST'])
def submit_contact():
    try:
        data = request.get_json() or {}

        full_name = data.get('full_name', '').strip()
        company   = data.get('company',   '').strip()
        email     = data.get('email',     '').strip()
        phone     = data.get('phone',     '').strip()
        service   = data.get('service_interest', '').strip()
        message   = data.get('message',   '').strip()

        if not all([full_name, company, email, message]):
            return jsonify({"error": "Missing required fields"}), 400
        if len(message) > 1000:
            return jsonify({"error": "Message too long"}), 400
        if not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
            return jsonify({"error": "Invalid email address"}), 400

        conn = _get_db()
        conn.execute(
            """INSERT INTO contacts
               (full_name, company, email, phone, service_interest, message, submitted_at)
               VALUES (?,?,?,?,?,?,?)""",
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
