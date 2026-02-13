"""
RedShield Cyber - Celery Background Tasks
Week 2 update: scan now linked to org_id and target_id
"""

import os
import sqlite3
import json
from datetime import datetime
from celery import Celery
from scanner import RedShieldScanner
from pdf_generator import VulnerabilityReportGenerator

REDIS_URL   = os.getenv('REDIS_URL', 'redis://redis:6379/0')
DB_PATH     = '/app/data/redshield.db'
REPORTS_DIR = '/app/data/reports'

celery = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)


# ============================================================================
# SCAN TASK
# ============================================================================

@celery.task(name='tasks.execute_security_scan', bind=True)
def execute_security_scan(self, target, session_id=None, org_id=None, target_id=None):
    """
    Execute full security scan pipeline.

    Args:
        target:    Domain to scan (already validated by app.py)
        session_id: Legacy field — kept for backwards compat
        org_id:    Organisation that owns this scan
        target_id: Saved target row — updated with last_scanned on completion
    """
    try:
        self.update_state(
            state='PROGRESS',
            meta={'progress': 0, 'status': 'Starting scan…', 'logs': []}
        )

        def progress_callback(progress, status, logs):
            self.update_state(
                state='PROGRESS',
                meta={'progress': progress, 'status': status, 'logs': logs}
            )

        # ── Run scan ─────────────────────────────────────────────────────────
        scanner = RedShieldScanner(target, progress_callback=progress_callback)
        results = scanner.run_full_scan()

        # Guard: unreachable target returns an error dict
        if results.get('status') == 'failed' or 'error' in results:
            return {
                'status': 'failed',
                'error':  results.get('error', 'Scan failed — target unreachable'),
                'logs':   results.get('logs', [])
            }

        # ── Risk level ────────────────────────────────────────────────────────
        score = results.get('risk_score', 0)
        if score >= 75:
            level = 'CRITICAL'
        elif score >= 45:
            level = 'HIGH'
        elif score >= 15:
            level = 'MEDIUM'
        else:
            level = 'LOW'

        # ── Generate PDF ──────────────────────────────────────────────────────
        pdf_filename = None
        try:
            self.update_state(
                state='PROGRESS',
                meta={'progress': 90, 'status': 'Generating PDF…',
                      'logs': results.get('logs', [])}
            )
            os.makedirs(REPORTS_DIR, exist_ok=True)

            safe_target = ''.join(
                c for c in target if c.isalnum() or c in ('-', '_', '.')
            )[:50]
            timestamp    = results['scan_date'].replace(' ', '_').replace(':', '-')
            pdf_filename = f"report_{safe_target}_{timestamp}.pdf"
            pdf_path     = os.path.join(REPORTS_DIR, pdf_filename)

            gen = VulnerabilityReportGenerator(results, pdf_path)
            if not (gen.generate() and os.path.exists(pdf_path)):
                print('[WARNING] PDF generation failed')
                pdf_filename = None

        except Exception as e:
            print(f'[ERROR] PDF generation: {e}')
            pdf_filename = None

        # ── Save to database ──────────────────────────────────────────────────
        scan_id = None
        try:
            self.update_state(
                state='PROGRESS',
                meta={'progress': 95, 'status': 'Saving results…',
                      'logs': results.get('logs', [])}
            )
            os.makedirs('/app/data', exist_ok=True)
            conn = sqlite3.connect(DB_PATH)
            c    = conn.cursor()

            c.execute(
                """INSERT INTO scans
                   (org_id, target_id, session_id, target, date,
                    risk_level, risk_score, findings_count, results_json, pdf_filename)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    org_id, target_id, session_id,
                    results['target'], results['scan_date'],
                    level, score,
                    len(results.get('findings', [])),
                    json.dumps(results),
                    pdf_filename,
                )
            )
            scan_id = c.lastrowid

            # Update the saved target's last_scanned + last_risk
            if target_id and org_id:
                c.execute(
                    """UPDATE targets
                       SET last_scanned = ?, last_risk = ?, status = 'scanned'
                       WHERE id = ? AND org_id = ?""",
                    (results['scan_date'], level, target_id, org_id)
                )

            conn.commit()
            conn.close()
            print(f'[SUCCESS] Scan saved (ID: {scan_id})')

        except Exception as e:
            print(f'[ERROR] DB save: {e}')

        # ── Final result ──────────────────────────────────────────────────────
        return {
            'status':       'completed',
            'results':      results,
            'pdf_filename': pdf_filename,
            'scan_id':      scan_id,
            'logs':         results.get('logs', [])
        }

    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f'[ERROR] Task failed: {e}')
        return {'status': 'failed', 'error': str(e)}