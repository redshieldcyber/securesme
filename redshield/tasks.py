"""
RedShield Cyber - Celery Background Tasks
Clean, reliable scan execution
"""

import os
import sqlite3
import json
from celery import Celery
from scanner import RedShieldScanner 
from pdf_generator import VulnerabilityReportGenerator

# Configuration
REDIS_URL = os.getenv('REDIS_URL', 'redis://redis:6379/0')
DB_PATH = '/app/data/redshield.db'
REPORTS_DIR = '/app/data/reports'

# Celery app
celery = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

# ====================================================================================
# SCAN TASK
# ====================================================================================

@celery.task(name='tasks.execute_security_scan', bind=True)
def execute_security_scan(self, target, session_id=None):
    """
    Execute security scan
    
    Args:
        target: Domain to scan
        session_id: Client session ID for history tracking
    
    Returns:
        dict with results, pdf_filename, logs
    """
    
    try:
        # Initialize
        self.update_state(
            state='PROGRESS',
            meta={'progress': 0, 'status': 'Starting scan...', 'logs': []}
        )
        
        # Progress callback
        def progress_callback(progress, status, logs):
            self.update_state(
                state='PROGRESS',
                meta={'progress': progress, 'status': status, 'logs': logs}
            )
        
        # Run scan
        scanner = RedShieldScanner(target, progress_callback=progress_callback)
        results = scanner.run_full_scan()
        
        # Guard: scanner returns {"error": ..., "status": "failed"} if target is unreachable
        if results.get('status') == 'failed' or 'error' in results:
            return {
                'status': 'failed',
                'error': results.get('error', 'Scan failed'),
                'logs': results.get('logs', [])
            }
        
        # Calculate risk level
        score = results.get('risk_score', 0)
        if score >= 75:
            level = "CRITICAL"
        elif score >= 45:
            level = "HIGH"
        elif score >= 15:
            level = "MEDIUM"
        else:
            level = "LOW"
        
        # Generate PDF
        pdf_filename = None
        try:
            self.update_state(
                state='PROGRESS',
                meta={'progress': 90, 'status': 'Generating PDF...', 'logs': results.get('logs', [])}
            )
            
            os.makedirs(REPORTS_DIR, exist_ok=True)
            
            # Create safe filename
            safe_target = "".join(c for c in target if c.isalnum() or c in ('-', '_', '.'))[:50]
            timestamp = results['scan_date'].replace(' ', '_').replace(':', '-')
            pdf_filename = f"report_{safe_target}_{timestamp}.pdf"
            pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
            
            # Generate PDF
            report_gen = VulnerabilityReportGenerator(results, pdf_path)
            if report_gen.generate() and os.path.exists(pdf_path):
                print(f"[SUCCESS] PDF generated: {pdf_filename}")
            else:
                print(f"[WARNING] PDF generation failed")
                pdf_filename = None
        
        except Exception as e:
            print(f"[ERROR] PDF generation error: {e}")
            pdf_filename = None
        
        # Save to database
        try:
            self.update_state(
                state='PROGRESS',
                meta={'progress': 95, 'status': 'Saving to database...', 'logs': results.get('logs', [])}
            )
            
            os.makedirs('/app/data', exist_ok=True)
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            
            # Ensure table exists
            c.execute('''CREATE TABLE IF NOT EXISTS scans
                        (id INTEGER PRIMARY KEY AUTOINCREMENT,
                         session_id TEXT,
                         target TEXT NOT NULL,
                         date TEXT NOT NULL,
                         risk_level TEXT,
                         risk_score INTEGER DEFAULT 0,
                         findings_count INTEGER DEFAULT 0,
                         results_json TEXT,
                         pdf_filename TEXT)''')
            
            # Insert scan
            c.execute("""INSERT INTO scans 
                        (session_id, target, date, risk_level, risk_score, findings_count, results_json, pdf_filename) 
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                     (session_id, results['target'], results['scan_date'], level, score,
                      len(results.get('findings', [])), json.dumps(results), pdf_filename))
            
            scan_id = c.lastrowid
            conn.commit()
            conn.close()
            
            print(f"[SUCCESS] Scan saved to database (ID: {scan_id})")
        
        except Exception as e:
            print(f"[ERROR] Database save failed: {e}")
        
        # Final state
        self.update_state(
            state='PROGRESS',
            meta={'progress': 100, 'status': 'Complete!', 'logs': results.get('logs', [])}
        )
        
        # Return complete result
        return {
            'status': 'completed',
            'results': results,
            'pdf_filename': pdf_filename,
            'logs': results.get('logs', [])
        }
    
    except Exception as e:
        print(f"[ERROR] Scan failed: {e}")
        import traceback
        traceback.print_exc()
        return {
            'status': 'failed',
            'error': str(e)
        }