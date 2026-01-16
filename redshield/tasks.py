import os
import sqlite3
import json
from celery import Celery
from scanner import RedShieldScanner # Fixed import name
from pdf_generator import VulnerabilityReportGenerator

REDIS_URL = os.getenv('REDIS_URL', 'redis://redis:6379/0')
DB_PATH = '/app/data/redshield.db'
REPORTS_DIR = '/app/data/reports'

celery = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

@celery.task(name='tasks.execute_security_scan', bind=True)
def execute_security_scan(self, target):
    try:
        # Initialize Database within worker
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS scans 
            (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, date TEXT, 
             risk_level TEXT, risk_score INTEGER, findings_count INTEGER, pdf_filename TEXT)''')
        conn.commit()

        # Update progress callback
        def progress_update(p, s, l):
            self.update_state(state='PROGRESS', meta={'progress': p, 'status': s, 'logs': l})

        #scanner = RedShieldScanner(target, progress_callback=progress_update)
        scanner = RedShieldScanner(target, progress_callback=lambda p, s, l: self.update_state(
            state='PROGRESS',
            meta={'progress': p, 'status': s, 'logs': l} # 'l' is the log list
        ))
        results = scanner.run_full_scan()
    
        score = results.get('risk_score', 0)
        level = "CRITICAL" if score >= 75 else "HIGH" if score >= 45 else "MEDIUM" if score >= 15 else "LOW"

        # Generate PDF
        pdf_filename = ""
        try:
            timestamp = results['scan_date'].replace(' ', '_').replace(':', '-')
            safe_target = "".join(x for x in target if x.isalnum())
            pdf_filename = f"report_{safe_target}_{timestamp}.pdf"
            pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
            
            progress_update(95, 'Generating PDF report...', results.get('logs', []))
            
            report_gen = VulnerabilityReportGenerator(results, pdf_path)
            report_gen.generate()
        except Exception as e:
            print(f"PDF Error: {e}")

        c.execute("INSERT INTO scans (target, date, risk_level, risk_score, findings_count, pdf_filename) VALUES (?, ?, ?, ?, ?, ?)",
                  (results['target'], results['scan_date'], level, score, len(results.get('findings', [])), pdf_filename))
        conn.commit()
        conn.close()
        
        return results    
    except Exception as e:
        return {"error": str(e), "status": "failed"}