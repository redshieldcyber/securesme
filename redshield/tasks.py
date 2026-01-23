import os
import sqlite3
import json
from celery import Celery

from scanner import RedShieldScanner 
from pdf_generator import VulnerabilityReportGenerator

# REDIS_URL comes from Docker Compose environment variables
REDIS_URL = os.getenv('REDIS_URL', 'redis://redis:6379/0')
DB_PATH = '/app/data/redshield.db'
REPORTS_DIR = '/app/data/reports'

# NOTE: Variable name 'celery' must match the command in docker-compose
celery = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

@celery.task(name='tasks.execute_security_scan', bind=True)
def execute_security_scan(self, target):
    try:
        # Update progress: Starting
        self.update_state(
            state='PROGRESS',
            meta={'progress': 0, 'status': 'Initializing scan...', 'logs': []}
        )
        
        # Helper callback to pass logs to Celery state
        def progress_callback(p, s, l):
            self.update_state(
                state='PROGRESS',
                meta={'progress': p, 'status': s, 'logs': l}
            )

        scanner = RedShieldScanner(target, progress_callback=progress_callback)
        results = scanner.run_full_scan()
    
        # Determine risk level for the database
        score = results.get('risk_score', 0)
        level = "LOW"
        if score >= 75: level = "CRITICAL"
        elif score >= 45: level = "HIGH"
        elif score >= 15: level = "MEDIUM"

        # Update progress: Saving results
        self.update_state(
            state='PROGRESS',
            meta={
                'progress': 90,
                'status': 'Saving scan results to database...',
                'logs': results.get('logs', [])
            }
        )

        # Persistence Logic
        os.makedirs('/app/data', exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS scans
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                      target TEXT, date TEXT, risk_level TEXT, 
                      risk_score INTEGER, findings_count INTEGER,
                      pdf_filename TEXT)''')
        
        # Generate PDF filename
        pdf_filename = None
        pdf_path = None

        try:
            os.makedirs(REPORTS_DIR, exist_ok=True)
            safe_target = "".join(c for c in target if c.isalnum() or c in ('-', '_', '.'))
            safe_target = safe_target[:50]
            timestamp = results['scan_date'].replace(' ', '_').replace(':', '-')
            pdf_filename = f"report_{safe_target}_{timestamp}.pdf"
            pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
            
            self.update_state(
                state='PROGRESS',
                meta={
                    'progress': 95,
                    'status': 'Generating PDF report...',
                    'logs': results.get('logs', [])
                }
            )
            
            report_gen = VulnerabilityReportGenerator(results, pdf_path)
            if report_gen.generate():
                # Verify file was created
                if os.path.exists(pdf_path):
                    file_size = os.path.getsize(pdf_path)
                    print(f"[âœ“] PDF generated successfully: {pdf_filename} ({file_size} bytes)")
                    results['pdf_filename'] = pdf_filename
                else:
                    print(f"[!] PDF generation claimed success but file doesn't exist")
                    pdf_filename = None
            else:
                print(f"[!] PDF generation failed")
                pdf_filename = None                
        except Exception as e:
            print(f"[!] Report generation error: {e}")
            import traceback
            traceback.print_exc()
            pdf_filename = None 
        
        # --- Persistence Logic (Fixed) ---
        os.makedirs('/app/data', exist_ok=True)

        # Save to database with pdf_filename
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        # Ensure table exists with all column
        c.execute('''CREATE TABLE IF NOT EXISTS scans
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                      target TEXT, date TEXT, risk_level TEXT, 
                      risk_score INTEGER, findings_count INTEGER,
                      results_json TEXT, pdf_filename TEXT)''')

        # Insert with results_json AND pdf_filename
        c.execute("""INSERT INTO scans (target, date, risk_level, risk_score, findings_count, results_json, pdf_filename) 
                    VALUES (?, ?, ?, ?, ?, ?, ?)""", # <--- Added the 7th Question Mark
                (results['target'], results['scan_date'], level, score, 
                len(results.get('findings', [])), json.dumps(results), pdf_filename))
        scan_id = c.lastrowid
        conn.commit()
        conn.close()
        print(f"[✓] Scan saved to database (ID: {scan_id})")
        print(f"[✓] PDF filename in DB: {pdf_filename}")

    
        # Final update
        self.update_state(
            state='PROGRESS',
            meta={
                'progress': 100,
                'status': 'Scan completed successfully!',
                'logs': results.get('logs', [])
            }
        )
        
        return results    

    except Exception as e:
        print(f"[!] Scan error: {str(e)}")
        import traceback
        traceback.print_exc()
        return {"error": str(e), "status": "failed"}