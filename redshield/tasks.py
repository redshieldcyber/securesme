import os
import sqlite3
import json
from celery import Celery
from scanner import RedShieldScanner

# REDIS_URL comes from Docker Compose environment variables
REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379/0')
DB_PATH = '/app/data/redshield.db'
celery = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

@celery.task(name='tasks.execute_security_scan')
def execute_security_scan(target):
    try:
        scanner = RedShieldScanner(target)
        results = scanner.run_full_scan()
    
        # Determine risk level for the database
        score = results.get('risk_score', 0)
        level = "LOW"
        if score >= 75: level = "CRITICAL"
        elif score >= 45: level = "HIGH"
        elif score >= 15: level = "MEDIUM"

        # Persistence Logic
        os.makedirs('/app/data', exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS scans
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                      target TEXT, date TEXT, risk_level TEXT, 
                      risk_score INTEGER, findings_count INTEGER)''')
        
        c.execute("""INSERT INTO scans (target, date, risk_level, risk_score, findings_count) 
                     VALUES (?, ?, ?, ?, ?)""",
                  (results['target'], results['scan_date'], level, score, 
                   len(results.get('findings', []))))
        conn.commit()
        conn.close()
        
        return results    

    except Exception as e:
        return {"error": str(e), "status": "failed"}