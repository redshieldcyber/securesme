import sqlite3
import os

DB_PATH = '/opt/redshield/redshield.db'

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    # Create table to store scan metadata and full JSON results
    c.execute('''CREATE TABLE IF NOT EXISTS scans
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  target TEXT,
                  date TEXT,
                  risk_level TEXT,
                  risk_score INTEGER,
                  findings_count INTEGER,
                  results_json TEXT)''')
    conn.commit()
    conn.close()
    print(f"✅ Database initialized at {DB_PATH}")

if __name__ == "__main__":
    init_db()