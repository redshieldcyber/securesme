import sqlite3
import os

DB_PATH = '/app/data/redshield.db'

os.makedirs('/app/data', exist_ok=True)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    # Create table with ALL required columns
    c.execute('''CREATE TABLE IF NOT EXISTS scans
                (id INTEGER PRIMARY KEY AUTOINCREMENT,
                 target TEXT NOT NULL,
                 date TEXT NOT NULL,
                 risk_level TEXT,
                 risk_score INTEGER DEFAULT 0,
                 findings_count INTEGER DEFAULT 0,
                 results_json TEXT,
                 pdf_filename TEXT)''')
    
    # Check if pdf_filename column exists (for existing databases)
    c.execute("PRAGMA table_info(scans)")
    columns = [col[1] for col in c.fetchall()]
    
    if 'pdf_filename' not in columns:
        print("⚠️  Adding missing pdf_filename column...")
        c.execute("ALTER TABLE scans ADD COLUMN pdf_filename TEXT")
    
    if 'results_json' not in columns:
        print("⚠️  Adding missing results_json column...")
        c.execute("ALTER TABLE scans ADD COLUMN results_json TEXT")
    
    conn.commit()
    conn.close()
    print(f"✅ Database initialized at {DB_PATH}")
    print(f"   Columns: {', '.join(columns)}")

if __name__ == "__main__":
    init_db()