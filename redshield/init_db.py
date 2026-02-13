"""
RedShield Cyber - Database Initialisation
Run once on first deploy, safe to re-run (CREATE TABLE IF NOT EXISTS).
Creates tables and seeds the first admin user from env vars.
"""

import os
import sys
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash

DB_PATH  = '/app/data/redshield.db'
DATA_DIR = '/app/data'

os.makedirs(DATA_DIR, exist_ok=True)


# ============================================================================
# SCHEMA
# ============================================================================

SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    name                   TEXT    NOT NULL,
    created_at             TEXT    NOT NULL,
    plan                   TEXT    NOT NULL DEFAULT 'free',
    plan_expires_at        TEXT,
    stripe_customer_id     TEXT,
    stripe_subscription_id TEXT,
    paid_at                TEXT,
    payment_ref            TEXT
);

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id        INTEGER NOT NULL,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    is_admin      INTEGER DEFAULT 1,
    created_at    TEXT    NOT NULL,
    FOREIGN KEY (org_id) REFERENCES organizations(id)
);

CREATE TABLE IF NOT EXISTS targets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL,
    domain       TEXT    NOT NULL,
    added_at     TEXT    NOT NULL,
    last_scanned TEXT,
    last_risk    TEXT,
    status       TEXT    DEFAULT 'pending',
    UNIQUE(org_id, domain),
    FOREIGN KEY (org_id) REFERENCES organizations(id)
);

CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id         INTEGER,
    target_id      INTEGER,
    session_id     TEXT,
    target         TEXT    NOT NULL,
    date           TEXT    NOT NULL,
    risk_level     TEXT,
    risk_score     INTEGER DEFAULT 0,
    findings_count INTEGER DEFAULT 0,
    results_json   TEXT,
    pdf_filename   TEXT,
    FOREIGN KEY (org_id)    REFERENCES organizations(id),
    FOREIGN KEY (target_id) REFERENCES targets(id)
);

CREATE TABLE IF NOT EXISTS assets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL,
    target_id    INTEGER NOT NULL,
    scan_id      INTEGER,
    domain       TEXT    NOT NULL,
    subdomain    TEXT    NOT NULL,
    ip           TEXT,
    status_code  INTEGER,
    tech_stack   TEXT,
    title        TEXT,
    first_seen   TEXT    NOT NULL,
    last_seen    TEXT    NOT NULL,
    UNIQUE(target_id, subdomain),
    FOREIGN KEY (org_id)    REFERENCES organizations(id),
    FOREIGN KEY (target_id) REFERENCES targets(id),
    FOREIGN KEY (scan_id)   REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS contacts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name        TEXT NOT NULL,
    company          TEXT NOT NULL,
    email            TEXT NOT NULL,
    phone            TEXT,
    service_interest TEXT,
    message          TEXT NOT NULL,
    submitted_at     TEXT NOT NULL,
    status           TEXT DEFAULT 'new'
);
"""


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    conn.commit()

    # ── Migrate legacy scans table if it's missing new columns ──
    cur = conn.cursor()
    cur.execute("PRAGMA table_info(scans)")
    existing_cols = {row[1] for row in cur.fetchall()}
    for col, definition in [
        ('org_id',    'INTEGER'),
        ('target_id', 'INTEGER'),
    ]:
        if col not in existing_cols:
            print(f"⚠️  Adding missing column scans.{col} …")
            conn.execute(f"ALTER TABLE scans ADD COLUMN {col} {definition}")

    # -- Migrate organizations table: add plan columns if missing --
    cur.execute("PRAGMA table_info(organizations)")
    org_cols = {row[1] for row in cur.fetchall()}
    for col, defn in [
        ('plan',                   "TEXT NOT NULL DEFAULT 'free'"),
        ('plan_expires_at',        'TEXT'),
        ('stripe_customer_id',     'TEXT'),
        ('stripe_subscription_id', 'TEXT'),
        ('paid_at',                'TEXT'),
        ('payment_ref',            'TEXT'),
    ]:
        if col not in org_cols:
            print(f"[!] Adding column organizations.{col}")
            conn.execute(f"ALTER TABLE organizations ADD COLUMN {col} {defn}")

    # -- Create assets table on pre-existing databases --
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='assets'")
    if not cur.fetchone():
        print("[!] Creating assets table ...")
        conn.execute("""
            CREATE TABLE assets (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id       INTEGER NOT NULL,
                target_id    INTEGER NOT NULL,
                scan_id      INTEGER,
                domain       TEXT    NOT NULL,
                subdomain    TEXT    NOT NULL,
                ip           TEXT,
                status_code  INTEGER,
                tech_stack   TEXT,
                title        TEXT,
                first_seen   TEXT    NOT NULL,
                last_seen    TEXT    NOT NULL,
                UNIQUE(target_id, subdomain)
            )
        """)

    conn.commit()
    conn.close()
    print(f'[OK] Schema ready at {DB_PATH}')


def seed_admin():
    """
    Creates the first org + admin user if no users exist.
    Reads credentials from env vars:
        ADMIN_EMAIL    (required)
        ADMIN_PASSWORD (required)
        ORG_NAME       (optional, default: 'RedShield Cyber')
    """
    admin_email    = os.getenv('ADMIN_EMAIL', '').strip()
    admin_password = os.getenv('ADMIN_PASSWORD', '').strip()
    org_name       = os.getenv('ORG_NAME', 'RedShield Cyber').strip()

    if not admin_email or not admin_password:
        print("⚠️  ADMIN_EMAIL or ADMIN_PASSWORD not set — skipping admin seed.")
        print("    Set both env vars and re-run init_db.py to create the first user.")
        return

    conn = sqlite3.connect(DB_PATH)
    cur  = conn.cursor()

    # Check if any user already exists
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] > 0:
        print("ℹ️  Users already exist — skipping seed.")
        conn.close()
        return

    now = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')

    # Create org
    cur.execute(
        "INSERT INTO organizations (name, created_at) VALUES (?, ?)",
        (org_name, now)
    )
    org_id = cur.lastrowid

    # Create admin user
    pw_hash = generate_password_hash(admin_password)
    cur.execute(
        "INSERT INTO users (org_id, email, password_hash, is_admin, created_at) VALUES (?, ?, ?, 1, ?)",
        (org_id, admin_email.lower(), pw_hash, now)
    )

    conn.commit()
    conn.close()
    print(f"✅ Admin created  →  {admin_email}  (org: {org_name})")


if __name__ == '__main__':
    init_db()
    seed_admin()