"""
RedShield Compliance OS — Database Initialisation
Run ONCE on first deploy. Safe to re-run (CREATE TABLE IF NOT EXISTS).

Steps:
  1. Creates all core tables
  2. Creates compliance framework tables (framework-agnostic schema)
  3. Seeds admin user from env vars
  4. Seeds CBN + ISO 27001 framework data

Usage:
    python init_db.py
"""

import os
import sys
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash

# ── Path resolution ───────────────────────────────────────────────────────────
# Defaults to ./data/ next to this file so it works locally without any env var.
# In Docker / production, set DB_PATH=/app/data/redshield.db via environment.
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_DEFAULT_DB = os.path.join(_BASE_DIR, 'data', 'redshield.db')

DB_PATH  = os.getenv('DB_PATH', _DEFAULT_DB)
DATA_DIR = os.path.dirname(DB_PATH)

os.makedirs(DATA_DIR, exist_ok=True)


# =============================================================================
# CORE SCHEMA (organizations, users, targets, scans, assets, contacts)
# =============================================================================

CORE_SCHEMA = """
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
    role          TEXT    DEFAULT 'assessor',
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
    status           TEXT DEFAULT 'new',
    admin_note       TEXT
);
"""

# =============================================================================
# FRAMEWORK-AGNOSTIC COMPLIANCE SCHEMA
# =============================================================================

COMPLIANCE_SCHEMA = """
-- Organisation profile (drives framework recommendations)
CREATE TABLE IF NOT EXISTS org_profiles (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id                INTEGER NOT NULL UNIQUE,
    industry              TEXT,
    employee_band         TEXT,
    country               TEXT DEFAULT 'NG',
    handles_payments      INTEGER DEFAULT 0,
    cbn_regulated         INTEGER DEFAULT 0,
    handles_personal_data INTEGER DEFAULT 0,
    uses_cloud            INTEGER DEFAULT 0,
    seeks_iso_cert        INTEGER DEFAULT 0,
    has_security_policy   INTEGER DEFAULT 0,
    has_security_team     INTEGER DEFAULT 0,
    previous_audit        INTEGER DEFAULT 0,
    maturity_baseline     INTEGER DEFAULT 0,
    onboarding_complete   INTEGER DEFAULT 0,
    created_at            TEXT    NOT NULL,
    updated_at            TEXT,
    FOREIGN KEY (org_id) REFERENCES organizations(id)
);

-- Frameworks (CBN, ISO27001, NIST_CSF, PCI_DSS, NDPA, ISO31000…)
CREATE TABLE IF NOT EXISTS frameworks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    code        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL,
    description TEXT,
    issuer      TEXT,
    region      TEXT DEFAULT 'GLOBAL',
    is_active   INTEGER DEFAULT 1,
    sort_order  INTEGER DEFAULT 0
);

-- Domains / sections within a framework
CREATE TABLE IF NOT EXISTS framework_domains (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    framework_id INTEGER NOT NULL,
    code         TEXT    NOT NULL,
    title        TEXT    NOT NULL,
    description  TEXT,
    weight       REAL    NOT NULL DEFAULT 1.0,
    sort_order   INTEGER NOT NULL DEFAULT 0,
    UNIQUE(framework_id, code),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id)
);

-- Controls (the atomic compliance requirement)
CREATE TABLE IF NOT EXISTS framework_controls (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id       INTEGER NOT NULL,
    framework_id    INTEGER NOT NULL,
    ref_code        TEXT    NOT NULL,
    title           TEXT    NOT NULL,
    description     TEXT,
    guidance        TEXT,
    weight          REAL    NOT NULL DEFAULT 1.0,
    is_critical     INTEGER DEFAULT 0,
    maturity_min    INTEGER DEFAULT 1,
    evidence_types  TEXT    DEFAULT '[]',
    industry_tags   TEXT    DEFAULT '["all"]',
    sort_order      INTEGER DEFAULT 0,
    UNIQUE(framework_id, ref_code),
    FOREIGN KEY (domain_id)    REFERENCES framework_domains(id),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id)
);

-- Cross-framework control mappings with confidence scores
CREATE TABLE IF NOT EXISTS control_mappings (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    control_id_a   INTEGER NOT NULL,
    control_id_b   INTEGER NOT NULL,
    confidence     REAL    NOT NULL DEFAULT 1.0,
    mapping_type   TEXT    NOT NULL DEFAULT 'equivalent',
    notes          TEXT,
    created_at     TEXT    NOT NULL,
    UNIQUE(control_id_a, control_id_b),
    FOREIGN KEY (control_id_a) REFERENCES framework_controls(id),
    FOREIGN KEY (control_id_b) REFERENCES framework_controls(id)
);

-- Which frameworks each org is working on
CREATE TABLE IF NOT EXISTS org_frameworks (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL,
    framework_id INTEGER NOT NULL,
    activated_at TEXT    NOT NULL,
    is_primary   INTEGER DEFAULT 0,
    target_date  TEXT,
    UNIQUE(org_id, framework_id),
    FOREIGN KEY (org_id)       REFERENCES organizations(id),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id)
);

-- Compliance assessments (framework-agnostic)
CREATE TABLE IF NOT EXISTS assessments (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    framework_id    INTEGER NOT NULL,
    name            TEXT    NOT NULL,
    assessment_type TEXT    NOT NULL DEFAULT 'annual',
    status          TEXT    NOT NULL DEFAULT 'in_progress',
    overall_score   REAL,
    maturity_level  INTEGER,
    risk_rating     TEXT,
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    completed_at    TEXT,
    submitted_at    TEXT,
    notes           TEXT,
    FOREIGN KEY (org_id)       REFERENCES organizations(id),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id),
    FOREIGN KEY (created_by)   REFERENCES users(id)
);

-- Per-control responses within an assessment
CREATE TABLE IF NOT EXISTS assessment_responses (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id  INTEGER NOT NULL,
    control_id     INTEGER NOT NULL,
    status         TEXT    NOT NULL DEFAULT 'not_assessed',
    score          REAL    DEFAULT 0,
    evidence_note  TEXT,
    assessor_note  TEXT,
    updated_by     INTEGER,
    updated_at     TEXT,
    UNIQUE(assessment_id, control_id),
    FOREIGN KEY (assessment_id) REFERENCES assessments(id),
    FOREIGN KEY (control_id)    REFERENCES framework_controls(id)
);

-- Evidence files
CREATE TABLE IF NOT EXISTS compliance_evidence (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id         INTEGER NOT NULL,
    assessment_id  INTEGER,
    control_id     INTEGER,
    filename       TEXT    NOT NULL,
    original_name  TEXT    NOT NULL,
    file_hash      TEXT,
    file_size      INTEGER,
    file_type      TEXT,
    mime_type      TEXT,
    file_path      TEXT,
    uploaded_by    INTEGER NOT NULL,
    uploaded_at    TEXT    NOT NULL,
    description    TEXT,
    FOREIGN KEY (org_id)        REFERENCES organizations(id),
    FOREIGN KEY (uploaded_by)   REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS evidence_controls (
    evidence_id  INTEGER NOT NULL,
    control_id   INTEGER NOT NULL,
    PRIMARY KEY (evidence_id, control_id),
    FOREIGN KEY (evidence_id) REFERENCES compliance_evidence(id) ON DELETE CASCADE,
    FOREIGN KEY (control_id)  REFERENCES framework_controls(id)  ON DELETE CASCADE
);

-- Compliance gaps (auto-created from non-compliant responses)
CREATE TABLE IF NOT EXISTS compliance_gaps (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id           INTEGER NOT NULL,
    assessment_id    INTEGER NOT NULL,
    control_id       INTEGER NOT NULL,
    framework_id     INTEGER NOT NULL,
    gap_description  TEXT,
    risk_level       TEXT    NOT NULL DEFAULT 'medium',
    remediation_plan TEXT,
    owner            TEXT,
    target_date      TEXT,
    due_date         TEXT,
    reminder_sent    INTEGER DEFAULT 0,
    status           TEXT    NOT NULL DEFAULT 'open',
    resolved_at      TEXT,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT,
    updated_by       INTEGER,
    FOREIGN KEY (org_id)        REFERENCES organizations(id),
    FOREIGN KEY (assessment_id) REFERENCES assessments(id),
    FOREIGN KEY (control_id)    REFERENCES framework_controls(id),
    FOREIGN KEY (framework_id)  REFERENCES frameworks(id)
);

-- Incidents (CBN Appendix VII + generic IR)
CREATE TABLE IF NOT EXISTS compliance_incidents (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id              INTEGER NOT NULL,
    incident_ref        TEXT    NOT NULL,
    title               TEXT    NOT NULL,
    incident_type       TEXT    NOT NULL,
    severity            TEXT    NOT NULL,
    status              TEXT    NOT NULL DEFAULT 'open',
    description         TEXT    NOT NULL,
    systems_affected    TEXT,
    data_compromised    TEXT,
    estimated_loss      REAL,
    detected_at         TEXT    NOT NULL,
    reported_internally TEXT,
    cbn_reported_at     TEXT,
    cbn_report_ref      TEXT,
    resolved_at         TEXT,
    lessons_learned     TEXT,
    created_by          INTEGER NOT NULL,
    created_at          TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- Board reports (CBN Section 1.1.viii)
CREATE TABLE IF NOT EXISTS compliance_board_reports (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id               INTEGER NOT NULL,
    quarter              TEXT    NOT NULL,
    title                TEXT    NOT NULL,
    risk_assessment      TEXT,
    security_initiatives TEXT,
    incidents_summary    TEXT,
    vuln_summary         TEXT,
    risk_threshold       TEXT,
    cbn_recommendations  TEXT,
    ciso_narrative       TEXT,
    overall_status       TEXT    NOT NULL DEFAULT 'draft',
    created_by           INTEGER NOT NULL,
    created_at           TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- ISSC meetings (CBN Section 1.5)
CREATE TABLE IF NOT EXISTS compliance_issc_meetings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL,
    meeting_date TEXT    NOT NULL,
    quarter      TEXT    NOT NULL,
    agenda       TEXT,
    attendees    TEXT,
    minutes      TEXT,
    action_items TEXT,
    next_meeting TEXT,
    created_by   INTEGER NOT NULL,
    created_at   TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- CTI reports (CBN Appendix II)
CREATE TABLE IF NOT EXISTS compliance_cti_reports (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id           INTEGER NOT NULL,
    report_month     TEXT    NOT NULL,
    report_title     TEXT    NOT NULL,
    threat_summary   TEXT,
    iocs             TEXT,
    threats_observed TEXT,
    recommendations  TEXT,
    submitted_to_cbn INTEGER DEFAULT 0,
    submitted_at     TEXT,
    cbn_ref          TEXT,
    created_by       INTEGER NOT NULL,
    created_at       TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- Third-party vendors
CREATE TABLE IF NOT EXISTS compliance_third_parties (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id         INTEGER NOT NULL,
    vendor_name    TEXT    NOT NULL,
    service_type   TEXT    NOT NULL,
    risk_level     TEXT    NOT NULL DEFAULT 'medium',
    contract_start TEXT,
    contract_end   TEXT,
    data_access    INTEGER DEFAULT 0,
    notes          TEXT,
    review_status  TEXT    NOT NULL DEFAULT 'pending',
    created_by     INTEGER NOT NULL,
    created_at     TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- Roadmap tasks (guided execution per control)
CREATE TABLE IF NOT EXISTS roadmap_tasks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id        INTEGER NOT NULL,
    control_id    INTEGER NOT NULL,
    framework_id  INTEGER NOT NULL,
    assessment_id INTEGER,
    title         TEXT    NOT NULL,
    description   TEXT,
    task_type     TEXT    DEFAULT 'action',
    assigned_to   TEXT,
    due_date      TEXT,
    status        TEXT    NOT NULL DEFAULT 'pending',
    priority      TEXT    NOT NULL DEFAULT 'medium',
    completed_at  TEXT,
    created_by    INTEGER NOT NULL,
    created_at    TEXT    NOT NULL,
    FOREIGN KEY (org_id)       REFERENCES organizations(id),
    FOREIGN KEY (control_id)   REFERENCES framework_controls(id),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id),
    FOREIGN KEY (created_by)   REFERENCES users(id)
);

-- Audit log (immutable)
CREATE TABLE IF NOT EXISTS compliance_audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id      INTEGER NOT NULL,
    user_id     INTEGER,
    action      TEXT    NOT NULL,
    entity_type TEXT    NOT NULL,
    entity_id   INTEGER,
    details     TEXT,
    ip_address  TEXT,
    created_at  TEXT    NOT NULL
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_assessments_org      ON assessments(org_id, framework_id);
CREATE INDEX IF NOT EXISTS idx_responses_assessment ON assessment_responses(assessment_id);
CREATE INDEX IF NOT EXISTS idx_gaps_org_status      ON compliance_gaps(org_id, status);
CREATE INDEX IF NOT EXISTS idx_gaps_framework       ON compliance_gaps(framework_id, status);
CREATE INDEX IF NOT EXISTS idx_controls_framework   ON framework_controls(framework_id);
CREATE INDEX IF NOT EXISTS idx_mappings_a           ON control_mappings(control_id_a);
CREATE INDEX IF NOT EXISTS idx_mappings_b           ON control_mappings(control_id_b);
CREATE INDEX IF NOT EXISTS idx_audit_org            ON compliance_audit_log(org_id, created_at);
"""


# =============================================================================
# INIT FUNCTIONS
# =============================================================================

def init_db():
    print(f'[INFO] Initialising database at {DB_PATH}')
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(CORE_SCHEMA)
    conn.executescript(COMPLIANCE_SCHEMA)
    conn.commit()
    conn.close()
    print('[OK] All tables created.')


def seed_admin():
    admin_email = os.getenv('ADMIN_EMAIL', 'admin@redshield.local')
    admin_pass  = os.getenv('ADMIN_PASS',  'changeme')

    if admin_pass == 'changeme':
        print('[WARNING] ADMIN_PASS is default — set a strong password via env var!',
              file=sys.stderr)

    conn = sqlite3.connect(DB_PATH)
    existing = conn.execute(
        "SELECT id FROM users WHERE email=?", (admin_email,)
    ).fetchone()

    if existing:
        print(f'[INFO] Admin user {admin_email} already exists — skipping.')
        conn.close()
        return

    now     = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    pw_hash = generate_password_hash(admin_pass)
    cur     = conn.cursor()
    cur.execute(
        "INSERT INTO organizations (name, created_at, plan) VALUES (?,?,'compliance')",
        ('RedShield Admin', now)
    )
    org_id = cur.lastrowid
    cur.execute(
        "INSERT INTO users (org_id, email, password_hash, is_admin, created_at) VALUES (?,?,?,1,?)",
        (org_id, admin_email, pw_hash, now)
    )
    conn.commit()
    conn.close()
    print(f'[OK] Admin user created: {admin_email}')


def seed_frameworks():
    """Delegate to the seed script in frameworks/."""
    try:
        sys.path.insert(0, os.path.dirname(__file__))
        from frameworks.seed_frameworks import seed
        seed(DB_PATH)
    except Exception as e:
        print(f'[ERROR] Framework seeding failed: {e}')
        print('        Run: python frameworks/seed_frameworks.py manually.')


# =============================================================================
# MAIN
# =============================================================================

if __name__ == '__main__':
    init_db()
    seed_admin()
    seed_frameworks()
    print('\n[DONE] Database initialisation complete.')
    print(f'       Database: {DB_PATH}')
