-- =============================================================================
-- RedShield Compliance OS — Universal Framework Schema
-- Migration 001: Replace CBN-only tables with framework-agnostic engine
-- Safe to run on a fresh DB or alongside existing RedShield core tables.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- ORGANIZATION PROFILE  (drives framework recommendations)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS org_profiles (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id                INTEGER NOT NULL UNIQUE,
    industry              TEXT,   -- fintech|banking|insurance|health|telco|retail|other
    employee_band         TEXT,   -- 1-10|11-50|51-250|250+
    country               TEXT DEFAULT 'NG',
    handles_payments      INTEGER DEFAULT 0,   -- → PCI DSS
    cbn_regulated         INTEGER DEFAULT 0,   -- → CBN Framework
    handles_personal_data INTEGER DEFAULT 0,   -- → NDPA
    uses_cloud            INTEGER DEFAULT 0,   -- → ISO 27017
    seeks_iso_cert        INTEGER DEFAULT 0,   -- → ISO 27001
    has_security_policy   INTEGER DEFAULT 0,
    has_security_team     INTEGER DEFAULT 0,
    previous_audit        INTEGER DEFAULT 0,
    maturity_baseline     INTEGER DEFAULT 0,   -- 0-4 self-assessed
    onboarding_complete   INTEGER DEFAULT 0,
    created_at            TEXT    NOT NULL,
    updated_at            TEXT,
    FOREIGN KEY (org_id) REFERENCES organizations(id)
);

-- ---------------------------------------------------------------------------
-- FRAMEWORKS  (one row per standard)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS frameworks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    code        TEXT NOT NULL UNIQUE,  -- CBN | ISO27001 | NIST_CSF | PCI_DSS | NDPA | ISO31000
    name        TEXT NOT NULL,         -- "CBN Cybersecurity Framework"
    version     TEXT NOT NULL,         -- "2024" | "2022" | "v2.0"
    description TEXT,
    issuer      TEXT,                  -- "Central Bank of Nigeria"
    region      TEXT DEFAULT 'GLOBAL', -- NG | GLOBAL | US
    is_active   INTEGER DEFAULT 1,
    sort_order  INTEGER DEFAULT 0
);

-- ---------------------------------------------------------------------------
-- DOMAINS  (chapters / themes within a framework)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS framework_domains (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    framework_id INTEGER NOT NULL,
    code         TEXT    NOT NULL,   -- "1.0" | "A.5" | "ID" | "Req-1"
    title        TEXT    NOT NULL,
    description  TEXT,
    weight       REAL    NOT NULL DEFAULT 1.0,
    sort_order   INTEGER NOT NULL DEFAULT 0,
    UNIQUE(framework_id, code),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id)
);

-- ---------------------------------------------------------------------------
-- CONTROLS  (individual requirements — the atomic unit)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS framework_controls (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id       INTEGER NOT NULL,
    framework_id    INTEGER NOT NULL,   -- denormalized for fast filtering
    ref_code        TEXT    NOT NULL,   -- "1.1.i" | "A.5.1" | "PR.AC-1" | "Req 7.1"
    title           TEXT    NOT NULL,
    description     TEXT,
    guidance        TEXT,               -- implementation guidance
    weight          REAL    NOT NULL DEFAULT 1.0,
    is_critical     INTEGER DEFAULT 0,  -- examiner/auditor will cite this
    maturity_min    INTEGER DEFAULT 1,  -- minimum maturity level to achieve
    evidence_types  TEXT    DEFAULT '[]', -- JSON: ["policy","screenshot","log"]
    industry_tags   TEXT    DEFAULT '["all"]', -- JSON: ["fintech","banking","all"]
    sort_order      INTEGER DEFAULT 0,
    UNIQUE(framework_id, ref_code),
    FOREIGN KEY (domain_id)    REFERENCES framework_domains(id),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id)
);

-- ---------------------------------------------------------------------------
-- CONTROL MAPPINGS  (cross-framework equivalences — the secret sauce)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS control_mappings (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    control_id_a   INTEGER NOT NULL,
    control_id_b   INTEGER NOT NULL,
    confidence     REAL    NOT NULL DEFAULT 1.0, -- 0.0 to 1.0
    mapping_type   TEXT    NOT NULL DEFAULT 'equivalent',
                   -- equivalent | partial | related | supersedes
    notes          TEXT,
    created_at     TEXT    NOT NULL,
    UNIQUE(control_id_a, control_id_b),
    FOREIGN KEY (control_id_a) REFERENCES framework_controls(id),
    FOREIGN KEY (control_id_b) REFERENCES framework_controls(id)
);

-- ---------------------------------------------------------------------------
-- ORG FRAMEWORK SUBSCRIPTIONS  (which frameworks an org is working on)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS org_frameworks (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL,
    framework_id INTEGER NOT NULL,
    activated_at TEXT    NOT NULL,
    is_primary   INTEGER DEFAULT 0,  -- 1 = anchor framework for this org
    target_date  TEXT,               -- certification/submission target
    UNIQUE(org_id, framework_id),
    FOREIGN KEY (org_id)       REFERENCES organizations(id),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id)
);

-- ---------------------------------------------------------------------------
-- ASSESSMENTS  (framework-agnostic — was compliance_assessments)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS assessments (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    framework_id    INTEGER NOT NULL,
    name            TEXT    NOT NULL,
    assessment_type TEXT    NOT NULL DEFAULT 'annual',
                    -- annual|quarterly|pre_exam|gap|internal
    status          TEXT    NOT NULL DEFAULT 'in_progress',
                    -- in_progress|completed|submitted|archived
    overall_score   REAL,
    maturity_level  INTEGER,           -- 0-4 derived from score
    risk_rating     TEXT,              -- compliant|partial|non_compliant
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    completed_at    TEXT,
    submitted_at    TEXT,
    notes           TEXT,
    FOREIGN KEY (org_id)       REFERENCES organizations(id),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id),
    FOREIGN KEY (created_by)   REFERENCES users(id)
);

-- ---------------------------------------------------------------------------
-- ASSESSMENT RESPONSES  (per-control answers — was assessment_responses)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS assessment_responses (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id  INTEGER NOT NULL,
    control_id     INTEGER NOT NULL,   -- was requirement_id
    status         TEXT    NOT NULL DEFAULT 'not_assessed',
                   -- compliant|partial|non_compliant|not_applicable|not_assessed
    score          REAL    DEFAULT 0,  -- 0.0 to 1.0
    evidence_note  TEXT,
    assessor_note  TEXT,
    updated_by     INTEGER,
    updated_at     TEXT,
    UNIQUE(assessment_id, control_id),
    FOREIGN KEY (assessment_id) REFERENCES assessments(id),
    FOREIGN KEY (control_id)    REFERENCES framework_controls(id)
);

-- ---------------------------------------------------------------------------
-- EVIDENCE FILES  (uploaded documents proving compliance)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS compliance_evidence (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id         INTEGER NOT NULL,
    assessment_id  INTEGER NOT NULL,
    control_id     INTEGER,
    filename       TEXT    NOT NULL,
    original_name  TEXT    NOT NULL,
    file_hash      TEXT,              -- SHA-256 for tamper detection
    file_size      INTEGER,
    file_type      TEXT,              -- pdf|docx|xlsx|png|jpg
    uploaded_by    INTEGER NOT NULL,
    uploaded_at    TEXT    NOT NULL,
    description    TEXT,
    FOREIGN KEY (org_id)        REFERENCES organizations(id),
    FOREIGN KEY (assessment_id) REFERENCES assessments(id),
    FOREIGN KEY (control_id)    REFERENCES framework_controls(id),
    FOREIGN KEY (uploaded_by)   REFERENCES users(id)
);

-- ---------------------------------------------------------------------------
-- GAPS  (auto-created from non-compliant/partial responses)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS compliance_gaps (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id           INTEGER NOT NULL,
    assessment_id    INTEGER NOT NULL,
    control_id       INTEGER NOT NULL,
    framework_id     INTEGER NOT NULL,   -- denormalized for filtering by framework
    gap_description  TEXT,
    risk_level       TEXT    NOT NULL DEFAULT 'medium',
                     -- critical|high|medium|low
    remediation_plan TEXT,
    owner            TEXT,
    target_date      TEXT,
    status           TEXT    NOT NULL DEFAULT 'open',
                     -- open|in_progress|resolved|accepted
    resolved_at      TEXT,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT,
    updated_by       INTEGER,
    FOREIGN KEY (org_id)        REFERENCES organizations(id),
    FOREIGN KEY (assessment_id) REFERENCES assessments(id),
    FOREIGN KEY (control_id)    REFERENCES framework_controls(id),
    FOREIGN KEY (framework_id)  REFERENCES frameworks(id)
);

-- ---------------------------------------------------------------------------
-- INCIDENTS  (CBN Appendix VII + generic IR register)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS compliance_incidents (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id              INTEGER NOT NULL,
    incident_ref        TEXT    NOT NULL,  -- INC-YYYY-NNN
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

-- ---------------------------------------------------------------------------
-- BOARD REPORTS  (CBN Section 1.1.viii — quarterly)
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- ISSC MEETINGS  (CBN Section 1.5)
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- CTI REPORTS  (CBN Appendix II — monthly)
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- THIRD-PARTY VENDORS  (CBN Section 2.3 / ISO 27001 A.5.19)
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- MATURITY ROADMAP TASKS  (guided execution per control)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS roadmap_tasks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    control_id      INTEGER NOT NULL,
    framework_id    INTEGER NOT NULL,
    assessment_id   INTEGER,
    title           TEXT    NOT NULL,
    description     TEXT,
    task_type       TEXT    DEFAULT 'action',  -- action|policy|evidence|review
    assigned_to     TEXT,
    due_date        TEXT,
    status          TEXT    NOT NULL DEFAULT 'pending',
                    -- pending|in_progress|done|skipped
    priority        TEXT    NOT NULL DEFAULT 'medium',
    completed_at    TEXT,
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    FOREIGN KEY (org_id)       REFERENCES organizations(id),
    FOREIGN KEY (control_id)   REFERENCES framework_controls(id),
    FOREIGN KEY (framework_id) REFERENCES frameworks(id),
    FOREIGN KEY (created_by)   REFERENCES users(id)
);

-- ---------------------------------------------------------------------------
-- AUDIT LOG  (immutable activity trail)
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- INDEXES
-- ---------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_assessments_org       ON assessments(org_id, framework_id);
CREATE INDEX IF NOT EXISTS idx_responses_assessment  ON assessment_responses(assessment_id);
CREATE INDEX IF NOT EXISTS idx_gaps_org_status       ON compliance_gaps(org_id, status);
CREATE INDEX IF NOT EXISTS idx_gaps_framework        ON compliance_gaps(framework_id, status);
CREATE INDEX IF NOT EXISTS idx_controls_framework    ON framework_controls(framework_id);
CREATE INDEX IF NOT EXISTS idx_mappings_a            ON control_mappings(control_id_a);
CREATE INDEX IF NOT EXISTS idx_mappings_b            ON control_mappings(control_id_b);
CREATE INDEX IF NOT EXISTS idx_audit_org             ON compliance_audit_log(org_id, created_at);
