"""
RedShield Cyber — Compliance Module DB Migration
Run this ONCE after the main init_db.py to add CBN Cybersecurity Framework tables.
Safe to re-run (CREATE TABLE IF NOT EXISTS).

Usage:
    python compliance_schema_migration.py
"""

import os
import sqlite3

DB_PATH = '/app/data/redshield.db'

COMPLIANCE_SCHEMA = """

-- ============================================================================
-- COMPLIANCE MODULE TABLES
-- CBN Cybersecurity Framework 2024 — All 7 Sections + Appendices
-- ============================================================================

-- Framework sections (1.0 Governance → 7.0 Enforcement + Appendices)
CREATE TABLE IF NOT EXISTS cbn_sections (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    code        TEXT    NOT NULL UNIQUE,   -- e.g. "1.1", "APP_I"
    title       TEXT    NOT NULL,
    description TEXT,
    weight      REAL    NOT NULL DEFAULT 1.0,  -- weighting for overall score
    sort_order  INTEGER NOT NULL DEFAULT 0
);

-- Individual requirements within each section (200+ items)
CREATE TABLE IF NOT EXISTS cbn_requirements (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    section_id    INTEGER NOT NULL,
    section_code  TEXT    NOT NULL,
    ref_code      TEXT    NOT NULL UNIQUE,  -- e.g. "1.1.i", "1.4.a"
    title         TEXT    NOT NULL,
    description   TEXT,
    guidance      TEXT,
    weight        REAL    NOT NULL DEFAULT 1.0,
    is_critical   INTEGER DEFAULT 0,        -- 1 = CBN will cite this in exam
    FOREIGN KEY (section_id) REFERENCES cbn_sections(id)
);

-- Compliance assessments (annual / quarterly / pre-CBN-exam)
CREATE TABLE IF NOT EXISTS compliance_assessments (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    name            TEXT    NOT NULL,
    assessment_type TEXT    NOT NULL DEFAULT 'annual',  -- annual|quarterly|pre_exam
    status          TEXT    NOT NULL DEFAULT 'in_progress', -- in_progress|completed|submitted
    overall_score   REAL,
    risk_rating     TEXT,                   -- compliant|partial|non_compliant
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    completed_at    TEXT,
    cbn_submitted   INTEGER DEFAULT 0,
    cbn_submitted_at TEXT,
    notes           TEXT,
    FOREIGN KEY (org_id)      REFERENCES organizations(id),
    FOREIGN KEY (created_by)  REFERENCES users(id)
);

-- Per-requirement responses within an assessment
CREATE TABLE IF NOT EXISTS assessment_responses (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id    INTEGER NOT NULL,
    requirement_id   INTEGER NOT NULL,
    status           TEXT    NOT NULL DEFAULT 'not_assessed',
                     -- compliant|partial|non_compliant|not_applicable|not_assessed
    score            REAL    DEFAULT 0,    -- 0 to 1
    evidence_note    TEXT,
    assessor_note    TEXT,
    updated_by       INTEGER,
    updated_at       TEXT,
    UNIQUE(assessment_id, requirement_id),
    FOREIGN KEY (assessment_id)   REFERENCES compliance_assessments(id),
    FOREIGN KEY (requirement_id)  REFERENCES cbn_requirements(id)
);

-- Evidence files linked to requirement responses
CREATE TABLE IF NOT EXISTS compliance_evidence (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    assessment_id   INTEGER NOT NULL,
    requirement_id  INTEGER,
    filename        TEXT    NOT NULL,
    original_name   TEXT    NOT NULL,
    file_hash       TEXT,               -- SHA256 for tamper detection
    file_size       INTEGER,
    uploaded_by     INTEGER NOT NULL,
    uploaded_at     TEXT    NOT NULL,
    description     TEXT,
    FOREIGN KEY (org_id)           REFERENCES organizations(id),
    FOREIGN KEY (assessment_id)    REFERENCES compliance_assessments(id),
    FOREIGN KEY (requirement_id)   REFERENCES cbn_requirements(id),
    FOREIGN KEY (uploaded_by)      REFERENCES users(id)
);

-- Gap records — auto-generated from non-compliant/partial responses
CREATE TABLE IF NOT EXISTS compliance_gaps (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id           INTEGER NOT NULL,
    assessment_id    INTEGER NOT NULL,
    requirement_id   INTEGER NOT NULL,
    gap_description  TEXT,
    risk_level       TEXT    NOT NULL DEFAULT 'medium', -- critical|high|medium|low
    remediation_plan TEXT,
    owner            TEXT,
    target_date      TEXT,
    status           TEXT    NOT NULL DEFAULT 'open',   -- open|in_progress|resolved
    resolved_at      TEXT,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT,
    FOREIGN KEY (org_id)           REFERENCES organizations(id),
    FOREIGN KEY (assessment_id)    REFERENCES compliance_assessments(id),
    FOREIGN KEY (requirement_id)   REFERENCES cbn_requirements(id)
);

-- Incident records (CBN Appendix VII format — 24h reporting)
CREATE TABLE IF NOT EXISTS compliance_incidents (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id              INTEGER NOT NULL,
    incident_ref        TEXT    NOT NULL,   -- auto-generated: INC-YYYY-NNN
    title               TEXT    NOT NULL,
    incident_type       TEXT    NOT NULL,   -- data_breach|ransomware|ddos|fraud|insider|other
    severity            TEXT    NOT NULL,   -- critical|high|medium|low
    status              TEXT    NOT NULL DEFAULT 'open',  -- open|contained|resolved|cbn_reported
    description         TEXT    NOT NULL,
    systems_affected    TEXT,
    data_compromised    TEXT,
    estimated_loss      REAL,
    detected_at         TEXT    NOT NULL,
    reported_internally TEXT,
    cbn_reported_at     TEXT,              -- must be within 24h of detection
    cbn_report_ref      TEXT,
    resolved_at         TEXT,
    lessons_learned     TEXT,
    created_by          INTEGER NOT NULL,
    created_at          TEXT    NOT NULL,
    FOREIGN KEY (org_id)      REFERENCES organizations(id),
    FOREIGN KEY (created_by)  REFERENCES users(id)
);

-- CTI (Cyber Threat Intelligence) monthly reports to CBN
CREATE TABLE IF NOT EXISTS compliance_cti_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    report_month    TEXT    NOT NULL,   -- YYYY-MM
    report_title    TEXT    NOT NULL,
    threat_summary  TEXT,
    iocs            TEXT,               -- JSON array of IOCs
    threats_observed TEXT,
    recommendations  TEXT,
    submitted_to_cbn INTEGER DEFAULT 0,
    submitted_at    TEXT,
    cbn_ref         TEXT,
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    FOREIGN KEY (org_id)      REFERENCES organizations(id),
    FOREIGN KEY (created_by)  REFERENCES users(id)
);

-- Board reports (Section 1.1.viii — quarterly)
CREATE TABLE IF NOT EXISTS compliance_board_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    quarter         TEXT    NOT NULL,   -- e.g. "Q1 2025"
    title           TEXT    NOT NULL,
    risk_assessment TEXT,
    security_initiatives TEXT,
    incidents_summary TEXT,
    vuln_summary    TEXT,
    risk_threshold  TEXT,
    cbn_recommendations TEXT,
    ciso_narrative  TEXT,
    overall_status  TEXT    DEFAULT 'draft',  -- draft|approved|submitted
    approved_by     TEXT,
    approved_at     TEXT,
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- ISSC meeting records (Section 1.5 — quarterly min.)
CREATE TABLE IF NOT EXISTS compliance_issc_meetings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    meeting_date    TEXT    NOT NULL,
    quarter         TEXT    NOT NULL,
    agenda          TEXT,
    attendees       TEXT,
    minutes         TEXT,
    action_items    TEXT,   -- JSON array
    next_meeting    TEXT,
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- Vulnerability assessments log (Section 2.2.ii — quarterly)
CREATE TABLE IF NOT EXISTS compliance_vuln_assessments (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    scan_id         INTEGER,            -- link to existing scans table
    assessment_date TEXT    NOT NULL,
    scope           TEXT    NOT NULL,
    findings_count  INTEGER DEFAULT 0,
    critical_count  INTEGER DEFAULT 0,
    high_count      INTEGER DEFAULT 0,
    remediated_by   TEXT,
    status          TEXT    DEFAULT 'open',  -- open|in_remediation|closed
    notes           TEXT,
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (scan_id)    REFERENCES scans(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- Third-party / vendor risk (Section 2.3)
CREATE TABLE IF NOT EXISTS compliance_third_parties (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          INTEGER NOT NULL,
    vendor_name     TEXT    NOT NULL,
    service_type    TEXT    NOT NULL,
    risk_level      TEXT    NOT NULL DEFAULT 'medium',
    contract_start  TEXT,
    contract_end    TEXT,
    last_reviewed   TEXT,
    review_status   TEXT    DEFAULT 'pending',  -- pending|reviewed|approved|flagged
    data_access     INTEGER DEFAULT 0,          -- 1 = accesses customer data
    notes           TEXT,
    created_by      INTEGER NOT NULL,
    created_at      TEXT    NOT NULL,
    FOREIGN KEY (org_id)     REFERENCES organizations(id),
    FOREIGN KEY (created_by) REFERENCES users(id)
);

-- Audit log for all compliance actions
CREATE TABLE IF NOT EXISTS compliance_audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id      INTEGER NOT NULL,
    user_id     INTEGER NOT NULL,
    action      TEXT    NOT NULL,
    entity_type TEXT    NOT NULL,
    entity_id   INTEGER,
    details     TEXT,
    ip_address  TEXT,
    created_at  TEXT    NOT NULL,
    FOREIGN KEY (org_id)  REFERENCES organizations(id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);
"""

# ============================================================================
# CBN FRAMEWORK SEED DATA
# ============================================================================

CBN_SECTIONS = [
    ('1.0', 'Governance, Risk & Compliance',     'Board-level oversight, CISO governance, ISSC structure',        2.5, 1),
    ('2.0', 'Risk Management',                   'Enterprise risk management, VA, pen tests, third-party risk',   2.0, 2),
    ('3.0', 'Cyber Resilience',                  'Asset management, access controls, monitoring, BCP/DR',         2.0, 3),
    ('4.0', 'Emerging Technology',               'Cloud, API, AI/ML, IoT, DLT risk assessments',                  1.5, 4),
    ('5.0', 'Metrics & Reporting',               'KRI/KPI dashboards, management reporting',                      1.0, 5),
    ('6.0', 'Regulatory Compliance',             'NDPA, Cybercrimes Act, other sectoral regulations',             1.5, 6),
    ('7.0', 'Enforcement & Sanctions',           'Penalty tracking, remediation commitments',                     1.0, 7),
    ('APP_I',   'Appendix I — Policy Templates', 'Mandatory policy documents checklist',                          1.0, 8),
    ('APP_II',  'Appendix II — CTI Programme',   'Cyber Threat Intelligence programme requirements',              1.0, 9),
    ('APP_III', 'Appendix III — Pen Testing',    'Penetration testing standards and reporting',                   1.0, 10),
    ('APP_IV',  'Appendix IV — BCP/DR',          'Business continuity and disaster recovery standards',           1.0, 11),
    ('APP_V',   'Appendix V — Third-Party Risk', 'Third-party risk management framework',                         1.0, 12),
    ('APP_VI',  'Appendix VI — Cloud Security',  'Cloud governance and security requirements',                    1.0, 13),
    ('APP_VII', 'Appendix VII — Incident Rpt',   'Incident reporting template and timelines to CBN',              1.5, 14),
]

CBN_REQUIREMENTS = [
    # ── Section 1 ─────────────────────────────────────────────────────────────
    ('1.0', '1.1.i',   'Board Cyber Risk Expertise',
     'At least one board member must have demonstrable cybersecurity expertise.',
     'Evidence: Board CV/bio, board resolution confirming cyber-competent member.', 2.0, 1),

    ('1.0', '1.1.ii',  'Board Annual Cybersecurity Training',
     'All board members must complete cybersecurity awareness training annually.',
     'Evidence: Training records, certificates dated within last 12 months.', 1.5, 1),

    ('1.0', '1.1.iii', 'Board Cyber Strategy Approval',
     "Board must approve the organisation's cybersecurity strategy.",
     'Evidence: Board resolution, signed strategy document.', 1.5, 1),

    ('1.0', '1.1.iv',  'Board Cyber Budget Approval',
     'Board must approve an adequate cybersecurity budget.',
     'Evidence: Board approval minutes, budget allocation document.', 1.5, 1),

    ('1.0', '1.1.v',   'Cybersecurity Policy Framework',
     'An enterprise-wide cybersecurity policy framework must be in place.',
     'Evidence: Policy document signed by MD/CEO, review date within 12 months.', 1.5, 1),

    ('1.0', '1.1.vi',  'Annual Policy Review',
     'All cybersecurity policies must be reviewed at least annually.',
     'Evidence: Review log, version history, approval signatures.', 1.0, 0),

    ('1.0', '1.1.vii', 'Cybersecurity Awareness Programme',
     'A formal staff cybersecurity awareness programme must exist.',
     'Evidence: Training materials, attendance register, completion rates.', 1.0, 0),

    ('1.0', '1.1.viii','Quarterly Board Cyber Report',
     'CISO must present a quarterly cybersecurity report to the board covering: risk updates, incidents, VA results, CBN exam follow-up.',
     'Evidence: Board reports for each quarter, board minutes confirming receipt.', 2.0, 1),

    ('1.0', '1.2.i',   'Cybersecurity Framework Adoption',
     'Institution must adopt a recognised cybersecurity framework (NIST CSF, ISO 27001, CIS Controls, or CBN Framework).',
     'Evidence: Adoption document, framework gap analysis.', 1.5, 1),

    ('1.0', '1.3.i',   'Enterprise Risk Management Integration',
     'Cyber risk must be integrated into the enterprise risk management framework.',
     'Evidence: ERM policy showing cyber risk category, risk register excerpt.', 1.5, 1),

    ('1.0', '1.3.ii',  'Cyber Risk Register',
     'A formal cyber risk register must be maintained and regularly updated.',
     'Evidence: Current risk register with review date, risk owner, treatment plans.', 1.5, 1),

    ('1.0', '1.4.i',   'CISO Appointment & Grade',
     'A CISO must be appointed at a senior management grade appropriate to institution type.',
     'Evidence: Appointment letter, organisational chart, grade confirmation.', 2.0, 1),

    ('1.0', '1.4.ii',  'CISO Reporting Line',
     'CISO must report directly to the MD/CEO — not to CTO, CRO, or IT Director.',
     'Evidence: Org chart, job description confirming reporting line.', 2.0, 1),

    ('1.0', '1.4.iii', 'CISO Functional Independence',
     'CISO must be independent from IT operations to avoid conflict of interest.',
     'Evidence: Role separation documented in job description and org chart.', 1.5, 1),

    ('1.0', '1.4.iv',  'CISO Qualifications',
     'CISO must hold relevant professional qualifications (CISSP, CISM, CISA, or equivalent).',
     'Evidence: Professional certificates, continuous education records.', 1.5, 1),

    ('1.0', '1.4.v',   'CBN CISO Approval',
     'CISO appointment must be communicated to / approved by CBN.',
     'Evidence: CBN notification letter, CBN acknowledgement/approval.', 2.0, 1),

    ('1.0', '1.5.i',   'ISSC Establishment',
     'An Information Security Steering Committee (ISSC) must be formally established.',
     'Evidence: Board resolution, ISSC charter, committee composition.', 1.5, 1),

    ('1.0', '1.5.ii',  'ISSC Composition',
     'ISSC must include senior management representation (MD/CEO or designate, CISO, CRO, CTO).',
     'Evidence: ISSC charter, attendance register showing membership.', 1.5, 1),

    ('1.0', '1.5.iii', 'ISSC Quarterly Meetings',
     'ISSC must meet at least quarterly (minimum 4 times per year).',
     'Evidence: Meeting minutes for each quarter, attendance register.', 2.0, 1),

    ('1.0', '1.5.iv',  'ISSC Minutes & Action Tracking',
     'ISSC meetings must produce minutes with action items tracked to closure.',
     'Evidence: Signed minutes, action tracker showing completion rates.', 1.0, 0),

    # ── Section 2 ─────────────────────────────────────────────────────────────
    ('2.0', '2.1.i',   'Annual Cyber Risk Assessment',
     'A comprehensive cyber risk assessment must be conducted at least annually.',
     'Evidence: Dated risk assessment report, methodology document.', 2.0, 1),

    ('2.0', '2.1.ii',  'Risk Assessment Methodology',
     'A documented risk assessment methodology must be in place.',
     'Evidence: Methodology document approved by CISO/board.', 1.5, 0),

    ('2.0', '2.2.i',   'Vulnerability Management Programme',
     'A formal vulnerability management programme must exist covering identification, classification, remediation, and verification.',
     'Evidence: Vulnerability management policy, programme documentation.', 1.5, 1),

    ('2.0', '2.2.ii',  'Quarterly Vulnerability Assessments',
     'Vulnerability assessments must be conducted at least quarterly across all critical systems.',
     'Evidence: VA reports for each quarter with findings and remediation status.', 2.0, 1),

    ('2.0', '2.2.iii', 'Annual Penetration Testing',
     'A full-scope penetration test must be conducted annually by a CBN-approved or qualified third party.',
     'Evidence: Pen test report, scope document, remediation evidence.', 2.0, 1),

    ('2.0', '2.2.iv',  'Patch Management Policy',
     'A patch management policy must be in place with defined SLAs: critical within 24h, high within 7 days.',
     'Evidence: Patch policy, patch compliance reports.', 1.5, 1),

    ('2.0', '2.3.i',   'Third-Party Risk Policy',
     'A third-party/vendor risk management policy must exist.',
     'Evidence: Policy document, approval date.', 1.5, 1),

    ('2.0', '2.3.ii',  'Third-Party Risk Assessment',
     'All critical third-party vendors must undergo a risk assessment before onboarding and annually thereafter.',
     'Evidence: Third-party risk assessments, questionnaires, approval records.', 1.5, 1),

    ('2.0', '2.3.iii', 'Third-Party Contracts (Security Clauses)',
     'All vendor contracts must include cybersecurity obligations, breach notification requirements, and right-to-audit clauses.',
     'Evidence: Sample contracts with security clauses, legal sign-off.', 1.5, 1),

    ('2.0', '2.4.i',   'Cyber Risk Appetite Statement',
     'A board-approved cyber risk appetite statement must be documented.',
     'Evidence: Approved risk appetite statement, review date.', 1.5, 1),

    ('2.0', '2.5.i',   'CBN Self-Assessment Submission',
     'Annual CBN Cybersecurity Self-Assessment Report must be submitted by the required deadline.',
     'Evidence: Submission confirmation, CBN acknowledgement.', 2.0, 1),

    # ── Section 3 ─────────────────────────────────────────────────────────────
    ('3.0', '3.1.i',   'Asset Inventory',
     'A complete inventory of all information assets (hardware, software, data) must be maintained.',
     'Evidence: Current asset register with ownership, classification, location.', 1.5, 1),

    ('3.0', '3.1.ii',  'Asset Classification',
     'All information assets must be classified by criticality and sensitivity.',
     'Evidence: Classification policy, asset register with classification labels.', 1.5, 0),

    ('3.0', '3.2.i',   'Access Control Policy',
     'A formal access control policy implementing least-privilege principles must exist.',
     'Evidence: Access control policy, role-based access matrix.', 1.5, 1),

    ('3.0', '3.2.ii',  'Multi-Factor Authentication',
     'MFA must be enforced for all privileged access, remote access, and internet-facing systems.',
     'Evidence: MFA policy, configuration screenshots, audit reports.', 2.0, 1),

    ('3.0', '3.2.iii', 'Privileged Access Management',
     'Privileged accounts must be managed through a PAM solution with session recording.',
     'Evidence: PAM policy, tool configuration, quarterly access review reports.', 1.5, 1),

    ('3.0', '3.2.iv',  'Quarterly Access Reviews',
     'User access rights must be reviewed at least quarterly.',
     'Evidence: Access review reports for each quarter with sign-off.', 1.5, 1),

    ('3.0', '3.3.i',   'Security Operations Centre (SOC)',
     'A SOC (internal or outsourced) providing 24/7 monitoring must be operational.',
     'Evidence: SOC charter/SLA, monitoring coverage documentation.', 2.0, 1),

    ('3.0', '3.3.ii',  'SIEM Implementation',
     'A Security Information and Event Management (SIEM) system must be implemented.',
     'Evidence: SIEM configuration, log sources inventory, alert rule documentation.', 1.5, 1),

    ('3.0', '3.3.iii', 'Log Retention Policy',
     'Security logs must be retained for a minimum of 12 months (90 days online).',
     'Evidence: Log retention policy, storage configuration evidence.', 1.5, 0),

    ('3.0', '3.4.i',   'Incident Response Plan',
     'A formal Incident Response Plan (IRP) covering preparation, detection, containment, eradication, recovery, and lessons learned must exist.',
     'Evidence: IRP document, last review date, approval.', 2.0, 1),

    ('3.0', '3.4.ii',  'Incident Response Drills',
     'IRP must be tested at least annually through tabletop exercises or simulations.',
     'Evidence: Exercise report, date, participants, lessons learned.', 1.5, 1),

    ('3.0', '3.4.iii', 'CBN 24-Hour Incident Notification',
     'Material cybersecurity incidents must be reported to CBN within 24 hours of detection.',
     'Evidence: Incident logs showing detection and CBN notification timestamps.', 2.0, 1),

    ('3.0', '3.5.i',   'Business Continuity Plan',
     'A Business Continuity Plan (BCP) covering cybersecurity scenarios must exist.',
     'Evidence: BCP document, last test date, approval.', 1.5, 1),

    ('3.0', '3.5.ii',  'Disaster Recovery Plan',
     'A Disaster Recovery Plan with defined RTO/RPO for critical systems must exist.',
     'Evidence: DR plan, RTO/RPO targets, last DR test report.', 1.5, 1),

    ('3.0', '3.5.iii', 'Annual BCP/DR Testing',
     'BCP and DR plans must be tested at least annually.',
     'Evidence: Test report, date, participants, results, corrective actions.', 1.5, 1),

    ('3.0', '3.6.i',   'Data Loss Prevention (DLP)',
     'DLP controls must be implemented to prevent unauthorised data exfiltration.',
     'Evidence: DLP policy, tool configuration, incident reports.', 1.5, 0),

    ('3.0', '3.6.ii',  'Encryption Policy',
     'Sensitive data must be encrypted at rest and in transit using approved standards (AES-256, TLS 1.2+).',
     'Evidence: Encryption policy, configuration evidence, key management procedure.', 1.5, 1),

    ('3.0', '3.7.i',   'Change Management Policy',
     'A formal change management process covering security review must exist.',
     'Evidence: Change management policy, CAB approval records.', 1.0, 0),

    ('3.0', '3.7.ii',  'Secure Software Development',
     'Secure software development lifecycle (SSDLC) practices must be implemented.',
     'Evidence: SSDLC policy, code review records, security testing results.', 1.0, 0),

    # ── Section 4 ─────────────────────────────────────────────────────────────
    ('4.0', '4.1.i',   'Cloud Security Policy',
     'A cloud security policy governing use of cloud services must exist.',
     'Evidence: Cloud security policy, approved cloud service register.', 1.5, 1),

    ('4.0', '4.1.ii',  'Cloud Shared Responsibility Matrix',
     'A shared responsibility matrix with each cloud provider must be documented.',
     'Evidence: Shared responsibility matrix per provider, signed agreements.', 1.0, 0),

    ('4.0', '4.2.i',   'API Security Policy',
     'An API security policy covering authentication, authorisation, rate limiting, and logging must exist.',
     'Evidence: API security policy, API inventory, security testing results.', 1.5, 1),

    ('4.0', '4.2.ii',  'API Inventory & Risk Assessment',
     'All APIs (internal and external) must be inventoried and risk-assessed.',
     'Evidence: API inventory with risk ratings, last review date.', 1.0, 0),

    ('4.0', '4.3.i',   'AI/ML Risk Assessment',
     'Any AI/ML systems used must undergo a risk assessment covering bias, explainability, and adversarial risk.',
     'Evidence: AI/ML risk assessment, governance policy.', 1.0, 0),

    ('4.0', '4.4.i',   'IoT Security Policy',
     'If IoT devices are deployed, an IoT security policy must govern procurement, configuration, and monitoring.',
     'Evidence: IoT policy, approved device register, security standards.', 1.0, 0),

    # ── Section 5 ─────────────────────────────────────────────────────────────
    ('5.0', '5.1.i',   'KRI/KPI Dashboard',
     'Key Risk Indicators and Key Performance Indicators for cybersecurity must be defined and tracked.',
     'Evidence: KRI/KPI framework document, dashboard or reporting artefact.', 1.5, 1),

    ('5.0', '5.1.ii',  'Monthly Security Metrics Report',
     'Security metrics must be reported to senior management monthly.',
     'Evidence: Monthly reports for the last 3 months.', 1.0, 0),

    # ── Section 6 ─────────────────────────────────────────────────────────────
    ('6.0', '6.1.i',   'NDPA Compliance Programme',
     'A Nigeria Data Protection Act (NDPA) compliance programme must be in place.',
     'Evidence: NDPA compliance assessment, DPO appointment, privacy notices.', 1.5, 1),

    ('6.0', '6.1.ii',  'Cybercrimes Act Compliance',
     'Policies and controls must address obligations under the Cybercrimes (Prohibition, Prevention, Etc.) Act 2015.',
     'Evidence: Legal review, policy mappings to the Act.', 1.0, 0),

    ('6.0', '6.1.iii', 'Regulatory Change Management',
     'A process to monitor and respond to regulatory changes (CBN circulars, NDPC guidelines) must exist.',
     'Evidence: Regulatory monitoring log, policy update process.', 1.0, 0),

    # ── Section 7 ─────────────────────────────────────────────────────────────
    ('7.0', '7.1.i',   'Outstanding CBN Sanctions Tracking',
     'Any outstanding CBN cybersecurity sanctions or recommendations must be formally tracked.',
     'Evidence: Sanctions register, remediation plan with timelines.', 1.5, 1),

    ('7.0', '7.1.ii',  'Prior CBN Exam Findings Remediated',
     'All prior CBN examination findings must be remediated or have approved action plans.',
     'Evidence: Prior exam report, remediation tracker with completion evidence.', 1.5, 1),

    # ── Appendix I ────────────────────────────────────────────────────────────
    ('APP_I', 'APP1.1', 'Information Security Policy',
     'Overarching Information Security Policy signed by MD/CEO.', '', 1.0, 0),
    ('APP_I', 'APP1.2', 'Acceptable Use Policy',          '', '', 1.0, 0),
    ('APP_I', 'APP1.3', 'Access Control Policy',          '', '', 1.0, 0),
    ('APP_I', 'APP1.4', 'Incident Response Policy',       '', '', 1.0, 0),
    ('APP_I', 'APP1.5', 'BCP & DR Policy',                '', '', 1.0, 0),
    ('APP_I', 'APP1.6', 'Third-Party Risk Policy',        '', '', 1.0, 0),
    ('APP_I', 'APP1.7', 'Data Classification Policy',     '', '', 1.0, 0),
    ('APP_I', 'APP1.8', 'Cryptography Policy',            '', '', 1.0, 0),
    ('APP_I', 'APP1.9', 'Change Management Policy',       '', '', 1.0, 0),
    ('APP_I', 'APP1.10','Vulnerability Management Policy','', '', 1.0, 0),

    # ── Appendix II ───────────────────────────────────────────────────────────
    ('APP_II', 'APP2.1', 'CTI Programme Documentation',
     'Formal CTI programme document covering collection, analysis, and dissemination.', '', 1.0, 0),
    ('APP_II', 'APP2.2', 'Threat Intelligence Platform / Sources',
     'Documented threat intelligence sources or platform in use.', '', 1.0, 0),
    ('APP_II', 'APP2.3', 'Monthly CTI Report to CBN',
     'Monthly CTI report submitted to CBN by the 5th of each month.', '', 1.5, 1),

    # ── Appendix III ──────────────────────────────────────────────────────────
    ('APP_III', 'APP3.1', 'Pen Test Scope Document',  '', '', 1.0, 0),
    ('APP_III', 'APP3.2', 'Pen Test Report (Annual)', '', '', 1.5, 1),
    ('APP_III', 'APP3.3', 'Remediation Evidence',     '', '', 1.5, 1),

    # ── Appendix IV ───────────────────────────────────────────────────────────
    ('APP_IV', 'APP4.1', 'BCP Document',                    '', '', 1.0, 0),
    ('APP_IV', 'APP4.2', 'DR Plan with RTO/RPO',            '', '', 1.0, 0),
    ('APP_IV', 'APP4.3', 'Annual BCP Test Report',          '', '', 1.5, 1),
    ('APP_IV', 'APP4.4', 'Annual DR Test Report',           '', '', 1.5, 1),

    # ── Appendix V ────────────────────────────────────────────────────────────
    ('APP_V', 'APP5.1', 'Vendor Register',                  '', '', 1.0, 0),
    ('APP_V', 'APP5.2', 'Vendor Risk Assessment Template',  '', '', 1.0, 0),
    ('APP_V', 'APP5.3', 'Critical Vendor Reviews (Annual)', '', '', 1.5, 1),

    # ── Appendix VI ───────────────────────────────────────────────────────────
    ('APP_VI', 'APP6.1', 'Cloud Security Baseline',        '', '', 1.0, 0),
    ('APP_VI', 'APP6.2', 'Cloud Asset Inventory',          '', '', 1.0, 0),
    ('APP_VI', 'APP6.3', 'Cloud Misconfiguration Reviews', '', '', 1.0, 0),

    # ── Appendix VII ──────────────────────────────────────────────────────────
    ('APP_VII', 'APP7.1', 'Incident Report Template (CBN format)',     '', '', 1.0, 0),
    ('APP_VII', 'APP7.2', 'Incident Log (12-month history)',           '', '', 1.5, 1),
    ('APP_VII', 'APP7.3', '24-Hour Reporting SLA Compliance Metric',  '', '', 1.5, 1),
]


def run_migration():
    if not os.path.exists(DB_PATH):
        print(f'[ERROR] Database not found at {DB_PATH}')
        print('        Run init_db.py first.')
        return False

    conn = sqlite3.connect(DB_PATH)
    conn.executescript(COMPLIANCE_SCHEMA)
    conn.commit()
    print('[OK] Compliance tables created.')

    cur = conn.cursor()

    # ── Seed sections ──
    cur.execute("SELECT COUNT(*) FROM cbn_sections")
    if cur.fetchone()[0] == 0:
        for code, title, desc, weight, sort_order in CBN_SECTIONS:
            cur.execute(
                "INSERT INTO cbn_sections (code, title, description, weight, sort_order) VALUES (?,?,?,?,?)",
                (code, title, desc, weight, sort_order)
            )
        print(f'[OK] Seeded {len(CBN_SECTIONS)} framework sections.')

    # ── Seed requirements ──
    cur.execute("SELECT COUNT(*) FROM cbn_requirements")
    if cur.fetchone()[0] == 0:
        for sec_code, ref_code, title, desc, guidance, weight, critical in CBN_REQUIREMENTS:
            cur.execute("SELECT id FROM cbn_sections WHERE code=?", (sec_code,))
            row = cur.fetchone()
            if row:
                cur.execute(
                    """INSERT INTO cbn_requirements
                       (section_id, section_code, ref_code, title, description, guidance, weight, is_critical)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    (row[0], sec_code, ref_code, title, desc, guidance, weight, critical)
                )
        print(f'[OK] Seeded {len(CBN_REQUIREMENTS)} framework requirements.')

    conn.commit()
    conn.close()
    print('[DONE] Compliance migration complete.')
    return True


if __name__ == '__main__':
    run_migration()
