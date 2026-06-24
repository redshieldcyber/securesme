"""
RedShield Compliance OS — Nigeria Data Protection Act 2023 Seed
Source: NDPA 2023 (signed into law 12 June 2023) + NDPC Implementation Framework

Structure:
  - 8 Parts mapped to compliance domains
  - 45+ assessable controls
  - ISO 27001 ↔ NDPA cross-mappings (data protection overlap)

Run standalone:
    python frameworks/seed_ndpa.py
"""

import sqlite3, os
from datetime import datetime

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv('DB_PATH', os.path.join(_BASE_DIR, 'data', 'redshield.db'))


NDPA_DOMAINS = [
    ('NDPA.G',   'Governance & Accountability',
     'Data protection governance, DPO appointment, privacy programme management.',
     2.0, 1),
    ('NDPA.L',   'Lawful Basis & Consent',
     'Lawful grounds for processing, consent management, legitimate interests.',
     2.0, 2),
    ('NDPA.DP',  'Data Subject Rights',
     'Rights to access, rectification, erasure, portability, objection.',
     2.0, 3),
    ('NDPA.PS',  'Privacy by Design & Security',
     'Technical and organisational security measures, privacy by design.',
     2.0, 4),
    ('NDPA.TP',  'Third-Party & Cross-Border',
     'Data processor agreements, international data transfers.',
     1.5, 5),
    ('NDPA.BR',  'Breach Notification',
     'Data breach detection, notification to NDPC and data subjects.',
     2.0, 6),
    ('NDPA.DP2', 'Documentation & Audit',
     'Record of processing activities, DPIAs, audit trail.',
     1.5, 7),
    ('NDPA.C',   'Children & Special Categories',
     'Processing of children\'s data, sensitive personal data.',
     1.5, 8),
]


NDPA_CONTROLS = [
    # =========================================================================
    # GOVERNANCE & ACCOUNTABILITY
    # =========================================================================
    ('NDPA.G', 'NDPA.G.01',
     'DPO Appointment',
     'Organisations processing personal data at scale must appoint a Data Protection Officer (DPO).',
     'Evidence: DPO appointment letter, DPO registration with NDPC, DPO contact on privacy notice.',
     2.0, 1),
    ('NDPA.G', 'NDPA.G.02',
     'Privacy Policy',
     'A privacy policy must be maintained, published, and made accessible to data subjects.',
     'Evidence: Published privacy notice/policy URL, version history, readability test.',
     2.0, 1),
    ('NDPA.G', 'NDPA.G.03',
     'Data Protection Programme',
     'A data protection management programme covering policies, procedures, training must exist.',
     'Evidence: DP policy, DP programme document, annual review records.',
     2.0, 1),
    ('NDPA.G', 'NDPA.G.04',
     'Staff Training on Data Protection',
     'All staff handling personal data must receive training on NDPA obligations.',
     'Evidence: DP training records, completion rates, training content covering NDPA.',
     1.5, 1),
    ('NDPA.G', 'NDPA.G.05',
     'Board / Senior Management Accountability',
     'Senior management must be accountable for data protection compliance.',
     'Evidence: Board DP agenda, management sign-off on DP programme, accountability framework.',
     1.5, 1),
    ('NDPA.G', 'NDPA.G.06',
     'NDPC Registration (where required)',
     'Data controllers/processors of significant scale must register with the NDPC.',
     'Evidence: NDPC registration certificate, annual filing records.',
     2.0, 1),

    # =========================================================================
    # LAWFUL BASIS & CONSENT
    # =========================================================================
    ('NDPA.L', 'NDPA.L.01',
     'Lawful Basis Identified',
     'A lawful basis under NDPA must be identified for each processing activity before processing begins.',
     'Evidence: RoPA with lawful basis column, legal basis assessment, consent records.',
     2.0, 1),
    ('NDPA.L', 'NDPA.L.02',
     'Consent Management',
     'Where consent is the lawful basis, it must be freely given, specific, informed, and unambiguous. Records of consent must be maintained.',
     'Evidence: Consent forms/mechanisms, opt-in records with timestamps, consent withdrawal records.',
     2.0, 1),
    ('NDPA.L', 'NDPA.L.03',
     'Purpose Limitation',
     'Personal data must only be processed for specified, explicit, and legitimate purposes.',
     'Evidence: Purpose statements in privacy notices, purpose limitation checks, processing records.',
     1.5, 1),
    ('NDPA.L', 'NDPA.L.04',
     'Data Minimisation',
     'Only personal data that is adequate, relevant, and limited to what is necessary may be collected.',
     'Evidence: Data minimisation reviews, field-level necessity assessments, DPIAs.',
     1.5, 1),
    ('NDPA.L', 'NDPA.L.05',
     'Accuracy',
     'Personal data must be accurate, and reasonable steps taken to erase or rectify inaccurate data.',
     'Evidence: Data quality procedures, correction request handling, update mechanisms.',
     1.0, 0),
    ('NDPA.L', 'NDPA.L.06',
     'Storage Limitation / Retention Policy',
     'Personal data must not be kept longer than necessary for its purpose.',
     'Evidence: Retention schedule, data deletion records, archive policy.',
     1.5, 1),
    ('NDPA.L', 'NDPA.L.07',
     'Special Categories of Data — Additional protection',
     'Processing of sensitive personal data (health, biometric, religion, etc.) requires explicit consent or other NDPA-specified grounds.',
     'Evidence: Special category data register, explicit consent records, processing justification.',
     2.0, 1),

    # =========================================================================
    # DATA SUBJECT RIGHTS
    # =========================================================================
    ('NDPA.DP', 'NDPA.DP.01',
     'Right of Access (DSAR)',
     'Data subjects have the right to obtain confirmation of processing and a copy of their personal data within 30 days.',
     'Evidence: DSAR procedure, DSAR request log, response time records, identity verification process.',
     2.0, 1),
    ('NDPA.DP', 'NDPA.DP.02',
     'Right to Rectification',
     'Data subjects may request correction of inaccurate personal data.',
     'Evidence: Rectification request procedure, correction action records, response time logs.',
     1.5, 1),
    ('NDPA.DP', 'NDPA.DP.03',
     'Right to Erasure',
     'Data subjects may request deletion of their personal data in specified circumstances.',
     'Evidence: Erasure request procedure, deletion action records, exceptions log (legal hold).',
     1.5, 1),
    ('NDPA.DP', 'NDPA.DP.04',
     'Right to Data Portability',
     'Data subjects may request their data in a structured, commonly used format for transfer.',
     'Evidence: Data portability procedure, export format capability, transfer records.',
     1.0, 0),
    ('NDPA.DP', 'NDPA.DP.05',
     'Right to Object',
     'Data subjects may object to processing based on legitimate interests or for direct marketing.',
     'Evidence: Objection handling procedure, opt-out mechanism for marketing, records of objections.',
     1.5, 1),
    ('NDPA.DP', 'NDPA.DP.06',
     'Rights Response within 30 Days',
     'All data subject requests must be responded to within 30 days.',
     'Evidence: Request tracking system, SLA metrics, escalation procedure for complex requests.',
     2.0, 1),
    ('NDPA.DP', 'NDPA.DP.07',
     'Automated Decision-Making',
     'Data subjects have the right not to be subject to solely automated decisions with significant effects.',
     'Evidence: AI/ML decision audit trail, human oversight records, opt-out mechanisms.',
     1.0, 0),

    # =========================================================================
    # PRIVACY BY DESIGN & SECURITY
    # =========================================================================
    ('NDPA.PS', 'NDPA.PS.01',
     'Privacy by Design',
     'Data protection must be embedded into systems and processes from inception.',
     'Evidence: PbD checklist for new projects, DPIA process, privacy engineering records.',
     2.0, 1),
    ('NDPA.PS', 'NDPA.PS.02',
     'Data Protection Impact Assessment (DPIA)',
     'A DPIA must be conducted for high-risk processing activities before they commence.',
     'Evidence: DPIA register, completed DPIAs for high-risk processing, NDPC consultation records.',
     2.0, 1),
    ('NDPA.PS', 'NDPA.PS.03',
     'Technical Security Measures',
     'Appropriate technical measures must be implemented to protect personal data (encryption, access controls, pseudonymisation).',
     'Evidence: Encryption policy, access control matrix, pseudonymisation procedures.',
     2.0, 1),
    ('NDPA.PS', 'NDPA.PS.04',
     'Organisational Security Measures',
     'Appropriate organisational measures must be in place (policies, training, procedures).',
     'Evidence: DP policy suite, staff training records, security procedures.',
     1.5, 1),
    ('NDPA.PS', 'NDPA.PS.05',
     'Pseudonymisation and Anonymisation',
     'Where possible, personal data should be pseudonymised or anonymised to reduce risk.',
     'Evidence: Pseudonymisation policy, anonymisation procedures, data masking in test environments.',
     1.0, 0),
    ('NDPA.PS', 'NDPA.PS.06',
     'Data Encryption',
     'Personal data must be encrypted at rest and in transit.',
     'Evidence: Encryption standard, database encryption, TLS configuration, certificate inventory.',
     2.0, 1),
    ('NDPA.PS', 'NDPA.PS.07',
     'Access Control to Personal Data',
     'Access to personal data must be restricted to authorised personnel on a need-to-know basis.',
     'Evidence: RBAC policy, access review records, least privilege enforcement.',
     2.0, 1),
    ('NDPA.PS', 'NDPA.PS.08',
     'Ongoing Confidentiality and Integrity',
     'Ongoing confidentiality, integrity, availability, and resilience of processing systems must be ensured.',
     'Evidence: Security monitoring, incident response, BCP/DR, SLA compliance.',
     1.5, 1),

    # =========================================================================
    # THIRD-PARTY & CROSS-BORDER
    # =========================================================================
    ('NDPA.TP', 'NDPA.TP.01',
     'Data Processing Agreement (DPA)',
     'Written agreements with all data processors must exist, specifying obligations per NDPA requirements.',
     'Evidence: DPA templates, signed DPAs with all processors, DPA register.',
     2.0, 1),
    ('NDPA.TP', 'NDPA.TP.02',
     'Processor Due Diligence',
     'Due diligence must be conducted on data processors before engagement to ensure adequate security.',
     'Evidence: Processor assessment questionnaires, security review records, approval process.',
     1.5, 1),
    ('NDPA.TP', 'NDPA.TP.03',
     'Sub-processor Management',
     'Processors must obtain consent before engaging sub-processors, and same obligations must flow down.',
     'Evidence: Sub-processor notification procedures, sub-processor list, consent records.',
     1.0, 0),
    ('NDPA.TP', 'NDPA.TP.04',
     'Cross-Border Data Transfers',
     'Personal data transferred outside Nigeria must be to countries with adequate protection or via appropriate safeguards (SCCs, BCRs).',
     'Evidence: Transfer impact assessment, adequacy decisions, SCC/BCR records, NDPC approval where required.',
     2.0, 1),
    ('NDPA.TP', 'NDPA.TP.05',
     'Data Localisation Compliance',
     'Critical national data or categories specified by NDPC must be localised in Nigeria.',
     'Evidence: Data residency configuration, hosting agreements, localisation compliance records.',
     1.5, 1),

    # =========================================================================
    # BREACH NOTIFICATION
    # =========================================================================
    ('NDPA.BR', 'NDPA.BR.01',
     'Breach Detection & Assessment',
     'Processes must exist to detect, assess, and classify personal data breaches.',
     'Evidence: Breach detection procedure, SIEM/DLP alerts, breach classification criteria.',
     2.0, 1),
    ('NDPA.BR', 'NDPA.BR.02',
     'NDPC Notification within 72 Hours',
     'The NDPC must be notified of a personal data breach within 72 hours where feasible.',
     'Evidence: NDPC notification procedure, breach notification templates, notification records with timestamps.',
     2.0, 1),
    ('NDPA.BR', 'NDPA.BR.03',
     'Data Subject Notification',
     'Where a breach is likely to result in high risk to data subjects, they must be notified without undue delay.',
     'Evidence: Data subject notification procedure, notification records, risk assessment determining threshold.',
     2.0, 1),
    ('NDPA.BR', 'NDPA.BR.04',
     'Breach Register',
     'All personal data breaches must be documented, including facts, effects, and remedial actions.',
     'Evidence: Breach register/log, incident records with DP impact assessment.',
     1.5, 1),
    ('NDPA.BR', 'NDPA.BR.05',
     'Post-Breach Review',
     'Following a breach, a root cause analysis and remediation plan must be completed.',
     'Evidence: Post-breach RCA reports, corrective action records, updated procedures.',
     1.5, 1),

    # =========================================================================
    # DOCUMENTATION & AUDIT
    # =========================================================================
    ('NDPA.DP2', 'NDPA.DP2.01',
     'Record of Processing Activities (RoPA)',
     'Data controllers must maintain a Record of Processing Activities documenting all personal data processing.',
     'Evidence: RoPA document with mandatory fields (purpose, categories, recipients, retention, security).',
     2.0, 1),
    ('NDPA.DP2', 'NDPA.DP2.02',
     'RoPA Kept Up to Date',
     'The RoPA must be kept current and reviewed when processing changes.',
     'Evidence: RoPA review dates, change log, last update timestamp.',
     1.5, 1),
    ('NDPA.DP2', 'NDPA.DP2.03',
     'Data Protection Audit',
     'Regular data protection audits must be conducted to assess compliance with NDPA.',
     'Evidence: Annual DP audit reports, audit scope, findings and remediation records.',
     2.0, 1),
    ('NDPA.DP2', 'NDPA.DP2.04',
     'Annual Report to NDPC',
     'Annual data protection compliance reports must be filed with the NDPC as required.',
     'Evidence: Annual NDPC filing records, report content, submission confirmation.',
     2.0, 1),
    ('NDPA.DP2', 'NDPA.DP2.05',
     'Documentation of Processing',
     'Decisions about data processing must be documented, including legal basis assessments.',
     'Evidence: Legal basis assessments, processing decision records, DP impact assessments.',
     1.5, 1),

    # =========================================================================
    # CHILDREN & SPECIAL CATEGORIES
    # =========================================================================
    ('NDPA.C', 'NDPA.C.01',
     'Children\'s Data — Age Verification',
     'Processing of children\'s personal data (under 13) requires parental/guardian consent. Age verification mechanisms must exist.',
     'Evidence: Age verification mechanism, parental consent records, children\'s privacy notice.',
     2.0, 1),
    ('NDPA.C', 'NDPA.C.02',
     'Children\'s Data — Best Interests',
     'Processing affecting children must consider their best interests.',
     'Evidence: Children\'s data processing review, best interests assessment records.',
     1.5, 1),
    ('NDPA.C', 'NDPA.C.03',
     'Special Category Data Register',
     'All processing of sensitive personal data must be identified and recorded.',
     'Evidence: Special category data register, processing justification per category.',
     2.0, 1),
    ('NDPA.C', 'NDPA.C.04',
     'Biometric Data Processing',
     'Biometric data processing requires explicit consent and enhanced security measures.',
     'Evidence: Biometric data policy, explicit consent records, biometric security controls.',
     2.0, 1),
    ('NDPA.C', 'NDPA.C.05',
     'Health Data Processing',
     'Health data processing requires explicit consent unless processing is for healthcare purposes.',
     'Evidence: Health data policy, consent records or healthcare exception justification.',
     2.0, 1),
]


# NDPA ↔ ISO 27001 Mappings
NDPA_ISO_MAPPINGS = [
    ('NDPA.PS.03', 'A.8.24',  0.9, 'equivalent',  'Technical security = ISO cryptography and access controls.'),
    ('NDPA.PS.06', 'A.8.24',  1.0, 'equivalent',  'Data encryption requirement = ISO cryptography control.'),
    ('NDPA.PS.07', 'A.5.15',  1.0, 'equivalent',  'Access control to personal data = ISO access control.'),
    ('NDPA.PS.07', 'A.5.18',  0.9, 'equivalent',  'Access rights to personal data = ISO access rights management.'),
    ('NDPA.PS.01', 'A.5.8',   0.9, 'partial',     'Privacy by design maps to ISO security in project management.'),
    ('NDPA.BR.02', 'A.5.26',  0.8, 'partial',     'NDPC notification is a specific instance of ISO incident response.'),
    ('NDPA.BR.04', 'A.5.24',  0.8, 'partial',     'Breach register is part of ISO incident management.'),
    ('NDPA.TP.01', 'A.5.20',  1.0, 'equivalent',  'DPA with processors = ISO IS within supplier agreements.'),
    ('NDPA.TP.02', 'A.5.19',  1.0, 'equivalent',  'Processor due diligence = ISO IS in supplier relationships.'),
    ('NDPA.DP2.01','A.5.33',  0.9, 'partial',     'RoPA is a form of records protection aligned with ISO A.5.33.'),
    ('NDPA.G.04',  'A.6.3',   1.0, 'equivalent',  'Data protection training = ISO IS awareness and training.'),
    ('NDPA.G.01',  'A.5.2',   0.8, 'partial',     'DPO role maps to ISO IS roles and responsibilities.'),
    ('NDPA.PS.04', 'A.5.1',   0.8, 'partial',     'Organisational security = ISO policies for IS.'),
    ('NDPA.L.07',  'A.5.34',  1.0, 'equivalent',  'Special categories = ISO PII privacy and protection.'),
    ('NDPA.L.01',  'A.5.31',  0.8, 'partial',     'Lawful basis identification is part of ISO legal requirements.'),
]

# NDPA ↔ CBN Mappings
# Nigerian financial institutions regulated by CBN must also comply with NDPA.
# These mappings allow one evidence to satisfy both frameworks simultaneously.
NDPA_CBN_MAPPINGS = [
    # Governance & DPO
    ('NDPA.G.01', '1.1.ii',   0.9, 'equivalent',
     'DPO appointment aligns with CISO appointment — both are mandated oversight roles.'),
    ('NDPA.G.02', '1.1.vii',  0.8, 'partial',
     'Privacy policy is part of the required cybersecurity policy framework.'),
    ('NDPA.G.03', '1.1.vii',  0.8, 'partial',
     'Data protection programme overlaps with CBN cybersecurity programme.'),
    ('NDPA.G.04', '1.1.v',    0.9, 'equivalent',
     'Data protection training = CBN annual security awareness training requirement.'),
    ('NDPA.G.05', '1.1.i',    0.8, 'partial',
     'Board accountability for data protection = CBN board cybersecurity oversight.'),

    # Security measures
    ('NDPA.PS.03', '3.2.i',   0.9, 'equivalent',
     'Technical security measures = CBN access control policy requirement.'),
    ('NDPA.PS.06', '3.6.ii',  0.9, 'equivalent',
     'Data encryption = CBN encryption of sensitive and customer data.'),
    ('NDPA.PS.07', '3.2.i',   1.0, 'equivalent',
     'Access control to personal data = CBN RBAC access control policy.'),
    ('NDPA.PS.07', '3.2.iv',  0.9, 'equivalent',
     'Access control review = CBN quarterly access review requirement.'),
    ('NDPA.PS.08', '3.3.i',   0.8, 'partial',
     'Ongoing confidentiality/availability = CBN SOC monitoring requirement.'),

    # Breach notification
    ('NDPA.BR.02', '3.4.iii', 0.9, 'equivalent',
     '72-hour NDPC notification and CBN 24-hour notification — both are time-bound breach reporting obligations.'),
    ('NDPA.BR.03', '3.4.iii', 0.8, 'partial',
     'Data subject notification is an additional step beyond the CBN breach notification requirement.'),
    ('NDPA.BR.04', 'APP7.2',  0.9, 'equivalent',
     'NDPA breach register = CBN incident log (CBN Appendix VII).'),
    ('NDPA.BR.01', '3.4.i',   0.8, 'partial',
     'Breach detection and assessment aligns with CBN incident response plan requirement.'),

    # Third-party
    ('NDPA.TP.01', '2.3.i',   0.9, 'equivalent',
     'Data Processing Agreement = CBN third-party risk policy requirement.'),
    ('NDPA.TP.02', '2.3.ii',  0.9, 'equivalent',
     'Processor due diligence = CBN annual critical vendor risk assessment.'),

    # Documentation & audit
    ('NDPA.DP2.01', '2.2.i',  0.8, 'partial',
     'Record of Processing Activities (RoPA) is similar to CBN information asset register.'),
    ('NDPA.DP2.03', '1.4.i',  0.9, 'equivalent',
     'Data protection audit = CBN exam preparedness and internal audit requirement.'),

    # Lawful basis
    ('NDPA.L.01', '6.1.i',    0.7, 'related',
     'Lawful basis for processing aligns with NDPA compliance under CBN regulatory framework.'),
]


def seed_ndpa(conn, cur, ts):
    ndpa_row = cur.execute(
        "SELECT id FROM frameworks WHERE code='NDPA'"
    ).fetchone()
    if not ndpa_row:
        print('[ERROR] NDPA framework row not found.')
        return
    ndpa_id = ndpa_row['id']

    cur.execute("SELECT COUNT(*) FROM framework_domains WHERE framework_id=?", (ndpa_id,))
    if cur.fetchone()[0] == 0:
        for code, title, desc, weight, sort_order in NDPA_DOMAINS:
            cur.execute(
                """INSERT OR IGNORE INTO framework_domains
                   (framework_id, code, title, description, weight, sort_order)
                   VALUES (?,?,?,?,?,?)""",
                (ndpa_id, code, title, desc, weight, sort_order)
            )
        conn.commit()
        print(f'[OK] Seeded {len(NDPA_DOMAINS)} NDPA 2023 domains')

    cur.execute("SELECT COUNT(*) FROM framework_controls WHERE framework_id=?", (ndpa_id,))
    if cur.fetchone()[0] == 0:
        seeded = 0
        for dom_code, ref_code, title, desc, guidance, weight, critical in NDPA_CONTROLS:
            dom = cur.execute(
                "SELECT id FROM framework_domains WHERE framework_id=? AND code=?",
                (ndpa_id, dom_code)
            ).fetchone()
            if dom:
                cur.execute(
                    """INSERT OR IGNORE INTO framework_controls
                       (domain_id, framework_id, ref_code, title, description,
                        guidance, weight, is_critical, evidence_types, industry_tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (dom['id'], ndpa_id, ref_code, title, desc, guidance, weight,
                     critical, '["policy","document","record","certificate"]',
                     '["fintech","banking","health","retail","all"]')
                )
                seeded += 1
        conn.commit()
        critical_count = len([c for c in NDPA_CONTROLS if c[6]])
        print(f'[OK] Seeded {seeded} NDPA 2023 controls ({critical_count} critical)')

    # NDPA ↔ ISO 27001 mappings
    iso_row = cur.execute("SELECT id FROM frameworks WHERE code='ISO27001'").fetchone()
    if iso_row:
        iso_id = iso_row['id']
        mapped = 0
        for ndpa_ref, iso_ref, confidence, mtype, notes in NDPA_ISO_MAPPINGS:
            ndpa_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (ndpa_id, ndpa_ref)
            ).fetchone()
            iso_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (iso_id, iso_ref)
            ).fetchone()
            if ndpa_ctrl and iso_ctrl:
                for a, b in [(ndpa_ctrl['id'], iso_ctrl['id']),
                             (iso_ctrl['id'], ndpa_ctrl['id'])]:
                    cur.execute(
                        """INSERT OR IGNORE INTO control_mappings
                           (control_id_a, control_id_b, confidence, mapping_type, notes, created_at)
                           VALUES (?,?,?,?,?,?)""",
                        (a, b, confidence, mtype, notes, ts)
                    )
                mapped += 1
        conn.commit()
        print(f'[OK] Seeded {mapped} NDPA↔ISO mappings ({mapped*2} bidirectional)')

    # NDPA ↔ CBN mappings
    cbn_row = cur.execute("SELECT id FROM frameworks WHERE code='CBN'").fetchone()
    if cbn_row:
        cbn_id = cbn_row['id']
        mapped = 0
        skipped = 0
        for ndpa_ref, cbn_ref, confidence, mtype, notes in NDPA_CBN_MAPPINGS:
            ndpa_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (ndpa_id, ndpa_ref)
            ).fetchone()
            cbn_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (cbn_id, cbn_ref)
            ).fetchone()
            if ndpa_ctrl and cbn_ctrl:
                for a, b in [(ndpa_ctrl['id'], cbn_ctrl['id']),
                             (cbn_ctrl['id'], ndpa_ctrl['id'])]:
                    cur.execute(
                        """INSERT OR IGNORE INTO control_mappings
                           (control_id_a, control_id_b, confidence, mapping_type, notes, created_at)
                           VALUES (?,?,?,?,?,?)""",
                        (a, b, confidence, mtype, notes, ts)
                    )
                mapped += 1
            else:
                skipped += 1
        conn.commit()
        print(f'[OK] Seeded {mapped} NDPA↔CBN mappings ({mapped*2} bidirectional, {skipped} skipped)')


def seed(db_path: str = DB_PATH):
    if not os.path.exists(db_path):
        print(f'[ERROR] Database not found: {db_path}'); return
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    ts  = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    seed_ndpa(conn, cur, ts)
    conn.close()
    print(f'[DONE] NDPA 2023: {len(NDPA_CONTROLS)} controls')


if __name__ == '__main__':
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else DB_PATH
    seed(path)
