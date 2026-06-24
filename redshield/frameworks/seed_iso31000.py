"""
RedShield Compliance OS — ISO 31000:2018 Risk Management Seed
Source: ISO 31000:2018 — Principles, Framework, Process
"""
import sqlite3, os
from datetime import datetime

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv('DB_PATH', os.path.join(_BASE_DIR, 'data', 'redshield.db'))

ISO31000_DOMAINS = [
    ('PRINCIPLES', 'Risk Management Principles',
     'Integrated, structured, customised, inclusive, dynamic, best available information, human and cultural factors, continual improvement.',
     1.5, 1),
    ('FRAMEWORK',  'Risk Management Framework',
     'Leadership commitment, integration, design, implementation, evaluation, improvement.',
     2.0, 2),
    ('PROCESS',    'Risk Management Process',
     'Communication & consultation, scope & criteria, risk assessment (identification, analysis, evaluation), risk treatment, monitoring & review.',
     2.5, 3),
]

ISO31000_CONTROLS = [
    # ── Principles ───────────────────────────────────────────────────────────
    ('PRINCIPLES', 'ISO31000.P.01', 'Integrated',
     'Risk management is an integral part of all organisational activities.',
     'Evidence: Risk management policy embedded in strategic planning; risk register linked to business objectives.',
     1.5, 1),
    ('PRINCIPLES', 'ISO31000.P.02', 'Structured and comprehensive',
     'A structured and comprehensive approach to risk management contributes to consistent and comparable results.',
     'Evidence: Documented risk management methodology, consistent risk assessment templates.',
     1.0, 0),
    ('PRINCIPLES', 'ISO31000.P.03', 'Customised',
     'The risk management framework and process are customised and proportionate to the organisation\'s context.',
     'Evidence: Risk criteria aligned to org risk appetite, customised risk scales.',
     1.5, 1),
    ('PRINCIPLES', 'ISO31000.P.04', 'Inclusive',
     'Appropriate and timely involvement of stakeholders enables their knowledge, views and perceptions to be considered.',
     'Evidence: Stakeholder register, consultation records, risk workshop attendance.',
     1.0, 0),
    ('PRINCIPLES', 'ISO31000.P.05', 'Dynamic',
     'Risks can emerge, change, or disappear as the organisation\'s external and internal context changes.',
     'Evidence: Risk review triggers documented, risk register updated after significant events.',
     1.5, 1),
    ('PRINCIPLES', 'ISO31000.P.06', 'Best available information',
     'Inputs to risk management are based on historical and current information and on future expectations.',
     'Evidence: Data sources documented in risk assessments, assumptions stated explicitly.',
     1.0, 0),
    ('PRINCIPLES', 'ISO31000.P.07', 'Human and cultural factors',
     'Human behaviour and culture significantly influence all aspects of risk management.',
     'Evidence: Risk culture assessment, training records, management tone-at-top evidence.',
     1.0, 0),
    ('PRINCIPLES', 'ISO31000.P.08', 'Continual improvement',
     'Risk management is continually improved through learning and experience.',
     'Evidence: Annual review of risk management framework, improvement log, lessons learned records.',
     1.5, 1),

    # ── Framework ────────────────────────────────────────────────────────────
    ('FRAMEWORK', 'ISO31000.F.01', 'Leadership and commitment',
     'Top management demonstrates leadership and commitment to risk management.',
     'Evidence: Risk policy signed by CEO/board, management review agenda includes risk, risk resources allocated.',
     2.0, 1),
    ('FRAMEWORK', 'ISO31000.F.02', 'Integration',
     'Risk management is integrated into organisational governance, strategy, planning, operations, and reporting.',
     'Evidence: Risk embedded in strategic planning cycle, project management methodology, performance reporting.',
     2.0, 1),
    ('FRAMEWORK', 'ISO31000.F.03', 'Design of framework',
     'Framework designed to suit the organisation\'s needs, objectives, and context.',
     'Evidence: Risk management framework document, roles and responsibilities defined, scope statement.',
     1.5, 1),
    ('FRAMEWORK', 'ISO31000.F.04', 'Implementation',
     'Framework implemented consistently across the organisation.',
     'Evidence: Training records, risk register with entries from all business units, risk treatment plans.',
     2.0, 1),
    ('FRAMEWORK', 'ISO31000.F.05', 'Evaluation',
     'Framework effectiveness is periodically evaluated against its purpose, implementation plans, and behaviours.',
     'Evidence: Internal audit reports covering risk management, management review outputs, KPI tracking.',
     1.5, 1),
    ('FRAMEWORK', 'ISO31000.F.06', 'Improvement',
     'Framework is continually improved to address gaps and changes in context.',
     'Evidence: Improvement action log, updated framework documents, change records.',
     1.0, 0),

    # ── Process ──────────────────────────────────────────────────────────────
    ('PROCESS', 'ISO31000.PROC.01', 'Communication and consultation',
     'Communication and consultation with stakeholders throughout the risk management process.',
     'Evidence: Communication plan, risk meeting minutes, stakeholder feedback records.',
     1.5, 1),
    ('PROCESS', 'ISO31000.PROC.02', 'Scope, context, and criteria',
     'Scope, internal and external context, and risk criteria are defined before risk assessment.',
     'Evidence: Scope document, PESTLE/SWOT, risk criteria matrix, risk appetite and tolerance statement.',
     2.0, 1),
    ('PROCESS', 'ISO31000.PROC.03', 'Risk identification',
     'Risks are identified using appropriate methods to find, recognise, and describe risks.',
     'Evidence: Risk identification workshops, risk register with sources, threat register.',
     2.0, 1),
    ('PROCESS', 'ISO31000.PROC.04', 'Risk analysis',
     'Risks are analysed to understand the nature of risk, including consequence, likelihood, and level of risk.',
     'Evidence: Risk analysis methodology document, risk register with inherent risk scores, impact/likelihood matrix.',
     2.0, 1),
    ('PROCESS', 'ISO31000.PROC.05', 'Risk evaluation',
     'Results of risk analysis are compared against risk criteria to determine whether further action is required.',
     'Evidence: Risk heat map, risk prioritisation records, risk owner assignments, risk appetite comparison.',
     2.0, 1),
    ('PROCESS', 'ISO31000.PROC.06', 'Risk treatment',
     'Risk treatment options are selected and treatment plans implemented.',
     'Evidence: Risk treatment plan, accept/mitigate/transfer/avoid decisions, residual risk acceptance records.',
     2.0, 1),
    ('PROCESS', 'ISO31000.PROC.07', 'Monitoring and review',
     'Risks and the effectiveness of treatment plans are monitored and reviewed periodically.',
     'Evidence: Risk review meeting minutes, updated risk register (quarterly minimum), KRI reports.',
     1.5, 1),
    ('PROCESS', 'ISO31000.PROC.08', 'Recording and reporting',
     'Risk management activities and outcomes are recorded and reported appropriately.',
     'Evidence: Risk register, risk reports to management, board risk dashboard, audit trail of changes.',
     1.5, 1),
]

# ISO 31000 ↔ ISO 27001 mappings (risk management process overlaps)
ISO31000_ISO27001_MAPPINGS = [
    ('ISO31000.PROC.02', 'Cl.6.1.1',  0.9, 'equivalent',
     'Establishing scope and risk criteria = ISO 27001 Cl.6.1.1 general risk planning.'),
    ('ISO31000.PROC.03', 'Cl.6.1.2',  0.9, 'equivalent',
     'Risk identification = ISO 27001 risk assessment process.'),
    ('ISO31000.PROC.04', 'Cl.6.1.2',  0.9, 'equivalent',
     'Risk analysis = ISO 27001 risk analysis (consequence + likelihood).'),
    ('ISO31000.PROC.05', 'Cl.6.1.2',  0.9, 'equivalent',
     'Risk evaluation = ISO 27001 risk evaluation against criteria.'),
    ('ISO31000.PROC.06', 'Cl.6.1.3',  0.9, 'equivalent',
     'Risk treatment = ISO 27001 information security risk treatment.'),
    ('ISO31000.PROC.07', 'Cl.9.1',    0.8, 'partial',
     'Monitoring and review = ISO 27001 monitoring and measurement.'),
    ('ISO31000.PROC.08', 'Cl.7.5',    0.8, 'partial',
     'Recording and reporting = ISO 27001 documented information.'),
    ('ISO31000.F.01',    'Cl.5.1',    0.9, 'equivalent',
     'Leadership and commitment = ISO 27001 leadership commitment.'),
    ('ISO31000.F.02',    'Cl.4.4',    0.8, 'partial',
     'Integration = ISO 27001 ISMS integration into org processes.'),
]


def seed_iso31000(conn, cur, ts):
    fw_row = cur.execute("SELECT id FROM frameworks WHERE code='ISO31000'").fetchone()
    if not fw_row:
        print('[WARN] ISO31000 framework row not found — inserting.')
        cur.execute(
            """INSERT OR IGNORE INTO frameworks
               (code, name, version, description, issuer, region, is_active, sort_order)
               VALUES (?,?,?,?,?,?,1,?)""",
            ('ISO31000', 'ISO 31000 Risk Management', '2018',
             'International standard providing principles and guidelines for risk management.',
             'ISO', 'GLOBAL', 6)
        )
        conn.commit()
        fw_row = cur.execute("SELECT id FROM frameworks WHERE code='ISO31000'").fetchone()

    fw_id = fw_row['id']

    # Domains
    cur.execute("SELECT COUNT(*) FROM framework_domains WHERE framework_id=?", (fw_id,))
    if cur.fetchone()[0] == 0:
        for code, title, desc, weight, sort_order in ISO31000_DOMAINS:
            cur.execute(
                """INSERT OR IGNORE INTO framework_domains
                   (framework_id, code, title, description, weight, sort_order)
                   VALUES (?,?,?,?,?,?)""",
                (fw_id, code, title, desc, weight, sort_order)
            )
        conn.commit()
        print(f'[OK] Seeded {len(ISO31000_DOMAINS)} ISO 31000:2018 domains')

    # Controls
    cur.execute("SELECT COUNT(*) FROM framework_controls WHERE framework_id=?", (fw_id,))
    if cur.fetchone()[0] == 0:
        seeded = 0
        for dom_code, ref_code, title, desc, guidance, weight, critical in ISO31000_CONTROLS:
            dom = cur.execute(
                "SELECT id FROM framework_domains WHERE framework_id=? AND code=?",
                (fw_id, dom_code)
            ).fetchone()
            if dom:
                cur.execute(
                    """INSERT OR IGNORE INTO framework_controls
                       (domain_id, framework_id, ref_code, title, description,
                        guidance, weight, is_critical, evidence_types, industry_tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (dom['id'], fw_id, ref_code, title, desc, guidance, weight,
                     critical, '["policy","document","report","register"]', '["all"]')
                )
                seeded += 1
        conn.commit()
        crit = len([c for c in ISO31000_CONTROLS if c[6]])
        print(f'[OK] Seeded {seeded} ISO 31000:2018 controls ({crit} critical)')

    # ISO 31000 ↔ ISO 27001 mappings
    iso27001_row = cur.execute("SELECT id FROM frameworks WHERE code='ISO27001'").fetchone()
    if iso27001_row:
        iso27001_id = iso27001_row['id']
        mapped = 0
        for ref31k, ref27k, conf, mtype, notes in ISO31000_ISO27001_MAPPINGS:
            ctrl_31k = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (fw_id, ref31k)
            ).fetchone()
            ctrl_27k = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (iso27001_id, ref27k)
            ).fetchone()
            if ctrl_31k and ctrl_27k:
                for a, b in [(ctrl_31k['id'], ctrl_27k['id']),
                             (ctrl_27k['id'], ctrl_31k['id'])]:
                    cur.execute(
                        """INSERT OR IGNORE INTO control_mappings
                           (control_id_a, control_id_b, confidence, mapping_type, notes, created_at)
                           VALUES (?,?,?,?,?,?)""",
                        (a, b, conf, mtype, notes, ts)
                    )
                mapped += 1
        conn.commit()
        print(f'[OK] Seeded {mapped} ISO31000↔ISO27001 mappings ({mapped*2} bidirectional)')


def seed(db_path: str = DB_PATH):
    if not os.path.exists(db_path):
        print(f'[ERROR] DB not found: {db_path}'); return
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    ts = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    seed_iso31000(conn, cur, ts)
    conn.close()
    print(f'[DONE] ISO 31000:2018 — {len(ISO31000_CONTROLS)} controls')


if __name__ == '__main__':
    import sys
    seed(sys.argv[1] if len(sys.argv) > 1 else DB_PATH)
