"""
RedShield Cyber — Compliance Engine
Core business logic for CBN Cybersecurity Framework assessments.
Used by compliance_routes.py (Flask Blueprint).
"""

import sqlite3
import json
from datetime import datetime, timedelta
from typing import Optional

DB_PATH = '/app/data/redshield.db'


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def now_str():
    return datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')


def audit(conn, org_id: int, user_id: int, action: str, entity_type: str,
          entity_id: Optional[int] = None, details: Optional[str] = None):
    conn.execute(
        """INSERT INTO compliance_audit_log
           (org_id, user_id, action, entity_type, entity_id, details, created_at)
           VALUES (?,?,?,?,?,?,?)""",
        (org_id, user_id, action, entity_type, entity_id, details, now_str())
    )


# ============================================================================
# ASSESSMENTS
# ============================================================================

def create_assessment(org_id: int, user_id: int, name: str,
                      assessment_type: str = 'annual', notes: str = '') -> int:
    """Create a new assessment and pre-populate all requirement responses."""
    conn = get_db()
    ts = now_str()

    cur = conn.cursor()
    cur.execute(
        """INSERT INTO compliance_assessments
           (org_id, name, assessment_type, status, created_by, created_at, notes)
           VALUES (?,?,?,?,?,?,?)""",
        (org_id, name, assessment_type, 'in_progress', user_id, ts, notes)
    )
    assessment_id = cur.lastrowid

    # Pre-populate all responses as 'not_assessed'
    reqs = conn.execute("SELECT id FROM cbn_requirements").fetchall()
    for req in reqs:
        conn.execute(
            """INSERT OR IGNORE INTO assessment_responses
               (assessment_id, requirement_id, status, score, updated_at)
               VALUES (?,?,'not_assessed',0,?)""",
            (assessment_id, req['id'], ts)
        )

    audit(conn, org_id, user_id, 'create', 'assessment', assessment_id,
          f'Created {assessment_type} assessment: {name}')
    conn.commit()
    conn.close()
    return assessment_id


def get_assessment(assessment_id: int, org_id: int) -> Optional[dict]:
    conn = get_db()
    row = conn.execute(
        """SELECT a.*, u.email as created_by_email
           FROM compliance_assessments a
           JOIN users u ON a.created_by = u.id
           WHERE a.id=? AND a.org_id=?""",
        (assessment_id, org_id)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def list_assessments(org_id: int) -> list:
    conn = get_db()
    rows = conn.execute(
        """SELECT a.*,
                  (SELECT COUNT(*) FROM assessment_responses r WHERE r.assessment_id=a.id
                   AND r.status != 'not_assessed') as answered_count,
                  (SELECT COUNT(*) FROM cbn_requirements) as total_reqs
           FROM compliance_assessments a
           WHERE a.org_id=?
           ORDER BY a.created_at DESC""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_response(assessment_id: int, requirement_id: int, org_id: int,
                    user_id: int, status: str, evidence_note: str = '',
                    assessor_note: str = '') -> bool:
    """Update a single requirement response."""
    score_map = {
        'compliant':       1.0,
        'partial':         0.5,
        'non_compliant':   0.0,
        'not_applicable':  1.0,   # N/A counts as full for scoring
        'not_assessed':    0.0,
    }
    score = score_map.get(status, 0.0)
    ts = now_str()

    conn = get_db()
    # Verify assessment belongs to org
    row = conn.execute(
        "SELECT id FROM compliance_assessments WHERE id=? AND org_id=?",
        (assessment_id, org_id)
    ).fetchone()
    if not row:
        conn.close()
        return False

    conn.execute(
        """UPDATE assessment_responses
           SET status=?, score=?, evidence_note=?, assessor_note=?,
               updated_by=?, updated_at=?
           WHERE assessment_id=? AND requirement_id=?""",
        (status, score, evidence_note, assessor_note, user_id, ts,
         assessment_id, requirement_id)
    )

    # Auto-create/resolve gap records
    if status == 'non_compliant':
        req = conn.execute(
            "SELECT ref_code, is_critical FROM cbn_requirements WHERE id=?",
            (requirement_id,)
        ).fetchone()
        risk = 'high' if (req and req['is_critical']) else 'medium'
        existing = conn.execute(
            "SELECT id FROM compliance_gaps WHERE assessment_id=? AND requirement_id=? AND status!='resolved'",
            (assessment_id, requirement_id)
        ).fetchone()
        if not existing:
            conn.execute(
                """INSERT INTO compliance_gaps
                   (org_id, assessment_id, requirement_id, risk_level, status, created_at)
                   VALUES (?,?,?,?,'open',?)""",
                (org_id, assessment_id, requirement_id, risk, ts)
            )
    elif status in ('compliant', 'not_applicable'):
        conn.execute(
            """UPDATE compliance_gaps SET status='resolved', resolved_at=?
               WHERE assessment_id=? AND requirement_id=? AND status!='resolved'""",
            (ts, assessment_id, requirement_id)
        )

    audit(conn, org_id, user_id, 'update_response', 'assessment_response',
          assessment_id, f'req_id={requirement_id} status={status}')
    conn.commit()
    conn.close()
    return True


def calculate_scores(assessment_id: int, org_id: int) -> dict:
    """Return per-section scores and overall compliance score."""
    conn = get_db()

    sections = conn.execute(
        "SELECT * FROM cbn_sections ORDER BY sort_order"
    ).fetchall()

    section_scores = {}
    total_weighted = 0.0
    total_weight = 0.0

    for sec in sections:
        reqs = conn.execute(
            "SELECT r.id, r.weight FROM cbn_requirements r WHERE r.section_id=?",
            (sec['id'],)
        ).fetchall()

        if not reqs:
            continue

        sec_score = 0.0
        sec_weight = sum(r['weight'] for r in reqs)

        for req in reqs:
            resp = conn.execute(
                """SELECT score FROM assessment_responses
                   WHERE assessment_id=? AND requirement_id=?""",
                (assessment_id, req['id'])
            ).fetchone()
            if resp:
                sec_score += resp['score'] * req['weight']

        pct = (sec_score / sec_weight * 100) if sec_weight > 0 else 0
        section_scores[sec['code']] = {
            'title': sec['title'],
            'score': round(pct, 1),
            'weight': sec['weight'],
        }
        total_weighted += pct * sec['weight']
        total_weight += sec['weight']

    overall = round(total_weighted / total_weight, 1) if total_weight > 0 else 0

    # Status breakdown
    resp_counts = conn.execute(
        """SELECT status, COUNT(*) as cnt FROM assessment_responses
           WHERE assessment_id=? GROUP BY status""",
        (assessment_id,)
    ).fetchall()
    counts = {r['status']: r['cnt'] for r in resp_counts}
    total = sum(counts.values())

    conn.close()
    return {
        'overall': overall,
        'rating':  'compliant' if overall >= 80 else ('partial' if overall >= 50 else 'non_compliant'),
        'sections': section_scores,
        'counts':   counts,
        'total_requirements': total,
    }


def complete_assessment(assessment_id: int, org_id: int, user_id: int) -> dict:
    """Mark assessment complete and save final scores."""
    scores = calculate_scores(assessment_id, org_id)
    ts = now_str()
    conn = get_db()
    conn.execute(
        """UPDATE compliance_assessments
           SET status='completed', overall_score=?, risk_rating=?, completed_at=?
           WHERE id=? AND org_id=?""",
        (scores['overall'], scores['rating'], ts, assessment_id, org_id)
    )
    audit(conn, org_id, user_id, 'complete', 'assessment', assessment_id,
          f"Score: {scores['overall']}% ({scores['rating']})")
    conn.commit()
    conn.close()
    return scores


# ============================================================================
# GAPS
# ============================================================================

def list_gaps(org_id: int, assessment_id: Optional[int] = None,
              status: Optional[str] = None) -> list:
    conn = get_db()
    q = """SELECT g.*, r.ref_code, r.title as req_title, r.section_code,
                  s.title as section_title
           FROM compliance_gaps g
           JOIN cbn_requirements r ON g.requirement_id = r.id
           JOIN cbn_sections s ON r.section_id = s.id
           WHERE g.org_id=?"""
    params = [org_id]
    if assessment_id:
        q += " AND g.assessment_id=?"
        params.append(assessment_id)
    if status:
        q += " AND g.status=?"
        params.append(status)
    q += " ORDER BY g.risk_level, g.created_at"
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_gap(gap_id: int, org_id: int, user_id: int,
               remediation_plan: str = '', owner: str = '',
               target_date: str = '', status: str = '',
               gap_description: str = '') -> bool:
    conn = get_db()
    row = conn.execute(
        "SELECT id FROM compliance_gaps WHERE id=? AND org_id=?",
        (gap_id, org_id)
    ).fetchone()
    if not row:
        conn.close()
        return False

    ts = now_str()
    resolved_at = ts if status == 'resolved' else None
    conn.execute(
        """UPDATE compliance_gaps
           SET remediation_plan=?, owner=?, target_date=?, status=?,
               gap_description=?, resolved_at=?, updated_at=?
           WHERE id=? AND org_id=?""",
        (remediation_plan, owner, target_date,
         status or 'open', gap_description, resolved_at, ts, gap_id, org_id)
    )
    audit(conn, org_id, user_id, 'update', 'gap', gap_id, f'status={status}')
    conn.commit()
    conn.close()
    return True


# ============================================================================
# INCIDENTS
# ============================================================================

def create_incident(org_id: int, user_id: int, data: dict) -> int:
    conn = get_db()
    ts = now_str()

    # Auto-generate reference number
    count = conn.execute(
        "SELECT COUNT(*) FROM compliance_incidents WHERE org_id=?", (org_id,)
    ).fetchone()[0]
    ref = f"INC-{datetime.utcnow().year}-{str(count+1).zfill(3)}"

    cur = conn.cursor()
    cur.execute(
        """INSERT INTO compliance_incidents
           (org_id, incident_ref, title, incident_type, severity, status,
            description, systems_affected, data_compromised, estimated_loss,
            detected_at, reported_internally, created_by, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (org_id, ref,
         data.get('title', ''), data.get('incident_type', 'other'),
         data.get('severity', 'medium'), data.get('status', 'open'),
         data.get('description', ''), data.get('systems_affected', ''),
         data.get('data_compromised', ''), data.get('estimated_loss') or None,
         data.get('detected_at', ts), data.get('reported_internally', ts),
         user_id, ts)
    )
    incident_id = cur.lastrowid
    audit(conn, org_id, user_id, 'create', 'incident', incident_id,
          f'Incident: {ref}')
    conn.commit()
    conn.close()
    return incident_id


def list_incidents(org_id: int) -> list:
    conn = get_db()
    rows = conn.execute(
        """SELECT i.*, u.email as reporter_email,
                  CASE
                    WHEN i.cbn_reported_at IS NOT NULL THEN 'reported'
                    WHEN (julianday('now') - julianday(i.detected_at)) * 24 > 24 THEN 'overdue'
                    ELSE 'pending'
                  END as cbn_status
           FROM compliance_incidents i
           JOIN users u ON i.created_by = u.id
           WHERE i.org_id=?
           ORDER BY i.created_at DESC""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_incident(incident_id: int, org_id: int, user_id: int,
                    data: dict) -> bool:
    conn = get_db()
    row = conn.execute(
        "SELECT id FROM compliance_incidents WHERE id=? AND org_id=?",
        (incident_id, org_id)
    ).fetchone()
    if not row:
        conn.close()
        return False

    ts = now_str()
    conn.execute(
        """UPDATE compliance_incidents
           SET status=?, cbn_reported_at=?, cbn_report_ref=?,
               resolved_at=?, lessons_learned=?, updated_at=?
           WHERE id=? AND org_id=?""",
        (data.get('status'),
         data.get('cbn_reported_at'),
         data.get('cbn_report_ref', ''),
         data.get('resolved_at'),
         data.get('lessons_learned', ''),
         ts, incident_id, org_id)
    )
    # Add updated_at column if not present (migration safety)
    audit(conn, org_id, user_id, 'update', 'incident', incident_id)
    conn.commit()
    conn.close()
    return True


# ============================================================================
# BOARD REPORTS
# ============================================================================

def create_board_report(org_id: int, user_id: int, data: dict) -> int:
    conn = get_db()
    ts = now_str()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO compliance_board_reports
           (org_id, quarter, title, risk_assessment, security_initiatives,
            incidents_summary, vuln_summary, risk_threshold,
            cbn_recommendations, ciso_narrative, overall_status, created_by, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,'draft',?,?)""",
        (org_id, data.get('quarter', ''),
         data.get('title', f"Board Report {data.get('quarter','')}"),
         data.get('risk_assessment', ''), data.get('security_initiatives', ''),
         data.get('incidents_summary', ''), data.get('vuln_summary', ''),
         data.get('risk_threshold', ''), data.get('cbn_recommendations', ''),
         data.get('ciso_narrative', ''), user_id, ts)
    )
    report_id = cur.lastrowid
    audit(conn, org_id, user_id, 'create', 'board_report', report_id)
    conn.commit()
    conn.close()
    return report_id


def list_board_reports(org_id: int) -> list:
    conn = get_db()
    rows = conn.execute(
        """SELECT r.*, u.email as created_by_email
           FROM compliance_board_reports r
           JOIN users u ON r.created_by = u.id
           WHERE r.org_id=?
           ORDER BY r.created_at DESC""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ============================================================================
# ISSC MEETINGS
# ============================================================================

def create_issc_meeting(org_id: int, user_id: int, data: dict) -> int:
    conn = get_db()
    ts = now_str()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO compliance_issc_meetings
           (org_id, meeting_date, quarter, agenda, attendees, minutes,
            action_items, next_meeting, created_by, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (org_id, data.get('meeting_date', ''), data.get('quarter', ''),
         data.get('agenda', ''), data.get('attendees', ''),
         data.get('minutes', ''), data.get('action_items', '[]'),
         data.get('next_meeting', ''), user_id, ts)
    )
    meeting_id = cur.lastrowid
    audit(conn, org_id, user_id, 'create', 'issc_meeting', meeting_id)
    conn.commit()
    conn.close()
    return meeting_id


def list_issc_meetings(org_id: int) -> list:
    conn = get_db()
    rows = conn.execute(
        """SELECT m.*, u.email as created_by_email
           FROM compliance_issc_meetings m
           JOIN users u ON m.created_by = u.id
           WHERE m.org_id=?
           ORDER BY m.meeting_date DESC""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ============================================================================
# CTI REPORTS
# ============================================================================

def create_cti_report(org_id: int, user_id: int, data: dict) -> int:
    conn = get_db()
    ts = now_str()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO compliance_cti_reports
           (org_id, report_month, report_title, threat_summary, iocs,
            threats_observed, recommendations, submitted_to_cbn, submitted_at,
            cbn_ref, created_by, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (org_id, data.get('report_month', ''), data.get('report_title', ''),
         data.get('threat_summary', ''), data.get('iocs', '[]'),
         data.get('threats_observed', ''), data.get('recommendations', ''),
         0, None, '', user_id, ts)
    )
    report_id = cur.lastrowid
    audit(conn, org_id, user_id, 'create', 'cti_report', report_id)
    conn.commit()
    conn.close()
    return report_id


def list_cti_reports(org_id: int) -> list:
    conn = get_db()
    rows = conn.execute(
        """SELECT r.*, u.email as created_by_email
           FROM compliance_cti_reports r
           JOIN users u ON r.created_by = u.id
           WHERE r.org_id=?
           ORDER BY r.report_month DESC""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ============================================================================
# THIRD-PARTY VENDORS
# ============================================================================

def create_third_party(org_id: int, user_id: int, data: dict) -> int:
    conn = get_db()
    ts = now_str()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO compliance_third_parties
           (org_id, vendor_name, service_type, risk_level, contract_start,
            contract_end, data_access, notes, review_status, created_by, created_at)
           VALUES (?,?,?,?,?,?,?,?,'pending',?,?)""",
        (org_id, data.get('vendor_name', ''), data.get('service_type', ''),
         data.get('risk_level', 'medium'),
         data.get('contract_start') or None, data.get('contract_end') or None,
         int(data.get('data_access', 0)), data.get('notes', ''),
         user_id, ts)
    )
    vendor_id = cur.lastrowid
    audit(conn, org_id, user_id, 'create', 'third_party', vendor_id)
    conn.commit()
    conn.close()
    return vendor_id


def list_third_parties(org_id: int) -> list:
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM compliance_third_parties WHERE org_id=? ORDER BY vendor_name",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ============================================================================
# DASHBOARD SUMMARY
# ============================================================================

def get_compliance_summary(org_id: int) -> dict:
    """Dashboard overview for the compliance home page."""
    conn = get_db()

    # Latest completed assessment
    latest = conn.execute(
        """SELECT * FROM compliance_assessments
           WHERE org_id=? AND status='completed'
           ORDER BY completed_at DESC LIMIT 1""",
        (org_id,)
    ).fetchone()

    # In-progress assessment
    in_progress = conn.execute(
        """SELECT * FROM compliance_assessments
           WHERE org_id=? AND status='in_progress'
           ORDER BY created_at DESC LIMIT 1""",
        (org_id,)
    ).fetchone()

    # Open gaps
    gap_counts = conn.execute(
        """SELECT risk_level, COUNT(*) as cnt
           FROM compliance_gaps WHERE org_id=? AND status='open'
           GROUP BY risk_level""",
        (org_id,)
    ).fetchall()
    gaps = {r['risk_level']: r['cnt'] for r in gap_counts}

    # Incidents — overdue CBN reporting
    overdue_incidents = conn.execute(
        """SELECT COUNT(*) as cnt FROM compliance_incidents
           WHERE org_id=? AND cbn_reported_at IS NULL
           AND (julianday('now') - julianday(detected_at)) * 24 > 24""",
        (org_id,)
    ).fetchone()

    # ISSC — check if quarterly meeting is due (last meeting > 85 days ago)
    last_issc = conn.execute(
        "SELECT meeting_date FROM compliance_issc_meetings WHERE org_id=? ORDER BY meeting_date DESC LIMIT 1",
        (org_id,)
    ).fetchone()
    issc_due = True
    if last_issc:
        try:
            last = datetime.strptime(last_issc['meeting_date'], '%Y-%m-%d')
            issc_due = (datetime.utcnow() - last).days > 85
        except:
            pass

    # CTI — check if this month's report is submitted
    this_month = datetime.utcnow().strftime('%Y-%m')
    cti_this_month = conn.execute(
        """SELECT submitted_to_cbn FROM compliance_cti_reports
           WHERE org_id=? AND report_month=?""",
        (org_id, this_month)
    ).fetchone()

    # Board reports — last quarter
    board_count = conn.execute(
        "SELECT COUNT(*) as cnt FROM compliance_board_reports WHERE org_id=?",
        (org_id,)
    ).fetchone()

    conn.close()

    return {
        'latest_assessment':  dict(latest) if latest else None,
        'in_progress':        dict(in_progress) if in_progress else None,
        'open_gaps':          gaps,
        'total_open_gaps':    sum(gaps.values()),
        'overdue_incidents':  overdue_incidents['cnt'] if overdue_incidents else 0,
        'issc_meeting_due':   issc_due,
        'cti_this_month':     dict(cti_this_month) if cti_this_month else None,
        'board_reports_count': board_count['cnt'] if board_count else 0,
    }
