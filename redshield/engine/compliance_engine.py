"""
RedShield Compliance OS — Framework-Agnostic Compliance Engine
Replaces the CBN-only compliance_engine.py.

Key differences from original:
  - Works with ANY framework (CBN, ISO27001, NIST, PCI DSS, NDPA…)
  - Uses framework_controls / framework_domains instead of cbn_* tables
  - All functions accept framework_id to scope queries
  - Control mappings enable unified cross-framework view
  - Org profiling and framework recommendations built in
  - Assessment responses table renamed control_id (was requirement_id)
"""

import sqlite3
import json
from datetime import datetime, timedelta
from typing import Optional
import os

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv('DB_PATH', os.path.join(_BASE_DIR, 'data', 'redshield.db'))


# =============================================================================
# DB HELPERS
# =============================================================================

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def now_str() -> str:
    return datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')


def audit(conn, org_id: int, user_id: int, action: str, entity_type: str,
          entity_id: Optional[int] = None, details: Optional[str] = None,
          ip_address: Optional[str] = None):
    conn.execute(
        """INSERT INTO compliance_audit_log
           (org_id, user_id, action, entity_type, entity_id, details, ip_address, created_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (org_id, user_id, action, entity_type, entity_id, details, ip_address, now_str())
    )


# =============================================================================
# FRAMEWORKS
# =============================================================================

def list_frameworks(active_only: bool = True) -> list:
    """Return all available compliance frameworks."""
    conn = get_db()
    q = "SELECT * FROM frameworks"
    if active_only:
        q += " WHERE is_active=1"
    q += " ORDER BY sort_order"
    rows = conn.execute(q).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_framework(code: str) -> Optional[dict]:
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM frameworks WHERE code=?", (code,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_org_frameworks(org_id: int) -> list:
    """Return frameworks an org is actively working on."""
    conn = get_db()
    rows = conn.execute(
        """SELECT f.*, of.activated_at, of.is_primary, of.target_date
           FROM org_frameworks of
           JOIN frameworks f ON f.id = of.framework_id
           WHERE of.org_id=?
           ORDER BY of.is_primary DESC, f.sort_order""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def activate_framework(org_id: int, framework_id: int,
                       is_primary: bool = False, target_date: str = '') -> bool:
    conn = get_db()
    try:
        conn.execute(
            """INSERT OR IGNORE INTO org_frameworks
               (org_id, framework_id, activated_at, is_primary, target_date)
               VALUES (?,?,?,?,?)""",
            (org_id, framework_id, now_str(), int(is_primary), target_date)
        )
        conn.commit()
        return True
    except Exception as e:
        print(f'[ERROR] activate_framework: {e}')
        return False
    finally:
        conn.close()


# =============================================================================
# ORG PROFILE & FRAMEWORK RECOMMENDATION
# =============================================================================

def get_org_profile(org_id: int) -> Optional[dict]:
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM org_profiles WHERE org_id=?", (org_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def save_org_profile(org_id: int, user_id: int, data: dict) -> bool:
    """Upsert org profile from onboarding form data."""
    conn = get_db()
    ts = now_str()
    try:
        existing = conn.execute(
            "SELECT id FROM org_profiles WHERE org_id=?", (org_id,)
        ).fetchone()

        fields = [
            'industry', 'employee_band', 'country',
            'handles_payments', 'cbn_regulated', 'handles_personal_data',
            'uses_cloud', 'seeks_iso_cert', 'has_security_policy',
            'has_security_team', 'previous_audit', 'maturity_baseline',
        ]
        vals = {f: data.get(f, 0) for f in fields}
        # Coerce booleans
        bool_fields = ['handles_payments','cbn_regulated','handles_personal_data',
                       'uses_cloud','seeks_iso_cert','has_security_policy',
                       'has_security_team','previous_audit']
        for bf in bool_fields:
            vals[bf] = int(bool(vals[bf]))

        if existing:
            sets = ', '.join(f"{f}=?" for f in fields)
            conn.execute(
                f"UPDATE org_profiles SET {sets}, updated_at=? WHERE org_id=?",
                list(vals.values()) + [ts, org_id]
            )
        else:
            cols = ', '.join(['org_id'] + fields + ['onboarding_complete', 'created_at'])
            placeholders = ', '.join(['?'] * (len(fields) + 3))
            conn.execute(
                f"INSERT INTO org_profiles ({cols}) VALUES ({placeholders})",
                [org_id] + list(vals.values()) + [0, ts]
            )
        conn.commit()
        audit(conn, org_id, user_id, 'upsert', 'org_profile', org_id)
        conn.commit()
        return True
    except Exception as e:
        print(f'[ERROR] save_org_profile: {e}')
        return False
    finally:
        conn.close()


def recommend_frameworks(org_id: int) -> list:
    """
    Based on org profile, return recommended framework codes in priority order.
    Always includes ISO 27001 as the foundational standard.
    """
    profile = get_org_profile(org_id)
    recommended = ['ISO27001']  # baseline for every org

    if profile:
        if profile.get('cbn_regulated'):
            recommended.insert(0, 'CBN')   # anchor for Nigerian financial orgs
        if profile.get('handles_payments'):
            recommended.append('PCI_DSS')
        if profile.get('handles_personal_data'):
            recommended.append('NDPA')
        if profile.get('seeks_iso_cert') and 'ISO27001' not in recommended:
            recommended.append('ISO27001')

    conn = get_db()
    rows = conn.execute(
        f"""SELECT * FROM frameworks
            WHERE code IN ({','.join('?' * len(recommended))})
            AND is_active=1""",
        recommended
    ).fetchall()
    conn.close()

    # Preserve recommended order
    order = {code: i for i, code in enumerate(recommended)}
    return sorted([dict(r) for r in rows], key=lambda x: order.get(x['code'], 99))


def complete_onboarding(org_id: int, user_id: int) -> list:
    """
    Mark onboarding complete, activate recommended frameworks,
    set CBN as primary if applicable. Returns activated frameworks.
    """
    recommendations = recommend_frameworks(org_id)
    conn = get_db()

    profile = conn.execute(
        "SELECT cbn_regulated FROM org_profiles WHERE org_id=?", (org_id,)
    ).fetchone()
    cbn_primary = profile and profile['cbn_regulated']

    for fw in recommendations:
        is_primary = (fw['code'] == 'CBN' and cbn_primary) or \
                     (fw['code'] == 'ISO27001' and not cbn_primary)
        conn.execute(
            """INSERT OR IGNORE INTO org_frameworks
               (org_id, framework_id, activated_at, is_primary)
               VALUES (?,?,?,?)""",
            (org_id, fw['id'], now_str(), int(is_primary))
        )

    conn.execute(
        "UPDATE org_profiles SET onboarding_complete=1 WHERE org_id=?", (org_id,)
    )
    conn.commit()
    audit(conn, org_id, user_id, 'complete_onboarding', 'org_profile', org_id,
          f'Activated: {[f["code"] for f in recommendations]}')
    conn.commit()
    conn.close()
    return recommendations


# =============================================================================
# ASSESSMENTS  (framework-aware)
# =============================================================================

def create_assessment(org_id: int, user_id: int, name: str,
                      framework_id: int, assessment_type: str = 'annual',
                      notes: str = '') -> int:
    """Create a new assessment. Validates framework is activated for this org."""
    conn = get_db()
    ts = now_str()
    cur = conn.cursor()

    # Validate that this org has activated this framework.
    # If not yet activated, auto-activate it so the user isn't blocked.
    activated = conn.execute(
        "SELECT id FROM org_frameworks WHERE org_id=? AND framework_id=?",
        (org_id, framework_id)
    ).fetchone()
    if not activated:
        conn.execute(
            """INSERT OR IGNORE INTO org_frameworks
               (org_id, framework_id, activated_at, is_primary)
               VALUES (?,?,?,0)""",
            (org_id, framework_id, ts)
        )
        conn.commit()

    cur.execute(
        """INSERT INTO assessments
           (org_id, framework_id, name, assessment_type, status,
            created_by, created_at, notes)
           VALUES (?,?,?,?,?,?,?,?)""",
        (org_id, framework_id, name, assessment_type, 'in_progress',
         user_id, ts, notes)
    )
    assessment_id = cur.lastrowid

    # Pre-populate all controls as 'not_assessed'
    controls = conn.execute(
        "SELECT id FROM framework_controls WHERE framework_id=?", (framework_id,)
    ).fetchall()

    for ctrl in controls:
        conn.execute(
            """INSERT OR IGNORE INTO assessment_responses
               (assessment_id, control_id, status, score, updated_at)
               VALUES (?,?,'not_assessed',0,?)""",
            (assessment_id, ctrl['id'], ts)
        )

    audit(conn, org_id, user_id, 'create', 'assessment', assessment_id,
          f'Created {assessment_type} assessment: {name} (framework_id={framework_id})')
    conn.commit()
    conn.close()
    return assessment_id


def get_assessment(assessment_id: int, org_id: int) -> Optional[dict]:
    conn = get_db()
    row = conn.execute(
        """SELECT a.*, u.email as created_by_email, f.code as framework_code,
                  f.name as framework_name
           FROM assessments a
           JOIN users u ON a.created_by = u.id
           JOIN frameworks f ON a.framework_id = f.id
           WHERE a.id=? AND a.org_id=?""",
        (assessment_id, org_id)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def list_assessments(org_id: int, framework_id: Optional[int] = None) -> list:
    conn = get_db()
    q = """SELECT a.*,
                  f.code as framework_code, f.name as framework_name,
                  (SELECT COUNT(*) FROM assessment_responses r
                   WHERE r.assessment_id=a.id AND r.status != 'not_assessed') as answered_count,
                  (SELECT COUNT(*) FROM framework_controls c
                   WHERE c.framework_id=a.framework_id) as total_controls
           FROM assessments a
           JOIN frameworks f ON a.framework_id = f.id
           WHERE a.org_id=?"""
    params = [org_id]
    if framework_id:
        q += " AND a.framework_id=?"
        params.append(framework_id)
    q += " ORDER BY a.created_at DESC"
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_assessment_section_data(assessment_id: int, org_id: int) -> list:
    """Return domains + controls + responses for the take-assessment view."""
    conn = get_db()

    # Verify ownership and get framework
    assessment = conn.execute(
        "SELECT framework_id FROM assessments WHERE id=? AND org_id=?",
        (assessment_id, org_id)
    ).fetchone()
    if not assessment:
        conn.close()
        return []

    framework_id = assessment['framework_id']
    domains = conn.execute(
        "SELECT * FROM framework_domains WHERE framework_id=? ORDER BY sort_order",
        (framework_id,)
    ).fetchall()

    section_data = []
    for domain in domains:
        controls = conn.execute(
            """SELECT c.*, ar.status, ar.score, ar.evidence_note, ar.assessor_note
               FROM framework_controls c
               LEFT JOIN assessment_responses ar
                 ON ar.control_id=c.id AND ar.assessment_id=?
               WHERE c.domain_id=?
               ORDER BY c.sort_order, c.ref_code""",
            (assessment_id, domain['id'])
        ).fetchall()
        section_data.append({
            'section': dict(domain),
            'requirements': [dict(c) for c in controls]
        })

    conn.close()
    return section_data


def get_assessment_progress(assessment_id: int) -> dict:
    conn = get_db()
    answered = conn.execute(
        """SELECT COUNT(*) as cnt FROM assessment_responses
           WHERE assessment_id=? AND status != 'not_assessed'""",
        (assessment_id,)
    ).fetchone()['cnt']

    assessment = conn.execute(
        "SELECT framework_id FROM assessments WHERE id=?",
        (assessment_id,)
    ).fetchone()
    total = 0
    if assessment:
        total = conn.execute(
            "SELECT COUNT(*) as cnt FROM framework_controls WHERE framework_id=?",
            (assessment['framework_id'],)
        ).fetchone()['cnt']

    conn.close()
    return {'answered': answered, 'total': total}


def update_response(assessment_id: int, control_id: int, org_id: int,
                    user_id: int, status: str, evidence_note: str = '',
                    assessor_note: str = '') -> bool:
    """Update a single control response. Auto-manages gaps."""
    score_map = {
        'compliant':      1.0,
        'partial':        0.5,
        'non_compliant':  0.0,
        'not_applicable': 1.0,
        'not_assessed':   0.0,
    }
    score = score_map.get(status, 0.0)
    ts = now_str()

    conn = get_db()
    row = conn.execute(
        "SELECT id, framework_id FROM assessments WHERE id=? AND org_id=?",
        (assessment_id, org_id)
    ).fetchone()
    if not row:
        conn.close()
        return False

    framework_id = row['framework_id']

    conn.execute(
        """UPDATE assessment_responses
           SET status=?, score=?, evidence_note=?, assessor_note=?,
               updated_by=?, updated_at=?
           WHERE assessment_id=? AND control_id=?""",
        (status, score, evidence_note, assessor_note, user_id, ts,
         assessment_id, control_id)
    )

    # ── Auto-manage gaps ─────────────────────────────────────────────────
    if status in ('non_compliant', 'partial'):
        ctrl = conn.execute(
            "SELECT ref_code, is_critical FROM framework_controls WHERE id=?",
            (control_id,)
        ).fetchone()
        if status == 'non_compliant':
            risk = 'high' if (ctrl and ctrl['is_critical']) else 'medium'
        else:
            risk = 'medium' if (ctrl and ctrl['is_critical']) else 'low'

        existing = conn.execute(
            """SELECT id, risk_level FROM compliance_gaps
               WHERE assessment_id=? AND control_id=? AND status!='resolved'""",
            (assessment_id, control_id)
        ).fetchone()
        if not existing:
            conn.execute(
                """INSERT INTO compliance_gaps
                   (org_id, assessment_id, control_id, framework_id,
                    risk_level, status, created_at)
                   VALUES (?,?,?,?,?,'open',?)""",
                (org_id, assessment_id, control_id, framework_id, risk, ts)
            )
        else:
            # Update risk level if it has changed (e.g. partial→non_compliant)
            if existing['risk_level'] != risk:
                conn.execute(
                    """UPDATE compliance_gaps SET risk_level=?, updated_at=?, updated_by=?
                       WHERE id=?""",
                    (risk, ts, user_id, existing['id'])
                )
    elif status in ('compliant', 'not_applicable'):
        conn.execute(
            """UPDATE compliance_gaps
               SET status='resolved', resolved_at=?
               WHERE assessment_id=? AND control_id=? AND status!='resolved'""",
            (ts, assessment_id, control_id)
        )

    audit(conn, org_id, user_id, 'update_response', 'assessment_response',
          assessment_id, f'control_id={control_id} status={status}')
    conn.commit()
    conn.close()

    # Propagate to mapped controls in other frameworks (confidence >= 0.7)
    propagate_response_to_mapped_controls(
        assessment_id, control_id, org_id, user_id,
        status, evidence_note, assessor_note
    )

    return True


# =============================================================================
# CROSS-FRAMEWORK RESPONSE PROPAGATION
# =============================================================================

def get_mapped_controls(control_id: int, min_confidence: float = 0.7) -> list:
    """
    Return all control IDs mapped to the given control with
    confidence >= min_confidence (bidirectional lookup).
    """
    conn = get_db()
    rows = conn.execute(
        """SELECT control_id_b AS mapped_id FROM control_mappings
           WHERE control_id_a=? AND confidence>=?
           UNION
           SELECT control_id_a FROM control_mappings
           WHERE control_id_b=? AND confidence>=?""",
        (control_id, min_confidence, control_id, min_confidence)
    ).fetchall()
    conn.close()
    return [r['mapped_id'] for r in rows]


def propagate_response_to_mapped_controls(
    source_assessment_id: int,
    source_control_id: int,
    org_id: int,
    user_id: int,
    status: str,
    evidence_note: str = '',
    assessor_note: str = '',
) -> None:
    """
    When a control is answered in one framework, automatically copy the
    response to all equivalent controls in other frameworks where:
      - A mapping exists with confidence >= 0.7
      - The org has an in-progress assessment for that framework
    Does NOT create new assessments; only updates existing in-progress ones.
    """
    mapped_ids = get_mapped_controls(source_control_id, min_confidence=0.7)
    if not mapped_ids:
        return

    score_map = {
        'compliant': 1.0, 'partial': 0.5,
        'non_compliant': 0.0, 'not_applicable': 1.0, 'not_assessed': 0.0,
    }
    score = score_map.get(status, 0.0)

    conn = get_db()
    ts = now_str()

    # Get source framework to avoid self-propagation
    src = conn.execute(
        "SELECT framework_id FROM assessments WHERE id=?",
        (source_assessment_id,)
    ).fetchone()
    if not src:
        conn.close()
        return
    src_framework_id = src['framework_id']

    for target_ctrl_id in mapped_ids:
        # Get target control's framework
        tgt = conn.execute(
            "SELECT framework_id, is_critical FROM framework_controls WHERE id=?",
            (target_ctrl_id,)
        ).fetchone()
        if not tgt or tgt['framework_id'] == src_framework_id:
            continue  # skip same-framework mappings

        target_framework_id = tgt['framework_id']

        # Find the latest in-progress assessment for this org + framework
        target_assessment = conn.execute(
            """SELECT id FROM assessments
               WHERE org_id=? AND framework_id=? AND status='in_progress'
               ORDER BY created_at DESC LIMIT 1""",
            (org_id, target_framework_id)
        ).fetchone()
        if not target_assessment:
            # No active assessment — skip (score fallback will handle display)
            continue

        target_assessment_id = target_assessment['id']

        # Upsert the response
        existing = conn.execute(
            "SELECT id FROM assessment_responses WHERE assessment_id=? AND control_id=?",
            (target_assessment_id, target_ctrl_id)
        ).fetchone()

        if existing:
            conn.execute(
                """UPDATE assessment_responses
                   SET status=?, score=?, evidence_note=?, assessor_note=?,
                       updated_by=?, updated_at=?
                   WHERE assessment_id=? AND control_id=?""",
                (status, score, evidence_note,
                 f'[Propagated from {src_framework_id}] {assessor_note}'.strip(),
                 user_id, ts, target_assessment_id, target_ctrl_id)
            )
        else:
            conn.execute(
                """INSERT INTO assessment_responses
                   (assessment_id, control_id, status, score,
                    evidence_note, assessor_note, updated_by, updated_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (target_assessment_id, target_ctrl_id, status, score,
                 evidence_note,
                 f'[Propagated from framework {src_framework_id}] {assessor_note}'.strip(),
                 user_id, ts)
            )

        # Manage gaps for the target assessment using the same risk logic
        if status in ('non_compliant', 'partial'):
            is_critical = tgt['is_critical']
            if status == 'non_compliant':
                risk = 'high' if is_critical else 'medium'
            else:
                risk = 'medium' if is_critical else 'low'

            existing_gap = conn.execute(
                """SELECT id, risk_level FROM compliance_gaps
                   WHERE assessment_id=? AND control_id=? AND status!='resolved'""",
                (target_assessment_id, target_ctrl_id)
            ).fetchone()

            if not existing_gap:
                conn.execute(
                    """INSERT INTO compliance_gaps
                       (org_id, assessment_id, control_id, framework_id,
                        risk_level, status, created_at)
                       VALUES (?,?,?,?,?,'open',?)""",
                    (org_id, target_assessment_id, target_ctrl_id,
                     target_framework_id, risk, ts)
                )
            elif existing_gap['risk_level'] != risk:
                conn.execute(
                    "UPDATE compliance_gaps SET risk_level=?, updated_at=? WHERE id=?",
                    (risk, ts, existing_gap['id'])
                )

        elif status in ('compliant', 'not_applicable'):
            conn.execute(
                """UPDATE compliance_gaps
                   SET status='resolved', resolved_at=?
                   WHERE assessment_id=? AND control_id=? AND status!='resolved'""",
                (ts, target_assessment_id, target_ctrl_id)
            )

    conn.commit()
    conn.close()


def get_effective_control_status(
    org_id: int, control_id: int, assessment_id: int = None
) -> dict:
    """
    Returns the best known status for a control:
      1. Direct response from this assessment (if any, not_assessed ignored)
      2. Best response from any mapped control in any completed/in-progress assessment
    Used as a fallback in calculate_scores so cross-framework credit applies
    even when propagation hasn't run yet.
    """
    conn = get_db()

    # 1. Direct response
    if assessment_id:
        direct = conn.execute(
            "SELECT status, score FROM assessment_responses WHERE assessment_id=? AND control_id=?",
            (assessment_id, control_id)
        ).fetchone()
        if direct and direct['status'] != 'not_assessed':
            conn.close()
            return {'status': direct['status'], 'score': direct['score'], 'source': 'direct'}

    # 2. Mapped controls fallback
    mapped_ids = get_mapped_controls(control_id, min_confidence=0.7)
    if not mapped_ids:
        conn.close()
        return {'status': 'not_assessed', 'score': 0.0, 'source': 'none'}

    placeholders = ','.join('?' for _ in mapped_ids)
    rows = conn.execute(
        f"""SELECT ar.status, ar.score
            FROM assessment_responses ar
            JOIN assessments a ON ar.assessment_id = a.id
            WHERE a.org_id=?
              AND ar.control_id IN ({placeholders})
              AND ar.status != 'not_assessed'
              AND a.status IN ('in_progress','completed')
            ORDER BY
              CASE ar.status
                WHEN 'compliant'      THEN 1
                WHEN 'partial'        THEN 2
                WHEN 'not_applicable' THEN 3
                ELSE 4
              END,
              a.created_at DESC""",
        [org_id] + mapped_ids
    ).fetchall()
    conn.close()

    if not rows:
        return {'status': 'not_assessed', 'score': 0.0, 'source': 'none'}

    best = rows[0]  # already ordered best-first
    return {'status': best['status'], 'score': best['score'], 'source': 'mapped'}


def calculate_scores(assessment_id: int, org_id: int) -> dict:
    """Return per-domain scores and overall compliance score."""
    conn = get_db()

    assessment = conn.execute(
        "SELECT framework_id FROM assessments WHERE id=? AND org_id=?",
        (assessment_id, org_id)
    ).fetchone()
    if not assessment:
        conn.close()
        return {}

    framework_id = assessment['framework_id']
    domains = conn.execute(
        "SELECT * FROM framework_domains WHERE framework_id=? ORDER BY sort_order",
        (framework_id,)
    ).fetchall()

    domain_scores = {}
    total_weighted = 0.0
    total_weight = 0.0

    for domain in domains:
        controls = conn.execute(
            "SELECT id, weight FROM framework_controls WHERE domain_id=?",
            (domain['id'],)
        ).fetchall()
        if not controls:
            continue

        dom_score = 0.0
        dom_weight = sum(c['weight'] for c in controls)

        for ctrl in controls:
            # Use effective status: direct response first, mapped fallback second
            eff = get_effective_control_status(org_id, ctrl['id'], assessment_id)
            if eff['status'] != 'not_assessed':
                dom_score += eff['score'] * ctrl['weight']

        pct = (dom_score / dom_weight * 100) if dom_weight > 0 else 0
        domain_scores[domain['code']] = {
            'title': domain['title'],
            'score': round(pct, 1),
            'weight': domain['weight'],
        }
        total_weighted += pct * domain['weight']
        total_weight += domain['weight']

    overall = round(total_weighted / total_weight, 1) if total_weight > 0 else 0

    # Status breakdown
    resp_counts = conn.execute(
        """SELECT status, COUNT(*) as cnt FROM assessment_responses
           WHERE assessment_id=? GROUP BY status""",
        (assessment_id,)
    ).fetchall()
    counts = {r['status']: r['cnt'] for r in resp_counts}

    # Maturity level derived from score
    maturity = 0
    if overall >= 80: maturity = 3
    elif overall >= 60: maturity = 2
    elif overall >= 40: maturity = 1

    conn.close()
    return {
        'overall':      overall,
        'maturity':     maturity,
        'rating':       ('compliant' if overall >= 80 else
                         'partial'   if overall >= 50 else 'non_compliant'),
        'sections':     domain_scores,   # per-domain breakdown
        'counts':       counts,          # status → count (assessment_report.html)
        'status_counts': counts,         # alias used by soa.html
        'total_requirements': sum(counts.values()),
    }


def complete_assessment(assessment_id: int, org_id: int, user_id: int) -> dict:
    """Mark assessment complete and save final scores."""
    scores = calculate_scores(assessment_id, org_id)
    ts = now_str()
    conn = get_db()
    conn.execute(
        """UPDATE assessments
           SET status='completed', overall_score=?, maturity_level=?,
               risk_rating=?, completed_at=?
           WHERE id=? AND org_id=?""",
        (scores.get('overall', 0), scores.get('maturity', 0),
         scores.get('rating', 'non_compliant'), ts, assessment_id, org_id)
    )
    audit(conn, org_id, user_id, 'complete', 'assessment', assessment_id,
          f"Score={scores.get('overall')}% Maturity={scores.get('maturity')}")
    conn.commit()
    conn.close()
    return scores


# =============================================================================
# UNIFIED CONTROL VIEW  (cross-framework intelligence)
# =============================================================================

def get_unified_view(org_id: int, control_id: int) -> dict:
    """
    For a given control, show compliance status across ALL mapped frameworks.
    This is the "integrated but isolated" view — one control, multiple frameworks.
    """
    conn = get_db()

    # Primary control
    ctrl = conn.execute(
        """SELECT c.*, d.title as domain_title, f.code as framework_code,
                  f.name as framework_name
           FROM framework_controls c
           JOIN framework_domains d ON c.domain_id = d.id
           JOIN frameworks f ON c.framework_id = f.id
           WHERE c.id=?""",
        (control_id,)
    ).fetchone()
    if not ctrl:
        conn.close()
        return {}

    # Get all mapped controls
    mapped = conn.execute(
        """SELECT cm.confidence, cm.mapping_type, cm.notes,
                  c2.id as mapped_control_id, c2.ref_code as mapped_ref,
                  c2.title as mapped_title, c2.framework_id as mapped_fw_id,
                  f2.code as mapped_fw_code, f2.name as mapped_fw_name
           FROM control_mappings cm
           JOIN framework_controls c2 ON cm.control_id_b = c2.id
           JOIN frameworks f2 ON c2.framework_id = f2.id
           WHERE cm.control_id_a=?
           ORDER BY cm.confidence DESC""",
        (control_id,)
    ).fetchall()

    # For each mapped control, get this org's latest assessment status
    mapped_status = []
    for m in mapped:
        latest_resp = conn.execute(
            """SELECT ar.status, ar.score, a.framework_id,
                      a.id as assessment_id, a.name as assessment_name
               FROM assessment_responses ar
               JOIN assessments a ON ar.assessment_id = a.id
               WHERE a.org_id=? AND ar.control_id=? AND a.status IN ('in_progress','completed')
               ORDER BY a.created_at DESC LIMIT 1""",
            (org_id, m['mapped_control_id'])
        ).fetchone()
        mapped_status.append({
            **dict(m),
            'org_status': dict(latest_resp) if latest_resp else None,
        })

    # This org's status for the primary control
    own_status = conn.execute(
        """SELECT ar.status, ar.score, a.id as assessment_id
           FROM assessment_responses ar
           JOIN assessments a ON ar.assessment_id = a.id
           WHERE a.org_id=? AND ar.control_id=? AND a.status IN ('in_progress','completed')
           ORDER BY a.created_at DESC LIMIT 1""",
        (org_id, control_id)
    ).fetchone()

    conn.close()
    return {
        'control':      dict(ctrl),
        'own_status':   dict(own_status) if own_status else None,
        'mapped':       mapped_status,
    }


def get_cross_framework_summary(org_id: int) -> list:
    """
    For each control implemented by this org, show which other frameworks
    it simultaneously satisfies via mappings.
    """
    conn = get_db()
    compliant_controls = conn.execute(
        """SELECT DISTINCT ar.control_id
           FROM assessment_responses ar
           JOIN assessments a ON ar.assessment_id = a.id
           WHERE a.org_id=? AND ar.status IN ('compliant','not_applicable')""",
        (org_id,)
    ).fetchall()

    results = []
    for row in compliant_controls:
        ctrl_id = row['control_id']
        mappings = conn.execute(
            """SELECT cm.confidence, c2.ref_code, f2.code as fw_code
               FROM control_mappings cm
               JOIN framework_controls c2 ON cm.control_id_b = c2.id
               JOIN frameworks f2 ON c2.framework_id = f2.id
               WHERE cm.control_id_a=? AND cm.confidence >= 0.7""",
            (ctrl_id,)
        ).fetchall()
        if mappings:
            results.append({
                'control_id': ctrl_id,
                'satisfies':  [dict(m) for m in mappings],
            })

    conn.close()
    return results


# =============================================================================
# GAPS  (framework-scoped)
# =============================================================================

def list_gaps(org_id: int, framework_id: Optional[int] = None,
              assessment_id: Optional[int] = None,
              status: Optional[str] = None) -> list:
    conn = get_db()
    q = """SELECT g.*,
                  c.ref_code, c.title as req_title, c.is_critical,
                  d.title as section_title, d.code as section_code,
                  f.code as framework_code, f.name as framework_name
           FROM compliance_gaps g
           JOIN framework_controls c ON g.control_id = c.id
           JOIN framework_domains  d ON c.domain_id  = d.id
           JOIN frameworks         f ON g.framework_id = f.id
           WHERE g.org_id=?"""
    params = [org_id]

    if framework_id:
        q += " AND g.framework_id=?"
        params.append(framework_id)
    if assessment_id:
        q += " AND g.assessment_id=?"
        params.append(assessment_id)
    if status:
        q += " AND g.status=?"
        params.append(status)
    else:
        q += " AND g.status != 'resolved'"

    q += " ORDER BY CASE g.risk_level WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, g.created_at DESC"

    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_gap(gap_id: int, org_id: int, user_id: int, **kwargs) -> bool:
    conn = get_db()
    ts = now_str()
    allowed = {'remediation_plan', 'owner', 'target_date', 'due_date',
               'status', 'gap_description', 'reminder_sent'}
    sets = ', '.join(f"{k}=?" for k in kwargs if k in allowed)
    vals = [kwargs[k] for k in kwargs if k in allowed]
    if not sets:
        conn.close()
        return False
    conn.execute(
        f"UPDATE compliance_gaps SET {sets}, updated_at=?, updated_by=? WHERE id=? AND org_id=?",
        vals + [ts, user_id, gap_id, org_id]
    )
    audit(conn, org_id, user_id, 'update', 'gap', gap_id, json.dumps(kwargs))
    conn.commit()
    conn.close()
    return True


# =============================================================================
# INCIDENTS
# =============================================================================

def create_incident(org_id: int, user_id: int, data: dict) -> int:
    conn = get_db()
    ts = now_str()
    cur = conn.cursor()

    # Auto-generate incident ref: INC-YYYY-NNN
    year = datetime.utcnow().year
    count = conn.execute(
        "SELECT COUNT(*) FROM compliance_incidents WHERE org_id=? AND incident_ref LIKE ?",
        (org_id, f'INC-{year}-%')
    ).fetchone()[0]
    ref = f'INC-{year}-{count + 1:03d}'

    cur.execute(
        """INSERT INTO compliance_incidents
           (org_id, incident_ref, title, incident_type, severity, status,
            description, systems_affected, data_compromised, estimated_loss,
            detected_at, created_by, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (org_id, ref, data.get('title', ''), data.get('incident_type', 'other'),
         data.get('severity', 'medium'), 'open',
         data.get('description', ''), data.get('systems_affected', ''),
         data.get('data_compromised', ''),
         float(data.get('estimated_loss', 0) or 0),
         data.get('detected_at', ts), user_id, ts)
    )
    incident_id = cur.lastrowid
    audit(conn, org_id, user_id, 'create', 'incident', incident_id, f'ref={ref}')
    conn.commit()
    conn.close()
    return incident_id


def list_incidents(org_id: int) -> list:
    conn = get_db()
    now = datetime.utcnow()
    rows = conn.execute(
        """SELECT i.*, u.email as created_by_email FROM compliance_incidents i
           JOIN users u ON i.created_by = u.id
           WHERE i.org_id=? ORDER BY i.detected_at DESC""",
        (org_id,)
    ).fetchall()

    result = []
    for r in rows:
        d = dict(r)
        # Compute CBN status
        if d.get('cbn_reported_at'):
            d['cbn_status'] = 'reported'
        else:
            try:
                detected = datetime.strptime(d['detected_at'][:19], '%Y-%m-%d %H:%M:%S')
                hours_since = (now - detected).total_seconds() / 3600
                d['cbn_status'] = 'overdue' if hours_since > 24 else 'pending'
            except Exception:
                d['cbn_status'] = 'unknown'
        result.append(d)
    conn.close()
    return result


def update_incident(incident_id: int, org_id: int, user_id: int, data: dict) -> bool:
    conn = get_db()
    ts = now_str()
    allowed = {'status', 'cbn_reported_at', 'cbn_report_ref', 'resolved_at', 'lessons_learned'}
    sets = ', '.join(f"{k}=?" for k in data if k in allowed)
    vals = [data[k] for k in data if k in allowed]
    if not sets:
        conn.close()
        return False
    conn.execute(
        f"UPDATE compliance_incidents SET {sets} WHERE id=? AND org_id=?",
        vals + [incident_id, org_id]
    )
    audit(conn, org_id, user_id, 'update', 'incident', incident_id)
    conn.commit()
    conn.close()
    return True


# =============================================================================
# BOARD REPORTS / ISSC / CTI / THIRD PARTIES
# (unchanged logic from original, just imports this engine)
# =============================================================================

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
           FROM compliance_board_reports r JOIN users u ON r.created_by=u.id
           WHERE r.org_id=? ORDER BY r.created_at DESC""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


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
           FROM compliance_issc_meetings m JOIN users u ON m.created_by=u.id
           WHERE m.org_id=? ORDER BY m.meeting_date DESC""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def create_cti_report(org_id: int, user_id: int, data: dict) -> int:
    conn = get_db()
    ts = now_str()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO compliance_cti_reports
           (org_id, report_month, report_title, threat_summary, iocs,
            threats_observed, recommendations, submitted_to_cbn,
            submitted_at, cbn_ref, created_by, created_at)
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
           FROM compliance_cti_reports r JOIN users u ON r.created_by=u.id
           WHERE r.org_id=? ORDER BY r.report_month DESC""",
        (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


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


# =============================================================================
# DASHBOARD SUMMARY  (framework-aware)
# =============================================================================

def get_compliance_summary(org_id: int, framework_id: Optional[int] = None) -> dict:
    """
    Dashboard summary. If framework_id given, scoped to that framework.
    Otherwise aggregates across all org frameworks.
    """
    conn = get_db()

    # Latest completed assessment
    q_base = """SELECT a.*, f.code as framework_code
                FROM assessments a JOIN frameworks f ON a.framework_id=f.id
                WHERE a.org_id=? AND a.status='completed'"""
    params = [org_id]
    if framework_id:
        q_base += " AND a.framework_id=?"
        params.append(framework_id)
    latest = conn.execute(q_base + " ORDER BY a.completed_at DESC LIMIT 1", params).fetchone()

    # Open gaps (scoped or global)
    gap_q = "SELECT risk_level, COUNT(*) as cnt FROM compliance_gaps WHERE org_id=? AND status='open'"
    gap_params = [org_id]
    if framework_id:
        gap_q += " AND framework_id=?"
        gap_params.append(framework_id)
    gap_counts = conn.execute(gap_q + " GROUP BY risk_level", gap_params).fetchall()
    gaps = {r['risk_level']: r['cnt'] for r in gap_counts}

    # Overdue incidents
    overdue = conn.execute(
        """SELECT COUNT(*) as cnt FROM compliance_incidents
           WHERE org_id=? AND cbn_reported_at IS NULL
           AND (julianday('now') - julianday(detected_at)) * 24 > 24""",
        (org_id,)
    ).fetchone()

    # ISSC due check
    last_issc = conn.execute(
        "SELECT meeting_date FROM compliance_issc_meetings WHERE org_id=? ORDER BY meeting_date DESC LIMIT 1",
        (org_id,)
    ).fetchone()
    issc_due = True
    if last_issc:
        try:
            last = datetime.strptime(last_issc['meeting_date'], '%Y-%m-%d')
            issc_due = (datetime.utcnow() - last).days > 85
        except Exception:
            pass

    # CTI this month
    this_month = datetime.utcnow().strftime('%Y-%m')
    cti = conn.execute(
        "SELECT submitted_to_cbn FROM compliance_cti_reports WHERE org_id=? AND report_month=?",
        (org_id, this_month)
    ).fetchone()

    # Board report count
    board_count = conn.execute(
        "SELECT COUNT(*) as cnt FROM compliance_board_reports WHERE org_id=?", (org_id,)
    ).fetchone()

    # Org frameworks
    org_fws = conn.execute(
        """SELECT f.code, f.name, of.is_primary
           FROM org_frameworks of JOIN frameworks f ON f.id=of.framework_id
           WHERE of.org_id=?""",
        (org_id,)
    ).fetchall()

    conn.close()
    return {
        'latest_assessment':   dict(latest) if latest else None,
        'open_gaps':           gaps,
        'total_open_gaps':     sum(gaps.values()),
        'overdue_incidents':   overdue['cnt'] if overdue else 0,
        'issc_meeting_due':    issc_due,
        'cti_this_month':      dict(cti) if cti else None,
        'board_reports_count': board_count['cnt'] if board_count else 0,
        'org_frameworks':      [dict(f) for f in org_fws],
    }
