"""
RedShield Compliance OS — Compliance Routes Blueprint
Refactored to be framework-agnostic.

Register in app.py:
    from routes.compliance_routes import compliance_bp
    app.register_blueprint(compliance_bp)
"""

import os
from datetime import datetime
from functools import wraps
from werkzeug.utils import secure_filename

from flask import (Blueprint, render_template, redirect, url_for,
                   request, jsonify, current_app, send_file)
from flask_login import login_required, current_user

from engine.compliance_engine import (
    # Frameworks
    list_frameworks, get_framework, get_org_frameworks,
    activate_framework, recommend_frameworks, complete_onboarding,
    # Profile
    get_org_profile, save_org_profile,
    # Assessments
    create_assessment, get_assessment, list_assessments,
    get_assessment_section_data, get_assessment_progress,
    update_response, calculate_scores, complete_assessment,
    # Cross-framework
    get_unified_view, get_cross_framework_summary,
    # Gaps
    list_gaps, update_gap,
    # Incidents
    create_incident, list_incidents, update_incident,
    # Board / ISSC / CTI / Vendors
    create_board_report, list_board_reports,
    create_issc_meeting, list_issc_meetings,
    create_cti_report, list_cti_reports,
    create_third_party, list_third_parties,
    # Summary
    get_compliance_summary,
    # DB helpers
    get_db, now_str,
)

compliance_bp = Blueprint('compliance', __name__, url_prefix='/compliance')


# ── Plan gate ─────────────────────────────────────────────────────────────────

def _plan_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if current_user.plan != 'compliance':
            return render_template('compliance/upgrade_required.html',
                                   plan=current_user.plan,
                                   plan_label=current_user.plan_label)
        return f(*args, **kwargs)
    return decorated


# ── Role-based access decorators ─────────────────────────────────────────────

def role_required(allowed_roles):
    """Decorator that checks user.role is in allowed_roles."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            user_role = getattr(current_user, 'role', 'assessor') or 'assessor'
            if user_role not in allowed_roles:
                return jsonify({'error': 'Permission denied — insufficient role'}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

def assessor_required(f):
    """Any logged-in compliance user can assess."""
    return role_required(['assessor', 'reviewer', 'approver', 'admin'])(f)

def reviewer_required(f):
    """Reviewers, approvers, and admins can view/review but not edit."""
    return role_required(['reviewer', 'approver', 'admin'])(f)

def approver_required(f):
    """Only approvers and admins can finalise assessments."""
    return role_required(['approver', 'admin'])(f)


# ── Evidence upload helpers ───────────────────────────────────────────────────

ALLOWED_EVIDENCE_EXTENSIONS = {
    'pdf', 'png', 'jpg', 'jpeg', 'gif',
    'doc', 'docx', 'xls', 'xlsx',
    'txt', 'csv', 'zip', 'pptx',
}

def allowed_file(filename: str) -> bool:
    return ('.' in filename and
            filename.rsplit('.', 1)[1].lower() in ALLOWED_EVIDENCE_EXTENSIONS)


# ── Audit checklist helper ────────────────────────────────────────────────────

def get_audit_checklist(framework_code: str) -> list:
    """Return a per-framework list of documents needed for an external audit."""
    common = [
        {'id': 'policy_framework',  'text': 'Information security policy suite — approved by management', 'required': True},
        {'id': 'risk_assessment',   'text': 'Risk assessment and treatment plan (dated within 12 months)', 'required': True},
        {'id': 'internal_audit',    'text': 'Internal audit report (completed within last 12 months)',     'required': True},
        {'id': 'management_review', 'text': 'Management review meeting minutes',                           'required': True},
        {'id': 'training_records',  'text': 'Security awareness training records for all staff',           'required': True},
    ]
    extras = {
        'ISO27001': [
            {'id': 'soa',         'text': 'Statement of Applicability (SoA) — signed by management',       'required': True},
            {'id': 'ropa',        'text': 'Record of Processing Activities (RoPA) — if personal data processed', 'required': False},
            {'id': 'asset_inv',   'text': 'Information asset inventory (Annex A.5.9)',                     'required': True},
        ],
        'CBN': [
            {'id': 'board_report','text': 'Quarterly board cybersecurity report (last 3 months)',           'required': True},
            {'id': 'issc_minutes','text': 'ISSC meeting minutes (all 4 quarters)',                         'required': True},
            {'id': 'cti_reports', 'text': 'Monthly CTI reports (last 3 months submitted to CBN)',          'required': True},
            {'id': 'incident_log','text': 'Incident register with 24h notification proof',                 'required': True},
        ],
        'PCI_DSS': [
            {'id': 'scan_report', 'text': 'Quarterly ASV passing scan report (external vulnerability scan)','required': True},
            {'id': 'pen_test',    'text': 'Annual penetration test report (internal + external layers)',    'required': True},
            {'id': 'aoc',         'text': 'AOC (Attestation of Compliance) from QSA',                     'required': False},
            {'id': 'scope_doc',   'text': 'Annual CDE scope validation document',                          'required': True},
        ],
        'NDPA': [
            {'id': 'ropa_ndpa',   'text': 'Record of Processing Activities filed with NDPC',               'required': True},
            {'id': 'dpia',        'text': 'Data Protection Impact Assessment (DPIA) for high-risk processing', 'required': True},
            {'id': 'dpo_appt',    'text': 'DPO appointment letter and NDPC registration',                  'required': True},
            {'id': 'dpa_vendors', 'text': 'Data Processing Agreements with all processors',               'required': True},
        ],
        'NIST_CSF': [
            {'id': 'cso_profile', 'text': 'Current and target cybersecurity profile documented',            'required': True},
            {'id': 'gap_plan',    'text': 'Gap analysis and remediation roadmap',                          'required': True},
        ],
    }
    return common + extras.get(framework_code, [])


# ── Helpers ──────────────────────────────────────────────────────────────────

def _quarter_now() -> str:
    now = datetime.utcnow()
    return f"Q{(now.month - 1) // 3 + 1} {now.year}"


def _resolve_framework(framework_code: str):
    """Return (framework_dict, framework_id) or (None, None) if not found."""
    fw = get_framework(framework_code)
    return (fw, fw['id']) if fw else (None, None)


# =============================================================================
# ONBOARDING
# =============================================================================

@compliance_bp.route('/onboarding', methods=['GET', 'POST'])
@login_required
@_plan_required
def onboarding():
    """Business profile form — drives framework recommendations."""
    profile = get_org_profile(current_user.org_id)

    if request.method == 'POST':
        data = request.form.to_dict()
        # Checkboxes come through as 'on' or missing — normalise to 0/1
        bools = ['handles_payments','cbn_regulated','handles_personal_data',
                 'uses_cloud','seeks_iso_cert','has_security_policy',
                 'has_security_team','previous_audit']
        for b in bools:
            data[b] = 1 if data.get(b) else 0

        save_org_profile(current_user.org_id, int(current_user.id), data)

        if request.form.get('action') == 'complete':
            # Activate only frameworks the user checked (default: all recommended)
            selected_ids = request.form.getlist('selected_frameworks', type=int)
            if selected_ids:
                # Activate only selected frameworks
                from engine.compliance_engine import get_framework
                conn_temp = get_db()
                ts_temp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
                profile_row = conn_temp.execute(
                    "SELECT cbn_regulated FROM org_profiles WHERE org_id=?",
                    (current_user.org_id,)
                ).fetchone()
                cbn_primary = profile_row and profile_row['cbn_regulated']
                for fw_id in selected_ids:
                    fw_row = conn_temp.execute(
                        "SELECT code FROM frameworks WHERE id=?", (fw_id,)
                    ).fetchone()
                    is_primary = bool(fw_row and fw_row['code'] == 'CBN' and cbn_primary)
                    conn_temp.execute(
                        """INSERT OR IGNORE INTO org_frameworks
                           (org_id, framework_id, activated_at, is_primary)
                           VALUES (?,?,?,?)""",
                        (current_user.org_id, fw_id, ts_temp, int(is_primary))
                    )
                conn_temp.execute(
                    """UPDATE org_profiles SET onboarding_complete=1, updated_at=?
                       WHERE org_id=?""",
                    (ts_temp, current_user.org_id)
                )
                conn_temp.commit()
                conn_temp.close()
            else:
                # Fallback: activate all recommendations if none selected
                complete_onboarding(current_user.org_id, int(current_user.id))
            return redirect(url_for('compliance.dashboard'))

        # Preview recommendations
        recommendations = recommend_frameworks(current_user.org_id)
        return render_template('compliance/onboarding.html',
                               profile=get_org_profile(current_user.org_id),
                               recommendations=recommendations,
                               step='confirm',
                               user=current_user)

    recommendations = recommend_frameworks(current_user.org_id) if profile else []
    return render_template('compliance/onboarding.html',
                           profile=profile,
                           recommendations=recommendations,
                           step='profile',
                           user=current_user)


# =============================================================================
# DASHBOARD
# =============================================================================

@compliance_bp.route('/')
@login_required
@_plan_required
def dashboard():
    framework_code = request.args.get('framework')
    framework_id   = None
    if framework_code:
        _, framework_id = _resolve_framework(framework_code)

    summary        = get_compliance_summary(current_user.org_id, framework_id)
    org_frameworks = get_org_frameworks(current_user.org_id)

    # If no frameworks activated yet, redirect to onboarding
    if not org_frameworks:
        return redirect(url_for('compliance.onboarding'))

    # Build per-framework summary for the multi-framework dashboard cards
    framework_summaries = {}
    for fw in org_frameworks:
        fw_summary = get_compliance_summary(current_user.org_id, fw['id'])
        # Count assessments for this framework
        assessments = list_assessments(current_user.org_id, fw['id'])
        fw_summary['assessment_count'] = len(assessments)
        framework_summaries[fw['code']] = fw_summary

    return render_template('compliance/dashboard.html',
                           user=current_user,
                           summary=summary,
                           org_frameworks=org_frameworks,
                           framework_summaries=framework_summaries,
                           active_framework=framework_code,
                           plan=current_user.plan,
                           plan_label=current_user.plan_label)


# =============================================================================
# FRAMEWORK SELECTION
# =============================================================================

@compliance_bp.route('/frameworks')
@login_required
@_plan_required
def frameworks():
    all_fw = list_frameworks()
    org_fw = {f['id'] for f in get_org_frameworks(current_user.org_id)}
    return render_template('compliance/frameworks.html',
                           frameworks=all_fw,
                           org_active_ids=org_fw,
                           user=current_user)


@compliance_bp.route('/frameworks/activate', methods=['POST'])
@login_required
@_plan_required
def activate_framework_route():
    framework_id = request.form.get('framework_id', type=int)
    is_primary   = bool(request.form.get('is_primary'))
    target_date  = request.form.get('target_date', '')
    if framework_id:
        activate_framework(current_user.org_id, framework_id, is_primary, target_date)
    return redirect(url_for('compliance.frameworks'))


# =============================================================================
# ASSESSMENTS
# =============================================================================

@compliance_bp.route('/assessments')
@login_required
@_plan_required
def assessments():
    framework_code = request.args.get('framework')
    framework_id = None
    if framework_code:
        _, framework_id = _resolve_framework(framework_code)

    items      = list_assessments(current_user.org_id, framework_id)
    org_frameworks = get_org_frameworks(current_user.org_id)
    return render_template('compliance/assessments.html',
                           assessments=items,
                           org_frameworks=org_frameworks,
                           active_framework=framework_code,
                           user=current_user)


@compliance_bp.route('/assessments/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_assessment():
    org_frameworks = get_org_frameworks(current_user.org_id)

    if request.method == 'POST':
        name         = request.form.get('name', '').strip()
        atype        = request.form.get('assessment_type', 'annual')
        notes        = request.form.get('notes', '').strip()
        framework_id = request.form.get('framework_id', type=int)

        if not name:
            return render_template('compliance/new_assessment.html',
                                   error='Assessment name is required.',
                                   org_frameworks=org_frameworks,
                                   user=current_user)
        if not framework_id:
            return render_template('compliance/new_assessment.html',
                                   error='Please select a framework.',
                                   org_frameworks=org_frameworks,
                                   user=current_user)

        assessment_id = create_assessment(
            current_user.org_id, int(current_user.id),
            name, framework_id, atype, notes
        )
        return redirect(url_for('compliance.take_assessment',
                                assessment_id=assessment_id))

    # Pre-select framework from query string
    preselect_fw = request.args.get('framework_id', type=int)
    return render_template('compliance/new_assessment.html',
                           org_frameworks=org_frameworks,
                           preselect_fw=preselect_fw,
                           user=current_user)


@compliance_bp.route('/assessments/<int:assessment_id>')
@login_required
@_plan_required
def view_assessment(assessment_id):
    assessment = get_assessment(assessment_id, current_user.org_id)
    if not assessment:
        return redirect(url_for('compliance.assessments'))
    scores = calculate_scores(assessment_id, current_user.org_id)
    gaps   = list_gaps(current_user.org_id, assessment_id=assessment_id)
    return render_template('compliance/assessment_report.html',
                           assessment=assessment,
                           scores=scores,
                           gaps=gaps,
                           user=current_user)


@compliance_bp.route('/assessments/<int:assessment_id>/take')
@login_required
@_plan_required
def take_assessment(assessment_id):
    assessment = get_assessment(assessment_id, current_user.org_id)
    if not assessment:
        return redirect(url_for('compliance.assessments'))

    section_data = get_assessment_section_data(assessment_id, current_user.org_id)
    progress     = get_assessment_progress(assessment_id)

    return render_template('compliance/take_assessment.html',
                           assessment=assessment,
                           section_data=section_data,
                           answered=progress['answered'],
                           total=progress['total'],
                           user=current_user)


@compliance_bp.route('/assessments/<int:assessment_id>/respond', methods=['POST'])
@login_required
@_plan_required
def respond(assessment_id):
    """AJAX — save a single control response."""
    data       = request.get_json() or {}
    control_id = data.get('requirement_id') or data.get('control_id')
    status     = data.get('status', 'not_assessed')

    VALID = {'compliant','partial','non_compliant','not_applicable','not_assessed'}
    if status not in VALID:
        return jsonify({'error': 'Invalid status'}), 400

    ok = update_response(
        assessment_id, control_id, current_user.org_id,
        int(current_user.id), status,
        data.get('evidence_note', ''), data.get('assessor_note', '')
    )
    if not ok:
        return jsonify({'error': 'Assessment not found or access denied'}), 404
    return jsonify({'ok': True})


@compliance_bp.route('/assessments/<int:assessment_id>/complete', methods=['POST'])
@login_required
@_plan_required
def finalize_assessment(assessment_id):
    complete_assessment(assessment_id, current_user.org_id, int(current_user.id))
    return redirect(url_for('compliance.view_assessment',
                            assessment_id=assessment_id))


@compliance_bp.route('/assessments/<int:assessment_id>/scores')
@login_required
@_plan_required
def scores_api(assessment_id):
    scores = calculate_scores(assessment_id, current_user.org_id)
    return jsonify(scores)


# =============================================================================
# UNIFIED / CROSS-FRAMEWORK VIEW
# =============================================================================

@compliance_bp.route('/unified')
@login_required
@_plan_required
def unified_view():
    """Show compliance status across all frameworks for this org."""
    org_frameworks = get_org_frameworks(current_user.org_id)
    cross_summary  = get_cross_framework_summary(current_user.org_id)
    summaries = {}
    for fw in org_frameworks:
        fw_summary = get_compliance_summary(current_user.org_id, fw['id'])
        assessments = list_assessments(current_user.org_id, fw['id'])
        fw_summary['assessment_count'] = len(assessments)
        summaries[fw['code']] = fw_summary
    return render_template('compliance/unified.html',
                           org_frameworks=org_frameworks,
                           framework_summaries=summaries,
                           cross_summary=cross_summary,
                           user=current_user)


@compliance_bp.route('/unified-api/<string:fw_code>')
@login_required
@_plan_required
def unified_api(fw_code):
    """JSON: live per-framework stats for dashboard cards."""
    fw = get_framework(fw_code)
    if not fw:
        return jsonify({'error': 'Framework not found'}), 404

    summary     = get_compliance_summary(current_user.org_id, fw['id'])
    assessments = list_assessments(current_user.org_id, fw['id'])

    latest = summary.get('latest_assessment')
    score  = 0
    rating = None
    if latest and latest.get('overall_score') is not None:
        score  = latest['overall_score']
        rating = ('compliant' if score >= 80 else
                  'partial'   if score >= 50 else 'non_compliant')

    return jsonify({
        'score':            score,
        'rating':           rating,
        'open_gaps':        summary.get('total_open_gaps', 0),
        'assessment_count': len(assessments),
        'latest_name':      latest['name'] if latest else None,
    })


@compliance_bp.route('/controls/<int:control_id>/unified')
@login_required
@_plan_required
def control_unified_view(control_id):
    """Single control — show its status across all mapped frameworks."""
    data = get_unified_view(current_user.org_id, control_id)
    return jsonify(data)


# =============================================================================
# GAPS
# =============================================================================

@compliance_bp.route('/gaps')
@login_required
@_plan_required
def gaps():
    framework_code = request.args.get('framework')
    framework_id = None
    if framework_code:
        _, framework_id = _resolve_framework(framework_code)

    status = request.args.get('status', '')
    items  = list_gaps(current_user.org_id, framework_id=framework_id,
                       status=status if status else None)
    org_frameworks = get_org_frameworks(current_user.org_id)

    return render_template('compliance/gaps.html',
                           gaps=items,
                           filter_status=status,
                           org_frameworks=org_frameworks,
                           active_framework=framework_code,
                           today=datetime.utcnow().strftime('%Y-%m-%d'),
                           user=current_user)


@compliance_bp.route('/gaps/<int:gap_id>/update', methods=['POST'])
@login_required
@_plan_required
def update_gap_route(gap_id):
    update_gap(
        gap_id, current_user.org_id, int(current_user.id),
        remediation_plan=request.form.get('remediation_plan', ''),
        owner=request.form.get('owner', ''),
        target_date=request.form.get('target_date', ''),
        due_date=request.form.get('due_date', ''),
        status=request.form.get('status', 'open'),
        gap_description=request.form.get('gap_description', ''),
    )
    if request.is_json:
        return jsonify({'ok': True})
    return redirect(url_for('compliance.gaps'))


# =============================================================================
# INCIDENTS
# =============================================================================

@compliance_bp.route('/incidents')
@login_required
@_plan_required
def incidents():
    items = list_incidents(current_user.org_id)
    org_frameworks = get_org_frameworks(current_user.org_id)
    has_cbn = any(f['code'] == 'CBN' for f in org_frameworks)
    return render_template('compliance/incidents.html',
                           incidents=items,
                           has_cbn=has_cbn,
                           user=current_user)


@compliance_bp.route('/incidents/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_incident():
    org_frameworks = get_org_frameworks(current_user.org_id)
    has_cbn = any(f['code'] == 'CBN' for f in org_frameworks)
    if request.method == 'POST':
        create_incident(current_user.org_id, int(current_user.id),
                        request.form.to_dict())
        return redirect(url_for('compliance.incidents'))
    return render_template('compliance/new_incident.html',
                           has_cbn=has_cbn,
                           user=current_user)


@compliance_bp.route('/incidents/<int:incident_id>/update', methods=['POST'])
@login_required
@_plan_required
def update_incident_route(incident_id):
    update_incident(incident_id, current_user.org_id,
                    int(current_user.id), request.form.to_dict())
    return redirect(url_for('compliance.incidents'))


# =============================================================================
# BOARD REPORTS
# =============================================================================

@compliance_bp.route('/board-reports')
@login_required
@_plan_required
def board_reports():
    items = list_board_reports(current_user.org_id)
    org_frameworks = get_org_frameworks(current_user.org_id)
    has_cbn = any(f['code'] == 'CBN' for f in org_frameworks)
    return render_template('compliance/board_reports.html',
                           reports=items,
                           has_cbn=has_cbn,
                           user=current_user)


@compliance_bp.route('/board-reports/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_board_report():
    org_frameworks = get_org_frameworks(current_user.org_id)
    has_cbn = any(f['code'] == 'CBN' for f in org_frameworks)
    if request.method == 'POST':
        create_board_report(current_user.org_id, int(current_user.id),
                            request.form.to_dict())
        return redirect(url_for('compliance.board_reports'))
    return render_template('compliance/new_board_report.html',
                           suggested_quarter=_quarter_now(),
                           has_cbn=has_cbn,
                           user=current_user)


# =============================================================================
# ISSC MEETINGS
# =============================================================================

@compliance_bp.route('/issc')
@login_required
@_plan_required
def issc():
    meetings = list_issc_meetings(current_user.org_id)
    return render_template('compliance/issc.html',
                           meetings=meetings, user=current_user)


@compliance_bp.route('/issc/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_issc():
    if request.method == 'POST':
        create_issc_meeting(current_user.org_id, int(current_user.id),
                            request.form.to_dict())
        return redirect(url_for('compliance.issc'))
    now = datetime.utcnow()
    return render_template('compliance/new_issc.html',
                           suggested_quarter=_quarter_now(),
                           today=now.strftime('%Y-%m-%d'),
                           user=current_user)


# =============================================================================
# CTI REPORTS
# =============================================================================

@compliance_bp.route('/cti')
@login_required
@_plan_required
def cti():
    items = list_cti_reports(current_user.org_id)
    org_frameworks = get_org_frameworks(current_user.org_id)
    has_cbn = any(f['code'] == 'CBN' for f in org_frameworks)
    return render_template('compliance/cti.html',
                           reports=items,
                           has_cbn=has_cbn,
                           user=current_user)


@compliance_bp.route('/cti/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_cti():
    org_frameworks = get_org_frameworks(current_user.org_id)
    has_cbn = any(f['code'] == 'CBN' for f in org_frameworks)
    if request.method == 'POST':
        create_cti_report(current_user.org_id, int(current_user.id),
                          request.form.to_dict())
        return redirect(url_for('compliance.cti'))
    this_month = datetime.utcnow().strftime('%Y-%m')
    return render_template('compliance/new_cti.html',
                           this_month=this_month,
                           has_cbn=has_cbn,
                           user=current_user)


# =============================================================================
# THIRD PARTIES
# =============================================================================

@compliance_bp.route('/third-parties')
@login_required
@_plan_required
def third_parties():
    vendors = list_third_parties(current_user.org_id)
    return render_template('compliance/third_parties.html',
                           vendors=vendors, user=current_user)


@compliance_bp.route('/third-parties/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_third_party():
    if request.method == 'POST':
        create_third_party(current_user.org_id, int(current_user.id),
                           request.form.to_dict())
        return redirect(url_for('compliance.third_parties'))
    return render_template('compliance/new_third_party.html', user=current_user)


# =============================================================================
# STATEMENT OF APPLICABILITY (ISO 27001 Clause 6.1.3)
# =============================================================================

@compliance_bp.route('/assessments/<int:assessment_id>/soa')
@login_required
@_plan_required
def statement_of_applicability(assessment_id):
    """Generate a Statement of Applicability for an ISO 27001 assessment."""
    assessment = get_assessment(assessment_id, current_user.org_id)
    if not assessment:
        return redirect(url_for('compliance.assessments'))

    if assessment['framework_code'] != 'ISO27001':
        return redirect(url_for('compliance.view_assessment',
                                assessment_id=assessment_id))

    section_data = get_assessment_section_data(assessment_id, current_user.org_id)
    scores       = calculate_scores(assessment_id, current_user.org_id)

    # Build SoA table — separate Annex A controls from clauses
    annex_a_sections = [s for s in section_data if s['section']['code'].startswith('A.')]
    clause_sections  = [s for s in section_data if s['section']['code'].startswith('Cl.')]

    # Count totals
    total_controls  = sum(len(s['requirements']) for s in annex_a_sections)
    included        = sum(
        1 for s in annex_a_sections
        for c in s['requirements']
        if c.get('status') != 'not_applicable'
    )
    excluded        = total_controls - included

    return render_template(
        'compliance/soa.html',
        assessment=assessment,
        annex_a_sections=annex_a_sections,
        clause_sections=clause_sections,
        scores=scores,
        total_controls=total_controls,
        included=included,
        excluded=excluded,
        user=current_user,
    )


# =============================================================================
# EVIDENCE LIBRARY
# =============================================================================

@compliance_bp.route('/evidence')
@login_required
@_plan_required
def evidence_library():
    """Central evidence repository — list all uploaded files."""
    conn = get_db()
    rows = conn.execute(
        """SELECT e.*,
                  u.email as uploader_email,
                  group_concat(ec.control_id) as linked_control_ids
           FROM compliance_evidence e
           LEFT JOIN users u ON e.uploaded_by = u.id
           LEFT JOIN evidence_controls ec ON e.id = ec.evidence_id
           WHERE e.org_id=?
           GROUP BY e.id
           ORDER BY e.uploaded_at DESC""",
        (current_user.org_id,)
    ).fetchall()

    # Enrich with control ref codes
    evidence = []
    for row in rows:
        ev = dict(row)
        linked_ids = [int(x) for x in ev['linked_control_ids'].split(',')
                      if ev['linked_control_ids'] and x.strip().isdigit()]
        if linked_ids:
            placeholders = ','.join('?' * len(linked_ids))
            ctrls = conn.execute(
                f"SELECT ref_code, title FROM framework_controls WHERE id IN ({placeholders})",
                linked_ids
            ).fetchall()
            ev['linked_controls'] = [dict(c) for c in ctrls]
        else:
            ev['linked_controls'] = []
        # Human-readable size
        size = ev.get('file_size') or 0
        ev['size_label'] = (f"{size//1024}KB" if size < 1_048_576
                            else f"{size//1_048_576}MB")
        evidence.append(ev)

    conn.close()
    return render_template('compliance/evidence_library.html',
                           evidence=evidence, user=current_user)


@compliance_bp.route('/evidence/upload', methods=['POST'])
@login_required
@_plan_required
def upload_evidence():
    """Upload a file and optionally link it to one or more controls."""
    if 'file' not in request.files:
        return jsonify({'error': 'No file included'}), 400
    f = request.files['file']
    if not f or f.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    if not allowed_file(f.filename):
        return jsonify({'error': f'File type not allowed. Allowed: {", ".join(sorted(ALLOWED_EVIDENCE_EXTENSIONS))}'}), 400

    filename     = secure_filename(f.filename)
    ts_prefix    = datetime.utcnow().strftime('%Y%m%d%H%M%S')
    unique_name  = f"{ts_prefix}_{filename}"

    # Store under REPORTS_DIR/evidence/
    evidence_dir = os.path.join(current_app.config.get('REPORTS_DIR',
                                os.path.join(os.path.dirname(current_app.root_path),
                                             'data', 'reports')), 'evidence')
    os.makedirs(evidence_dir, exist_ok=True)
    file_path = os.path.join(evidence_dir, unique_name)
    f.save(file_path)

    file_size = os.path.getsize(file_path)
    mime_type  = f.content_type or 'application/octet-stream'

    conn = get_db()
    cur  = conn.cursor()
    cur.execute(
        """INSERT INTO compliance_evidence
           (org_id, assessment_id, filename, original_name, file_hash,
            file_size, file_type, mime_type, file_path,
            uploaded_by, uploaded_at, description)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (current_user.org_id,
         request.form.get('assessment_id') or None,
         unique_name, filename, '',
         file_size, filename.rsplit('.', 1)[-1].lower(), mime_type, file_path,
         int(current_user.id), now_str(),
         request.form.get('description', ''))
    )
    evidence_id = cur.lastrowid

    # Link to controls if provided
    for cid in request.form.getlist('control_ids'):
        if cid.strip().isdigit():
            conn.execute(
                "INSERT OR IGNORE INTO evidence_controls (evidence_id, control_id) VALUES (?,?)",
                (evidence_id, int(cid))
            )

    conn.commit()
    conn.close()
    return jsonify({'id': evidence_id, 'filename': filename,
                    'message': 'Uploaded successfully'})


@compliance_bp.route('/evidence/<int:evidence_id>/delete', methods=['POST'])
@login_required
@_plan_required
def delete_evidence(evidence_id):
    conn = get_db()
    row = conn.execute(
        "SELECT file_path, org_id FROM compliance_evidence WHERE id=?",
        (evidence_id,)
    ).fetchone()
    if not row or row['org_id'] != current_user.org_id:
        conn.close()
        return jsonify({'error': 'Not found'}), 404

    # Remove physical file
    if row['file_path'] and os.path.exists(row['file_path']):
        try:
            os.remove(row['file_path'])
        except OSError:
            pass

    conn.execute("DELETE FROM compliance_evidence WHERE id=?", (evidence_id,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


@compliance_bp.route('/evidence/<int:evidence_id>/download')
@login_required
@_plan_required
def download_evidence(evidence_id):
    conn = get_db()
    row = conn.execute(
        "SELECT file_path, original_name, org_id FROM compliance_evidence WHERE id=?",
        (evidence_id,)
    ).fetchone()
    conn.close()
    if not row or row['org_id'] != current_user.org_id:
        return jsonify({'error': 'Not found'}), 404
    if not row['file_path'] or not os.path.exists(row['file_path']):
        return jsonify({'error': 'File missing from server'}), 404
    return send_file(row['file_path'],
                     as_attachment=True,
                     download_name=row['original_name'])


# =============================================================================
# AUDIT LOG
# =============================================================================

@compliance_bp.route('/audit-log')
@login_required
@_plan_required
def audit_log():
    """Show a paginated audit trail of all compliance actions for this org."""
    page     = request.args.get('page', 1, type=int)
    per_page = 100
    offset   = (page - 1) * per_page

    conn = get_db()
    total = conn.execute(
        "SELECT COUNT(*) FROM compliance_audit_log WHERE org_id=?",
        (current_user.org_id,)
    ).fetchone()[0]

    logs = conn.execute(
        """SELECT l.*, u.email as user_email
           FROM compliance_audit_log l
           LEFT JOIN users u ON l.user_id = u.id
           WHERE l.org_id=?
           ORDER BY l.created_at DESC
           LIMIT ? OFFSET ?""",
        (current_user.org_id, per_page, offset)
    ).fetchall()
    conn.close()

    return render_template(
        'compliance/audit_log.html',
        logs=[dict(r) for r in logs],
        page=page,
        per_page=per_page,
        total=total,
        total_pages=(total + per_page - 1) // per_page,
        user=current_user,
    )


# =============================================================================
# CERTIFICATION READINESS DASHBOARD
# =============================================================================

@compliance_bp.route('/certification-readiness')
@login_required
@_plan_required
def certification_readiness():
    """Pre-audit readiness report — per framework progress, gaps, checklist."""
    org_id         = current_user.org_id
    org_frameworks = get_org_frameworks(org_id)
    readiness_data = []

    for fw in org_frameworks:
        assessments  = list_assessments(org_id, fw['id'])
        latest       = assessments[0] if assessments else None
        open_gaps    = list_gaps(org_id, framework_id=fw['id'], status='open')

        if latest:
            scores       = calculate_scores(latest['id'], org_id)
            compliant_pct = scores.get('overall', 0)
        else:
            compliant_pct = 0

        gap_count = len(open_gaps)

        # Readiness level
        if compliant_pct >= 90 and gap_count == 0:
            readiness_level  = 'Ready for Certification'
            readiness_color  = 'green'
        elif compliant_pct >= 75:
            readiness_level  = 'Close to Ready'
            readiness_color  = 'amber'
        else:
            readiness_level  = 'Significant Gaps'
            readiness_color  = 'red'

        readiness_data.append({
            'framework':          fw,
            'latest_assessment':  latest,
            'compliant_pct':      compliant_pct,
            'open_gaps':          open_gaps[:8],   # cap display at 8
            'gap_count':          gap_count,
            'checklist':          get_audit_checklist(fw['code']),
            'readiness_level':    readiness_level,
            'readiness_color':    readiness_color,
            'high_risk_gaps':     len([g for g in open_gaps if g.get('risk_level') == 'high']),
            'assessment_count':   len(assessments),
        })

    return render_template(
        'compliance/certification_readiness.html',
        readiness_data=readiness_data,
        user=current_user,
    )
