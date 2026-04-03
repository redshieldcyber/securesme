"""
RedShield Cyber — Compliance Routes Blueprint
Register in app.py:
    from compliance_routes import compliance_bp
    app.register_blueprint(compliance_bp)
"""

from flask import (Blueprint, render_template, redirect, url_for, request,
                   jsonify, flash)
from flask_login import login_required, current_user
import sqlite3
import json
from datetime import datetime

from compliance_engine import (
    create_assessment, get_assessment, list_assessments, update_response,
    calculate_scores, complete_assessment, list_gaps, update_gap,
    create_incident, list_incidents, update_incident,
    create_board_report, list_board_reports,
    create_issc_meeting, list_issc_meetings,
    create_cti_report, list_cti_reports,
    create_third_party, list_third_parties,
    get_compliance_summary, get_db,
)

compliance_bp = Blueprint('compliance', __name__, url_prefix='/compliance')


def _plan_required(f):
    """Decorator: compliance module requires 'compliance' plan."""
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if current_user.plan != 'compliance':
            return render_template('compliance/upgrade_required.html',
                                   plan=current_user.plan,
                                   plan_label=current_user.plan_label)
        return f(*args, **kwargs)
    return decorated


# ============================================================================
# DASHBOARD
# ============================================================================

@compliance_bp.route('/')
@login_required
@_plan_required
def dashboard():
    summary = get_compliance_summary(current_user.org_id)
    return render_template('compliance/dashboard.html',
                           user=current_user,
                           summary=summary,
                           plan=current_user.plan,
                           plan_label=current_user.plan_label)


# ============================================================================
# ASSESSMENTS
# ============================================================================

@compliance_bp.route('/assessments')
@login_required
@_plan_required
def assessments():
    items = list_assessments(current_user.org_id)
    return render_template('compliance/assessments.html',
                           assessments=items,
                           user=current_user)


@compliance_bp.route('/assessments/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_assessment():
    if request.method == 'POST':
        name  = request.form.get('name', '').strip()
        atype = request.form.get('assessment_type', 'annual')
        notes = request.form.get('notes', '').strip()
        if not name:
            return render_template('compliance/new_assessment.html',
                                   error='Assessment name is required.',
                                   user=current_user)
        assessment_id = create_assessment(
            current_user.org_id, int(current_user.id), name, atype, notes
        )
        return redirect(url_for('compliance.take_assessment',
                                assessment_id=assessment_id))
    return render_template('compliance/new_assessment.html', user=current_user)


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

    conn = get_db()
    sections = conn.execute(
        "SELECT * FROM cbn_sections ORDER BY sort_order"
    ).fetchall()

    # Load requirements + responses per section
    section_data = []
    for sec in sections:
        reqs = conn.execute(
            """SELECT r.*, ar.status, ar.score, ar.evidence_note, ar.assessor_note
               FROM cbn_requirements r
               LEFT JOIN assessment_responses ar
                 ON ar.requirement_id=r.id AND ar.assessment_id=?
               WHERE r.section_id=?
               ORDER BY r.ref_code""",
            (assessment_id, sec['id'])
        ).fetchall()
        section_data.append({
            'section': dict(sec),
            'requirements': [dict(r) for r in reqs]
        })
    conn.close()

    # Progress calculation
    conn2 = get_db()
    answered = conn2.execute(
        """SELECT COUNT(*) as cnt FROM assessment_responses
           WHERE assessment_id=? AND status != 'not_assessed'""",
        (assessment_id,)
    ).fetchone()['cnt']
    total = conn2.execute("SELECT COUNT(*) as cnt FROM cbn_requirements").fetchone()['cnt']
    conn2.close()

    return render_template('compliance/take_assessment.html',
                           assessment=assessment,
                           section_data=section_data,
                           answered=answered,
                           total=total,
                           user=current_user)


@compliance_bp.route('/assessments/<int:assessment_id>/respond', methods=['POST'])
@login_required
@_plan_required
def respond(assessment_id):
    """AJAX endpoint — save a single requirement response."""
    data           = request.get_json() or {}
    requirement_id = data.get('requirement_id')
    status         = data.get('status', 'not_assessed')
    evidence_note  = data.get('evidence_note', '')
    assessor_note  = data.get('assessor_note', '')

    VALID_STATUSES = {'compliant','partial','non_compliant','not_applicable','not_assessed'}
    if status not in VALID_STATUSES:
        return jsonify({'error': 'Invalid status'}), 400

    ok = update_response(assessment_id, requirement_id, current_user.org_id,
                         int(current_user.id), status, evidence_note, assessor_note)
    if not ok:
        return jsonify({'error': 'Assessment not found'}), 404
    return jsonify({'ok': True})


@compliance_bp.route('/assessments/<int:assessment_id>/complete', methods=['POST'])
@login_required
@_plan_required
def finalize_assessment(assessment_id):
    scores = complete_assessment(assessment_id, current_user.org_id,
                                 int(current_user.id))
    return redirect(url_for('compliance.view_assessment',
                            assessment_id=assessment_id))


@compliance_bp.route('/assessments/<int:assessment_id>/scores')
@login_required
@_plan_required
def scores_api(assessment_id):
    """AJAX — return live scoring for progress bar."""
    scores = calculate_scores(assessment_id, current_user.org_id)
    return jsonify(scores)


# ============================================================================
# GAPS
# ============================================================================

@compliance_bp.route('/gaps')
@login_required
@_plan_required
def gaps():
    items = list_gaps(current_user.org_id, status=request.args.get('status'))
    return render_template('compliance/gaps.html',
                           gaps=items,
                           filter_status=request.args.get('status', 'open'),
                           user=current_user)


@compliance_bp.route('/gaps/<int:gap_id>/update', methods=['POST'])
@login_required
@_plan_required
def update_gap_route(gap_id):
    ok = update_gap(
        gap_id, current_user.org_id, int(current_user.id),
        remediation_plan=request.form.get('remediation_plan', ''),
        owner=request.form.get('owner', ''),
        target_date=request.form.get('target_date', ''),
        status=request.form.get('status', 'open'),
        gap_description=request.form.get('gap_description', ''),
    )
    if request.is_json:
        return jsonify({'ok': ok})
    return redirect(url_for('compliance.gaps'))


# ============================================================================
# INCIDENTS
# ============================================================================

@compliance_bp.route('/incidents')
@login_required
@_plan_required
def incidents():
    items = list_incidents(current_user.org_id)
    return render_template('compliance/incidents.html',
                           incidents=items,
                           user=current_user)


@compliance_bp.route('/incidents/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_incident():
    if request.method == 'POST':
        data = request.form.to_dict()
        incident_id = create_incident(current_user.org_id,
                                      int(current_user.id), data)
        return redirect(url_for('compliance.incidents'))
    return render_template('compliance/new_incident.html', user=current_user)


@compliance_bp.route('/incidents/<int:incident_id>/update', methods=['POST'])
@login_required
@_plan_required
def update_incident_route(incident_id):
    data = request.form.to_dict()
    update_incident(incident_id, current_user.org_id,
                    int(current_user.id), data)
    return redirect(url_for('compliance.incidents'))


# ============================================================================
# BOARD REPORTS
# ============================================================================

@compliance_bp.route('/board-reports')
@login_required
@_plan_required
def board_reports():
    items = list_board_reports(current_user.org_id)
    return render_template('compliance/board_reports.html',
                           reports=items, user=current_user)


@compliance_bp.route('/board-reports/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_board_report():
    if request.method == 'POST':
        data = request.form.to_dict()
        report_id = create_board_report(current_user.org_id,
                                        int(current_user.id), data)
        return redirect(url_for('compliance.board_reports'))
    # Auto-suggest quarter
    now = datetime.utcnow()
    q = f"Q{(now.month-1)//3+1} {now.year}"
    return render_template('compliance/new_board_report.html',
                           suggested_quarter=q, user=current_user)


# ============================================================================
# ISSC MEETINGS
# ============================================================================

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
        data = request.form.to_dict()
        create_issc_meeting(current_user.org_id, int(current_user.id), data)
        return redirect(url_for('compliance.issc'))
    now = datetime.utcnow()
    q = f"Q{(now.month-1)//3+1} {now.year}"
    return render_template('compliance/new_issc.html',
                           suggested_quarter=q,
                           today=now.strftime('%Y-%m-%d'),
                           user=current_user)


# ============================================================================
# CTI REPORTS
# ============================================================================

@compliance_bp.route('/cti')
@login_required
@_plan_required
def cti():
    items = list_cti_reports(current_user.org_id)
    return render_template('compliance/cti.html',
                           reports=items, user=current_user)


@compliance_bp.route('/cti/new', methods=['GET', 'POST'])
@login_required
@_plan_required
def new_cti():
    if request.method == 'POST':
        data = request.form.to_dict()
        create_cti_report(current_user.org_id, int(current_user.id), data)
        return redirect(url_for('compliance.cti'))
    this_month = datetime.utcnow().strftime('%Y-%m')
    return render_template('compliance/new_cti.html',
                           this_month=this_month, user=current_user)


# ============================================================================
# THIRD PARTIES
# ============================================================================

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
        data = request.form.to_dict()
        create_third_party(current_user.org_id, int(current_user.id), data)
        return redirect(url_for('compliance.third_parties'))
    return render_template('compliance/new_third_party.html', user=current_user)
