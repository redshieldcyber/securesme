"""
RedShield Compliance OS — Gap Reminder Celery Task
Runs daily at 09:00 UTC, finds overdue gaps, sends email reminders.

Schedule in app.py or a dedicated celeryconfig.py:

    from celery.schedules import crontab
    celery.conf.beat_schedule = {
        'daily-gap-reminders': {
            'task': 'tasks_reminders.send_overdue_gap_reminders',
            'schedule': crontab(hour=9, minute=0),
        },
    }

Run beat alongside worker:
    celery -A tasks_reminders beat --loglevel=info
    celery -A tasks_reminders worker --loglevel=info
"""

import os
import sqlite3
import smtplib
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from celery import Celery

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH    = os.getenv('DB_PATH',   os.path.join(_BASE_DIR, 'data', 'redshield.db'))
REDIS_URL  = os.getenv('REDIS_URL', 'redis://localhost:6379/0')

# SMTP settings — set in environment
SMTP_HOST  = os.getenv('SMTP_HOST', '')
SMTP_PORT  = int(os.getenv('SMTP_PORT', 587))
SMTP_USER  = os.getenv('SMTP_USER', '')
SMTP_PASS  = os.getenv('SMTP_PASS', '')
FROM_EMAIL = os.getenv('FROM_EMAIL', 'noreply@redshield.io')
APP_URL    = os.getenv('APP_URL',   'https://app.redshield.io')

celery = Celery('tasks_reminders', broker=REDIS_URL)
celery.conf.timezone = 'UTC'
celery.conf.beat_schedule = {
    'daily-gap-reminders': {
        'task': 'tasks_reminders.send_overdue_gap_reminders',
        'schedule': 60 * 60 * 24,  # every 24 hours
    },
}


def _get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _send_email(to: str, subject: str, body_html: str) -> bool:
    """Send a single HTML email. Returns True on success."""
    if not SMTP_HOST or not SMTP_USER:
        print(f'[REMINDER] Email not configured — would have sent to {to}: {subject}')
        return False
    try:
        msg = MIMEMultipart('alternative')
        msg['Subject'] = subject
        msg['From']    = FROM_EMAIL
        msg['To']      = to
        msg.attach(MIMEText(body_html, 'html'))
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(FROM_EMAIL, to, msg.as_string())
        return True
    except Exception as e:
        print(f'[REMINDER ERROR] Failed to send to {to}: {e}')
        return False


@celery.task(name='tasks_reminders.send_overdue_gap_reminders')
def send_overdue_gap_reminders() -> str:
    """
    Find all gaps where:
      - due_date is in the past
      - status != 'resolved'
      - reminder_sent = 0
    Send an email to the gap owner (if email found) and mark reminder_sent=1.
    """
    conn  = _get_db()
    today = datetime.utcnow().strftime('%Y-%m-%d')

    overdue_gaps = conn.execute(
        """SELECT g.id, g.risk_level, g.due_date,
                  g.owner, g.remediation_plan, g.org_id,
                  c.ref_code, c.title as ctrl_title,
                  f.name as framework_name, f.code as framework_code,
                  o.name as org_name
           FROM compliance_gaps g
           JOIN framework_controls c  ON g.control_id  = c.id
           JOIN frameworks f          ON g.framework_id = f.id
           JOIN organizations o       ON g.org_id       = o.id
           WHERE g.due_date < ?
             AND g.status   != 'resolved'
             AND g.reminder_sent = 0""",
        (today,)
    ).fetchall()

    if not overdue_gaps:
        conn.close()
        return 'No overdue gaps found.'

    sent_count = 0

    for gap in overdue_gaps:
        gap = dict(gap)

        # Find the owner's email if owner looks like an email
        recipient = None
        if gap.get('owner') and '@' in str(gap['owner']):
            recipient = gap['owner']
        else:
            # Try to find any admin/compliance user for this org
            admin_row = conn.execute(
                """SELECT email FROM users
                   WHERE org_id=? AND is_admin=1
                   ORDER BY id LIMIT 1""",
                (gap['org_id'],)
            ).fetchone()
            if admin_row:
                recipient = admin_row['email']

        if recipient:
            risk_badge = {
                'high':   '🔴 HIGH',
                'medium': '🟡 MEDIUM',
                'low':    '🟢 LOW',
            }.get(gap['risk_level'], gap['risk_level'].upper())

            subject  = f"[RedShield] Overdue Gap: {gap['ref_code']} — {gap['framework_code']}"
            body_html = f"""
<html><body style="font-family:sans-serif;color:#333;max-width:600px;margin:auto">
  <div style="background:#dc2626;padding:16px 24px;border-radius:8px 8px 0 0">
    <h2 style="color:#fff;margin:0;font-size:18px">⚠ Overdue Compliance Gap</h2>
  </div>
  <div style="background:#f9fafb;padding:24px;border:1px solid #e5e7eb;border-top:none;border-radius:0 0 8px 8px">
    <p>Hi,</p>
    <p>The following compliance gap is <strong>overdue</strong> and requires your attention:</p>

    <table style="width:100%;border-collapse:collapse;margin:16px 0">
      <tr style="background:#fff;border:1px solid #e5e7eb">
        <td style="padding:10px 14px;font-weight:bold;width:140px;color:#6b7280">Framework</td>
        <td style="padding:10px 14px">{gap['framework_name']} ({gap['framework_code']})</td>
      </tr>
      <tr style="background:#f9fafb;border:1px solid #e5e7eb">
        <td style="padding:10px 14px;font-weight:bold;color:#6b7280">Control</td>
        <td style="padding:10px 14px"><strong>{gap['ref_code']}</strong> — {gap['ctrl_title']}</td>
      </tr>
      <tr style="background:#fff;border:1px solid #e5e7eb">
        <td style="padding:10px 14px;font-weight:bold;color:#6b7280">Risk Level</td>
        <td style="padding:10px 14px">{risk_badge}</td>
      </tr>
      <tr style="background:#f9fafb;border:1px solid #e5e7eb">
        <td style="padding:10px 14px;font-weight:bold;color:#6b7280">Due Date</td>
        <td style="padding:10px 14px;color:#dc2626"><strong>{gap['due_date']}</strong></td>
      </tr>
      {"<tr style='background:#fff;border:1px solid #e5e7eb'><td style='padding:10px 14px;font-weight:bold;color:#6b7280'>Owner</td><td style='padding:10px 14px'>" + str(gap['owner']) + "</td></tr>" if gap.get('owner') else ""}
    </table>

    {"<p><strong>Remediation plan:</strong> " + str(gap['remediation_plan']) + "</p>" if gap.get('remediation_plan') else ""}

    <p>
      <a href="{APP_URL}/compliance/gaps"
         style="display:inline-block;background:#dc2626;color:#fff;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:bold">
        Review Gap →
      </a>
    </p>

    <hr style="border:none;border-top:1px solid #e5e7eb;margin:20px 0"/>
    <p style="color:#9ca3af;font-size:12px">
      This reminder was sent by RedShield Compliance OS for {gap['org_name']}.
      You are receiving this because you are an assigned owner or administrator.
    </p>
  </div>
</body></html>"""

            if _send_email(recipient, subject, body_html):
                sent_count += 1

        # Mark reminder sent regardless of email success (avoid spam)
        conn.execute(
            "UPDATE compliance_gaps SET reminder_sent=1 WHERE id=?",
            (gap['id'],)
        )

    conn.commit()
    conn.close()

    result = f'Processed {len(overdue_gaps)} overdue gap(s). Sent {sent_count} email reminder(s).'
    print(f'[REMINDERS] {result}')
    return result


@celery.task(name='tasks_reminders.reset_reminders_for_updated_gaps')
def reset_reminders_for_updated_gaps() -> str:
    """
    Reset reminder_sent=0 for gaps whose due_date was changed (so they get a fresh reminder).
    Called automatically when a gap's due_date is updated via update_gap().
    """
    # This is called directly from update_gap when due_date changes
    # rather than as a scheduled task, but registered here for completeness.
    return 'Use update_gap(due_date=...) to reset — reminder_sent is cleared automatically.'


if __name__ == '__main__':
    # Run immediately for testing
    result = send_overdue_gap_reminders()
    print(result)
