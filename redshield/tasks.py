"""
RedShield Cyber — Celery Background Tasks
Two scan pipelines:
  free  → nmap (basic) + nuclei (4 categories)              → FreeReportGenerator
  paid  → subfinder + httpx + SSL + DNS + nmap + nuclei (17 cats) → VulnerabilityReportGenerator
  paid plans: starter | business | compliance
"""

import os
import sqlite3
import json
from datetime import datetime
from celery import Celery
from scanner import RedShieldScanner, AssetDiscovery, SSLAnalyzer, DNSAnalyzer
from pdf_generator import VulnerabilityReportGenerator          # pro
from pdf_generator_free import FreeReportGenerator             # free

REDIS_URL   = os.getenv('REDIS_URL', 'redis://redis:6379/0')
import os as _os
_BASE_DIR   = _os.path.dirname(_os.path.abspath(__file__))
DB_PATH     = _os.getenv('DB_PATH',      _os.path.join(_BASE_DIR, 'data', 'redshield.db'))
REPORTS_DIR = _os.getenv('REPORTS_DIR',  _os.path.join(_BASE_DIR, 'data', 'reports'))

celery = Celery('tasks', broker=REDIS_URL, backend=REDIS_URL)

# Plans that unlock the full scan pipeline
PAID_PLANS = {'starter', 'business', 'compliance'}

# nuclei template categories per tier
FREE_TEMPLATES = [
    'cves',
    'misconfiguration',
    'exposures',
    'default-logins',
]
PAID_TEMPLATES = [
    'cves', 'misconfiguration', 'exposures', 'takeovers',
    'default-logins', 'technologies', 'ssl', 'headers',
    'files', 'network', 'cloud',
    # OWASP Top 10
    'sqli', 'xss', 'ssrf', 'lfi', 'rce', 'xxe', 'redirect',
]


def _save_assets(conn, assets, org_id, target_id, scan_id, domain, now):
    """Upsert asset discovery results — keeps first_seen, updates last_seen."""
    for a in assets:
        conn.execute(
            """INSERT INTO assets
               (org_id, target_id, scan_id, domain, subdomain, ip,
                status_code, tech_stack, title, first_seen, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(target_id, subdomain)
               DO UPDATE SET
                   last_seen   = excluded.last_seen,
                   ip          = excluded.ip,
                   status_code = excluded.status_code,
                   tech_stack  = excluded.tech_stack,
                   title       = excluded.title,
                   scan_id     = excluded.scan_id""",
            (
                org_id, target_id, scan_id, domain,
                a.get('subdomain', ''),
                a.get('ip'),
                a.get('status_code'),
                json.dumps(a.get('tech_stack', [])),
                a.get('title'),
                now, now,
            )
        )


# ============================================================================
# MAIN SCAN TASK
# ============================================================================

@celery.task(name='tasks.execute_security_scan', bind=True)
def execute_security_scan(self, target, session_id=None, org_id=None,
                           target_id=None, plan='free'):
    """
    Plan-aware security scan pipeline.

    free: nmap + nuclei (basic templates) → FreeReportGenerator
    paid: subfinder + httpx + ssl + DNS + nmap + nuclei (full+OWASP) → VulnerabilityReportGenerator
    paid = starter | business | compliance
    """
    is_paid = plan in PAID_PLANS

    try:
        self.update_state(state='PROGRESS', meta={
            'progress': 0, 'status': 'Starting scan…', 'logs': []
        })

        def progress(pct, msg, logs):
            self.update_state(state='PROGRESS', meta={
                'progress': pct, 'status': msg, 'logs': logs
            })

        # ── Extract domain ──────────────────────────────────────────────────
        from urllib.parse import urlparse
        parsed = urlparse(target if '://' in target else f'http://{target}')
        domain = parsed.hostname or target

        now = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')

        # ====================================================================
        # PRO PHASE 1 — Asset Discovery (subfinder + httpx)
        # ====================================================================
        assets     = []
        ssl_result = {}
        dns_result = {}

        if is_paid:
            # -- Subfinder + httpx --
            progress(3, 'Enumerating subdomains (subfinder)…', [])
            try:
                discovery = AssetDiscovery(domain)
                disc_data = discovery.run()
                assets    = disc_data.get('assets', [])
                progress(20, f'Found {len(assets)} host(s) — probing live endpoints…',
                         disc_data.get('logs', []))
            except Exception as e:
                print(f'[WARNING] Asset discovery failed: {e}')

            # -- SSL/TLS analysis --
            progress(25, 'Analysing SSL/TLS certificate…', [])
            try:
                ssl_result = SSLAnalyzer(domain).analyse()
                progress(28, 'SSL analysis complete', [])
            except Exception as e:
                print(f'[WARNING] SSL analysis failed: {e}')

            # -- DNS & MX analysis --
            progress(28, 'Analysing DNS & email security…', [])
            try:
                dns_result = DNSAnalyzer(domain).analyse()
                progress(32, 'DNS analysis complete', [])
            except Exception as e:
                dns_result = {}
                print(f'[WARNING] DNS analysis failed: {e}')

        # ====================================================================
        # PHASE 2 — nmap + nuclei (template set depends on plan)
        # ====================================================================
        start_pct = 35 if is_paid else 5
        templates  = PAID_TEMPLATES if is_paid else FREE_TEMPLATES

        scanner = RedShieldScanner(
            target,
            progress_callback=progress,
            template_categories=templates,
            progress_offset=start_pct,
        )
        results = scanner.run_full_scan()

        if results.get('status') == 'failed' or 'error' in results:
            return {
                'status': 'failed',
                'error':  results.get('error', 'Scan failed — target unreachable'),
                'logs':   results.get('logs', [])
            }

        # ====================================================================
        # MERGE DNS FINDINGS INTO MAIN FINDINGS ARRAY
        # This ensures DNS/email findings appear in the PDF report
        # ====================================================================
        if dns_result and dns_result.get('findings'):
            nuclei_findings = results.get('findings', [])
            dns_findings = dns_result['findings']
            
            # Combine both arrays
            results['findings'] = nuclei_findings + dns_findings
            
            print(f'[INFO] Merged {len(dns_findings)} DNS findings into report')

        # Attach pro-only data to results
        results['plan']       = plan
        results['assets']     = assets
        results['ssl_result'] = ssl_result
        results['dns_result'] = dns_result

        # ── Risk level ──────────────────────────────────────────────────────
        score = results.get('risk_score', 0)
        level = (
            'CRITICAL' if score >= 75 else
            'HIGH'     if score >= 45 else
            'MEDIUM'   if score >= 15 else 'LOW'
        )

        # ====================================================================
        # PHASE 3 — Generate PDF
        # ====================================================================
        pdf_filename = None
        try:
            progress(90, 'Generating report…', results.get('logs', []))
            os.makedirs(REPORTS_DIR, exist_ok=True)

            safe_target  = ''.join(c for c in target if c.isalnum() or c in ('-','_','.')  )[:50]
            timestamp    = results['scan_date'].replace(' ','_').replace(':','-')
            pdf_filename = f"report_{safe_target}_{timestamp}.pdf"
            pdf_path     = os.path.join(REPORTS_DIR, pdf_filename)

            if is_paid:
                # Fetch assets from DB if available (may have been saved by a prior scan)
                if target_id and org_id and not assets:
                    try:
                        _conn = sqlite3.connect(DB_PATH)
                        _rows = _conn.execute(
                            """SELECT subdomain, ip, status_code, tech_stack, title, last_seen
                               FROM assets WHERE target_id=? AND org_id=?
                               ORDER BY status_code, subdomain""",
                            (target_id, org_id)
                        ).fetchall()
                        _conn.close()
                        for r in _rows:
                            d = dict(zip(['subdomain','ip','status_code','tech_stack','title','last_seen'], r))
                            try: d['tech_stack'] = json.loads(d['tech_stack'] or '[]')
                            except: d['tech_stack'] = []
                            assets.append(d)
                        results['assets'] = assets
                    except Exception as ae:
                        print(f'[WARNING] Could not load assets for PDF: {ae}')

                gen = VulnerabilityReportGenerator(results, pdf_path)
            else:
                gen = FreeReportGenerator(results, pdf_path)

            if not (gen.generate() and os.path.exists(pdf_path)):
                print('[WARNING] PDF generation failed')
                pdf_filename = None

        except Exception as e:
            print(f'[ERROR] PDF generation: {e}')
            pdf_filename = None

        # ====================================================================
        # PHASE 4 — Persist to database
        # ====================================================================
        scan_id = None
        try:
            progress(95, 'Saving results…', results.get('logs', []))
            os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
            conn = sqlite3.connect(DB_PATH)
            c    = conn.cursor()

            c.execute(
                """INSERT INTO scans
                   (org_id, target_id, session_id, target, date,
                    risk_level, risk_score, findings_count, results_json, pdf_filename)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    org_id, target_id, session_id,
                    results['target'], results['scan_date'],
                    level, score,
                    len(results.get('findings', [])),
                    json.dumps(results),
                    pdf_filename,
                )
            )
            scan_id = c.lastrowid

            # Save asset discovery results (paid only)
            if is_paid and assets and target_id and org_id:
                _save_assets(conn, assets, org_id, target_id, scan_id, domain, now)

            if target_id and org_id:
                c.execute(
                    """UPDATE targets
                       SET last_scanned=?, last_risk=?, status='scanned'
                       WHERE id=? AND org_id=?""",
                    (results['scan_date'], level, target_id, org_id)
                )

            conn.commit()
            conn.close()
            print(f'[OK] Scan saved (ID:{scan_id}, plan:{plan})')

        except Exception as e:
            print(f'[ERROR] DB save: {e}')

        return {
            'status':       'completed',
            'results':      results,
            'pdf_filename': pdf_filename,
            'scan_id':      scan_id,
            'logs':         results.get('logs', []),
            'plan':         plan,
        }

    except Exception as e:
        import traceback
        traceback.print_exc()
        return {'status': 'failed', 'error': str(e)}