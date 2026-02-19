#!/usr/bin/env python3
"""
RedShield Cyber — PDF Report Generator
Sections:
  Cover Page
  1. Executive Summary   (risk score, metrics, severity breakdown)
  2. Attack Surface      (subfinder + httpx: subdomains, IPs, status, tech)
  3. Critical Findings   (CRITICAL + HIGH with per-finding remediation)
  4. Top Fixes           (top 10 prioritised quick wins)
  5. Appendix            (MEDIUM + LOW findings, methodology, logs, disclaimer)
"""

import os
import json
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, mm
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable, KeepTogether
)

# ── Palette ────────────────────────────────────────────────────────────────────
RED       = colors.HexColor('#dc2626')
RED_DARK  = colors.HexColor('#991b1b')
RED_LIGHT = colors.HexColor('#fef2f2')
ZINC_900  = colors.HexColor('#18181b')
ZINC_800  = colors.HexColor('#27272a')
ZINC_700  = colors.HexColor('#3f3f46')
ZINC_600  = colors.HexColor('#52525b')
ZINC_200  = colors.HexColor('#e4e4e7')
ZINC_100  = colors.HexColor('#f4f4f5')
WHITE     = colors.white
BLACK     = colors.black

SEV_COLORS = {
    'CRITICAL': colors.HexColor('#dc2626'),
    'HIGH':     colors.HexColor('#ea580c'),
    'MEDIUM':   colors.HexColor('#d97706'),
    'LOW':      colors.HexColor('#16a34a'),
    'INFO':     colors.HexColor('#0891b2'),
}
SEV_BG = {
    'CRITICAL': colors.HexColor('#fef2f2'),
    'HIGH':     colors.HexColor('#fff7ed'),
    'MEDIUM':   colors.HexColor('#fffbeb'),
    'LOW':      colors.HexColor('#f0fdf4'),
    'INFO':     colors.HexColor('#f0f9ff'),
}

# ── Remediation lookup ─────────────────────────────────────────────────────────

_REMEDIATION = {
    'CVE': (
        'Apply the vendor security patch immediately. Check the CVE entry at '
        'nvd.nist.gov for the official advisory and patch link. '
        'If a patch is unavailable, implement the vendor recommended workaround '
        'and schedule patching as soon as one is released.'
    ),
    'Default Credentials': (
        'Change the default username and password immediately. '
        'Enforce a strong-password policy (min 16 chars, mixed case, numbers, symbols). '
        'Enable multi-factor authentication on all administrative interfaces. '
        'Audit all service accounts and rotate credentials.'
    ),
    'Misconfiguration': (
        'Review the service configuration against the vendor hardening guide or '
        'the relevant CIS Benchmark. Disable debug mode, directory listing, and '
        'unnecessary features. Restrict administrative interfaces to trusted IP ranges.'
    ),
    'Information Exposure': (
        'Remove or restrict access to the exposed resource. Add authentication '
        'where appropriate. Strip version banners from HTTP headers using the '
        'ServerTokens / server_tokens directive. Audit web-server configuration '
        'for similar disclosures.'
    ),
    'Takeover Risk': (
        'Immediately claim the orphaned service or remove the DNS CNAME/A record '
        'pointing to it. Audit all DNS records for dangling pointers to decommissioned '
        'services. Implement DNS monitoring to alert on unresolvable CNAME targets.'
    ),
    'SSL/TLS': (
        'Disable TLS 1.0 and TLS 1.1 - enforce TLS 1.2 as minimum (TLS 1.3 preferred). '
        'Use strong cipher suites: ECDHE-RSA-AES256-GCM-SHA384. '
        'Disable RC4, 3DES, and export-grade ciphers. '
        'Ensure the certificate chain is complete. Test at ssllabs.com/ssltest.'
    ),
    'Technology Detection': (
        'Minimise version disclosure in HTTP response headers (Server, X-Powered-By). '
        'Configure the web server to suppress banner information. '
        'Not a direct vulnerability, but reduces attacker reconnaissance capability.'
    ),
    'Infrastructure': (
        'Close the port at the firewall level if the service is not required externally. '
        'If required, restrict access to known IP ranges using firewall rules or security groups. '
        'Ensure the service is patched to the latest version and running with least-privilege credentials.'
    ),
    'Cloud': (
        'Review IAM policies and apply the principle of least privilege. '
        'Disable public access on storage buckets unless explicitly required. '
        'Enable server-side encryption and audit logging (CloudTrail/Stackdriver). '
        'Rotate any exposed access keys immediately.'
    ),
    'Email Security': (
        'Configure SPF with hardfail (-all), not softfail (~all). '
        'Add DMARC with p=quarantine or p=reject. '
        'Configure DKIM signing with your mail provider. '
        'Test at mail-tester.com and mxtoolbox.com/deliverability.'
    ),
    'DNS Security': (
        'Enable DNSSEC at your domain registrar to prevent DNS cache poisoning. '
        'Add CAA records to restrict which Certificate Authorities can issue certs. '
        'Disable zone transfers (AXFR) or restrict to trusted IPs. '
        'Monitor for subdomain changes using DNS monitoring tools.'
    ),
    'SPF': (
        'Update your SPF record terminator from ~all to -all for strict enforcement. '
        'Ensure SPF does not exceed 10 DNS lookups (flatten if needed). '
        'Remove deprecated ptr: mechanism. '
        'Test at mxtoolbox.com/spf.aspx'
    ),
    'DMARC': (
        'Add DMARC record at _dmarc.yourdomain.com: v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com '
        'Start with p=none for monitoring, then escalate to p=quarantine or p=reject. '
        'Configure aggregate (rua) and forensic (ruf) reporting. '
        'Monitor DMARC reports weekly to catch delivery issues.'
    ),
}

_KEYWORD_REMEDIATION = {
    'sql injection':     'Use parameterised queries / prepared statements. Never concatenate user input into SQL. Apply a WAF rule as a short-term control.',
    'xss':               'Encode all output using context-appropriate escaping. Implement a strict Content-Security-Policy header.',
    'open redirect':     'Validate all redirect destinations against an allowlist of trusted URLs. Reject external targets.',
    'directory listing': 'Set Options -Indexes (Apache) or autoindex off (Nginx) to disable directory listing.',
    'exposed .git':      'Remove the .git directory from the web root immediately. Rotate any secrets that may have been exposed.',
    'exposed .env':      'Remove the .env file from the web root. Rotate all secrets immediately.',
    'phpinfo':           'Remove or restrict access to phpinfo() pages - they expose full server configuration.',
    'cors':              'Restrict Access-Control-Allow-Origin to known trusted domains. Never use wildcard for authenticated endpoints.',
    'crlf':              'Sanitise all user-supplied input before including it in HTTP response headers.',
    'ssrf':              'Validate and allowlist all server-side URL fetch destinations. Block access to internal metadata endpoints.',
    'path traversal':    'Validate and normalise all file-path inputs. Verify resolved path is within the expected directory.',
    'rce':               'Patch immediately - isolate the affected service, rotate all credentials, and review access logs for signs of compromise.',
    'lfi':               'Disable allow_url_include (PHP). Validate all file-path parameters against a strict allowlist.',
    'hsts':              'Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
    'csp':               'Implement Content-Security-Policy. Start with a report-only policy then enforce.',
    'clickjacking':      'Add X-Frame-Options: DENY and a frame-ancestors CSP directive.',
    'header':            'Add the missing security header in the web-server or application configuration. Verify at securityheaders.com.',
    'default':           'Change all default passwords before exposing this service publicly.',
    'spf':               'Update SPF record to use hardfail (-all). Ensure under 10 DNS lookups.',
    'dmarc':             'Add DMARC policy at _dmarc.yourdomain.com with p=quarantine or p=reject.',
    'dkim':              'Configure DKIM signing with your email provider. Test with mail-tester.com.',
    'dnssec':            'Enable DNSSEC at your domain registrar to prevent DNS spoofing attacks.',
    'zone transfer':     'Disable AXFR zone transfers or restrict to trusted secondary nameservers only.',
    'subdomain takeover':'Remove dangling CNAME or reclaim the target service immediately.',
    'mx record':         'Fix unresolvable MX hosts. Add backup MX for redundancy.',
}


def _get_remediation(finding: dict) -> str:
    title    = (finding.get('title',    '') or '').lower()
    category = (finding.get('category', '') or '')
    tags     = [(t or '').lower() for t in (finding.get('tags', []) or [])]

    for kw, advice in _KEYWORD_REMEDIATION.items():
        if kw in title:
            return advice

    tag_map = {
        'cve': _REMEDIATION['CVE'],
        'sqli': _KEYWORD_REMEDIATION['sql injection'],
        'xss': _KEYWORD_REMEDIATION['xss'],
        'ssrf': _KEYWORD_REMEDIATION['ssrf'],
        'rce': _KEYWORD_REMEDIATION['rce'],
        'lfi': _KEYWORD_REMEDIATION['lfi'],
        'cors': _KEYWORD_REMEDIATION['cors'],
        'takeover': _REMEDIATION['Takeover Risk'],
        'default-login': _REMEDIATION['Default Credentials'],
        'ssl': _REMEDIATION['SSL/TLS'],
        'tls': _REMEDIATION['SSL/TLS'],
        'cloud': _REMEDIATION['Cloud'],
        'exposure': _REMEDIATION['Information Exposure'],
        'misconfiguration': _REMEDIATION['Misconfiguration'],
    }
    for tag in tags:
        for key, advice in tag_map.items():
            if key in tag:
                return advice

    if category in _REMEDIATION:
        return _REMEDIATION[category]

    severity = (finding.get('severity', '') or '').upper()
    if severity == 'CRITICAL':
        return ('Critical severity - isolate the affected service, contact your security team, '
                'and apply the vendor fix or compensating control within 24 hours.')
    if severity == 'HIGH':
        return ('Apply the relevant vendor patch or configuration fix within 7 days. '
                'Review access logs for signs of exploitation.')
    return ('Review the finding details and apply the relevant vendor hardening guide. '
            'Re-test after remediation to confirm resolution.')


def _effort(finding: dict) -> str:
    cat   = (finding.get('category', '') or '').lower()
    title = (finding.get('title',    '') or '').lower()
    for kw in ['rce', 'sql', 'injection', 'ssrf', 'traversal', 'cloud', 'architecture']:
        if kw in title or kw in cat:
            return 'High'
    for kw in ['header', 'default', 'ssl', 'tls', 'cors', 'banner', 'hsts', 'csp', 'clickjack']:
        if kw in title or kw in cat:
            return 'Low'
    return 'Medium'


# ── Main class ─────────────────────────────────────────────────────────────────

class VulnerabilityReportGenerator:

    def __init__(self, scan_results: dict, output_path: str):
        self.results     = scan_results
        self.output_path = output_path
        self.styles      = getSampleStyleSheet()
        self._add_styles()

    def _add_styles(self):
        S = self.styles
        defs = [
            ('RSSubH',  dict(fontSize=11, textColor=ZINC_800, fontName='Helvetica-Bold', spaceBefore=8, spaceAfter=4)),
            ('RSBody',  dict(fontSize=9,  textColor=ZINC_800, fontName='Helvetica',      leading=14, spaceAfter=3)),
            ('RSBodySm',dict(fontSize=8,  textColor=ZINC_600, fontName='Helvetica',      leading=12, spaceAfter=2)),
            ('RSMono',  dict(fontSize=8,  textColor=ZINC_700, fontName='Courier',        leading=11)),
            ('RSRight', dict(fontSize=8,  textColor=ZINC_600, fontName='Helvetica',      alignment=TA_RIGHT)),
            ('RSCenter',dict(fontSize=9,  textColor=ZINC_800, fontName='Helvetica',      alignment=TA_CENTER)),
            ('RSSectionH', dict(fontSize=15, textColor=RED, fontName='Helvetica-Bold',   spaceBefore=12, spaceAfter=8)),
        ]
        for name, kw in defs:
            if name not in S:
                base = kw.pop('parent', S['Normal'])
                S.add(ParagraphStyle(name=name, parent=base, **kw))

    def _hr(self, color=ZINC_200, thickness=0.5):
        return HRFlowable(width='100%', thickness=thickness, color=color, spaceAfter=4, spaceBefore=2)

    def _risk_label(self, score):
        if score >= 75: return 'CRITICAL'
        if score >= 45: return 'HIGH'
        if score >= 15: return 'MEDIUM'
        return 'LOW'

    def _status_color(self, code):
        if not code: return ZINC_600
        if code < 300: return colors.HexColor('#16a34a')
        if code < 400: return colors.HexColor('#d97706')
        if code < 500: return colors.HexColor('#ea580c')
        return colors.HexColor('#dc2626')

    def _section_title(self, story, number, title):
        story.append(Spacer(1, 3*mm))
        story.append(HRFlowable(width='100%', thickness=1.5, color=RED, spaceAfter=4))
        story.append(Paragraph(
            f"<font color='#dc2626'>{number}</font>  {title}",
            self.styles['RSSectionH']
        ))

    def _on_page(self, canvas, doc):
        canvas.saveState()
        canvas.setFont('Helvetica', 7)
        canvas.setFillColor(ZINC_600)
        w, h = A4
        canvas.drawString(20*mm, 10*mm, "RedShield Cyber - Confidential Security Report")
        canvas.drawRightString(w - 20*mm, 10*mm, f"Page {doc.page}")
        canvas.restoreState()

    # ── Cover ──────────────────────────────────────────────────────────────────

    def _cover_page(self, story):
        risk_score = self.results.get('risk_score', 0)
        risk_level = self._risk_label(risk_score)
        target     = self.results.get('target', 'N/A')
        scan_date  = self.results.get('scan_date', datetime.utcnow().strftime('%Y-%m-%d %H:%M'))
        sev_c      = SEV_COLORS.get(risk_level, ZINC_600)
        sev_bg     = SEV_BG.get(risk_level, ZINC_100)

        brand_style = ParagraphStyle('Brand', fontName='Helvetica-Bold', fontSize=26,
                                     textColor=WHITE, alignment=TA_CENTER)
        hdr = Table([[Paragraph(
            f"<font color='#dc2626'>RedShield</font><font color='white'>Cyber</font>",
            brand_style
        )]], colWidths=[170*mm])
        hdr.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(-1,-1), ZINC_900),
            ('TOPPADDING',    (0,0),(-1,-1), 20),
            ('BOTTOMPADDING', (0,0),(-1,-1), 20),
            ('VALIGN',        (0,0),(-1,-1), 'MIDDLE'),
        ]))
        story.append(hdr)
        story.append(Spacer(1, 8*mm))

        story.append(Paragraph("Security Assessment Report",
            ParagraphStyle('CT', fontName='Helvetica-Bold', fontSize=20,
                           textColor=ZINC_800, alignment=TA_CENTER, spaceAfter=3)))
        story.append(Paragraph("Automated Vulnerability & Attack Surface Analysis",
            ParagraphStyle('CS', fontName='Helvetica', fontSize=11,
                           textColor=ZINC_600, alignment=TA_CENTER, spaceAfter=18)))

        badge = Table([
            [Paragraph(f"<b>{risk_level}</b>",
                       ParagraphStyle('BL', fontName='Helvetica-Bold', fontSize=22,
                                      textColor=sev_c, alignment=TA_CENTER)),
             Paragraph(f"<b>{risk_score}</b>/100",
                       ParagraphStyle('BS', fontName='Helvetica-Bold', fontSize=24,
                                      textColor=ZINC_800, alignment=TA_CENTER)),
            ]
        ], colWidths=[85*mm, 85*mm])
        badge.setStyle(TableStyle([
            ('BOX',           (0,0),(0,0), 2, sev_c),
            ('BOX',           (1,0),(1,0), 2, ZINC_700),
            ('BACKGROUND',    (0,0),(0,0), sev_bg),
            ('BACKGROUND',    (1,0),(1,0), ZINC_100),
            ('TOPPADDING',    (0,0),(-1,-1), 14),
            ('BOTTOMPADDING', (0,0),(-1,-1), 14),
        ]))
        story.append(badge)
        story.append(Spacer(1, 8*mm))

        meta = [
            ['Target',       target],
            ['Scan Date',    scan_date],
            ['Total Findings', str(len(self.results.get('findings', [])))],
            ['Assets Found', str(len(self.results.get('assets', [])))],
            ['Generated',    datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')],
        ]
        mt = Table(meta, colWidths=[45*mm, 125*mm])
        mt.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(0,-1), ZINC_800),
            ('TEXTCOLOR',     (0,0),(0,-1), WHITE),
            ('FONTNAME',      (0,0),(0,-1), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0),(-1,-1), 9),
            ('TOPPADDING',    (0,0),(-1,-1), 6),
            ('BOTTOMPADDING', (0,0),(-1,-1), 6),
            ('LEFTPADDING',   (0,0),(-1,-1), 10),
            ('GRID',          (0,0),(-1,-1), 0.5, ZINC_200),
            ('ROWBACKGROUNDS',(0,0),(-1,-1), [ZINC_100, WHITE]),
        ]))
        story.append(mt)
        story.append(Spacer(1, 8*mm))
        story.append(Paragraph(
            "CONFIDENTIAL - Distribution restricted to authorised personnel only.",
            ParagraphStyle('Conf', fontName='Helvetica-Oblique', fontSize=8,
                           textColor=ZINC_600, alignment=TA_CENTER)))
        story.append(PageBreak())

    # ── Section 1: Executive Summary ──────────────────────────────────────────

    def _section_1_summary(self, story):
        self._section_title(story, '01', 'Executive Summary')

        findings   = self.results.get('findings', [])
        risk_score = self.results.get('risk_score', 0)
        risk_level = self._risk_label(risk_score)
        assets     = self.results.get('assets', [])
        scan_dets  = self.results.get('scan_details', {})

        sev_counts = {'CRITICAL':0,'HIGH':0,'MEDIUM':0,'LOW':0}
        for f in findings:
            s = (f.get('severity') or 'LOW').upper()
            if s in sev_counts: sev_counts[s] += 1

        sev_c = SEV_COLORS.get(risk_level, ZINC_600).hexval()
        live  = [a for a in assets if a.get('status_code') and a['status_code'] < 500]

        narrative = (
            f"A comprehensive automated security assessment was performed against "
            f"<b>{self.results.get('target','N/A')}</b>. "
            f"The scan identified <b>{len(findings)}</b> finding(s), "
            f"resulting in an overall risk score of "
            f"<font color='{sev_c}'><b>{risk_score}/100 ({risk_level})</b></font>."
        )
        if sev_counts['CRITICAL'] or sev_counts['HIGH']:
            narrative += (
                f" <font color='#dc2626'><b>{sev_counts['CRITICAL']} critical</b></font> and "
                f"<b>{sev_counts['HIGH']} high</b>-severity issues require immediate attention."
            )
        if assets:
            narrative += (
                f" Asset discovery revealed <b>{len(assets)}</b> subdomain(s) with "
                f"<b>{len(live)}</b> live HTTP endpoint(s)."
            )
        story.append(Paragraph(narrative, self.styles['RSBody']))
        story.append(Spacer(1, 3*mm))

        # Risk bar
        filled = max(1, risk_score // 10)
        cells  = [Paragraph('', self.styles['RSBody']) for _ in range(10)]
        bar    = Table([cells], colWidths=[16*mm]*10, rowHeights=[6*mm])
        bs = [('TOPPADDING',(0,0),(-1,-1),0),('BOTTOMPADDING',(0,0),(-1,-1),0),
              ('GRID',(0,0),(-1,-1),0.5,WHITE)]
        for i in range(10):
            bs.append(('BACKGROUND',(i,0),(i,0),
                        SEV_COLORS.get(risk_level,ZINC_600) if i < filled else ZINC_200))
        bar.setStyle(TableStyle(bs))
        story.append(bar)
        story.append(Paragraph(f"Risk Score: {risk_score}/100 - {risk_level}",
            ParagraphStyle('BL2', fontName='Helvetica-Bold', fontSize=8,
                           textColor=SEV_COLORS.get(risk_level,ZINC_600),
                           alignment=TA_CENTER, spaceAfter=5)))

        # Metrics table
        nmap_ok   = scan_dets.get('nmap_completed', False)
        nucl_ok   = scan_dets.get('nuclei_completed', False)
        metrics = [
            ['Metric','Value'],
            ['Target',                 self.results.get('target','N/A')],
            ['Scan Date',              self.results.get('scan_date','N/A')],
            ['Risk Score',             f"{risk_score}/100"],
            ['Risk Level',             risk_level],
            ['Total Findings',         str(len(findings))],
            ['Critical / High',        f"{sev_counts['CRITICAL']} / {sev_counts['HIGH']}"],
            ['Medium / Low',           f"{sev_counts['MEDIUM']} / {sev_counts['LOW']}"],
            ['Assets Discovered',      str(len(assets))],
            ['Live HTTP Endpoints',    str(len(live))],
            ['Port Scan',              'Completed' if nmap_ok  else 'Not run'],
            ['Vulnerability Scan',     'Completed' if nucl_ok else 'Not run'],
        ]
        mt = Table(metrics, colWidths=[70*mm, 100*mm])
        mt.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
            ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
            ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
            ('BACKGROUND',    (0,1),(0,-1), ZINC_100),
            ('FONTNAME',      (0,1),(0,-1), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0),(-1,-1), 9),
            ('TOPPADDING',    (0,0),(-1,-1), 6),
            ('BOTTOMPADDING', (0,0),(-1,-1), 6),
            ('LEFTPADDING',   (0,0),(-1,-1), 10),
            ('GRID',          (0,0),(-1,-1), 0.5, ZINC_200),
            ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
        ]))
        story.append(mt)

        # Severity breakdown
        story.append(Spacer(1, 4*mm))
        story.append(Paragraph("Severity Breakdown", self.styles['RSSubH']))
        total  = max(sum(sev_counts.values()), 1)
        sev_rows = [['Severity','Count','Distribution']]
        for sev in ['CRITICAL','HIGH','MEDIUM','LOW']:
            cnt = sev_counts[sev]
            bar_w = int((cnt / total) * 38)
            sev_rows.append([sev, str(cnt), '|' * max(bar_w, 1 if cnt else 0)])
        st = Table(sev_rows, colWidths=[35*mm, 18*mm, 117*mm])
        sts = TableStyle([
            ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
            ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
            ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0),(-1,-1), 9),
            ('TOPPADDING',    (0,0),(-1,-1), 5),
            ('BOTTOMPADDING', (0,0),(-1,-1), 5),
            ('LEFTPADDING',   (0,0),(-1,-1), 10),
            ('GRID',          (0,0),(-1,-1), 0.5, ZINC_200),
        ])
        for i, sev in enumerate(['CRITICAL','HIGH','MEDIUM','LOW'], 1):
            c = SEV_COLORS.get(sev, ZINC_600)
            sts.add('TEXTCOLOR', (0,i),(0,i), c)
            sts.add('FONTNAME',  (0,i),(0,i), 'Helvetica-Bold')
            sts.add('TEXTCOLOR', (2,i),(2,i), c)
        st.setStyle(sts)
        story.append(st)
        story.append(PageBreak())

    # ── Section 2: Attack Surface ──────────────────────────────────────────────

    def _section_2_attack_surface(self, story):
        self._section_title(story, '02', 'Attack Surface')
        assets = self.results.get('assets', [])

        if not assets:
            story.append(Paragraph(
                "No asset discovery data is available for this report. "
                "Run a new scan to include subfinder and httpx results.",
                self.styles['RSBody']))
            story.append(PageBreak())
            return

        live     = [a for a in assets if a.get('status_code') and a['status_code'] < 500]
        tech_all = set()
        for a in assets:
            for t in (a.get('tech_stack') or []):
                if t: tech_all.add(t)

        # Summary stats
        stats = [
            ['Metric', 'Value'],
            ['Subdomains Enumerated (subfinder)', str(len(assets))],
            ['Live HTTP Endpoints (httpx)',        str(len(live))],
            ['Unique Technologies Detected',       str(len(tech_all))],
        ]
        st = Table(stats, colWidths=[90*mm, 80*mm])
        st.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
            ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
            ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
            ('BACKGROUND',    (0,1),(0,-1), ZINC_100),
            ('FONTNAME',      (0,1),(0,-1), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0),(-1,-1), 9),
            ('TOPPADDING',    (0,0),(-1,-1), 6),
            ('BOTTOMPADDING', (0,0),(-1,-1), 6),
            ('LEFTPADDING',   (0,0),(-1,-1), 10),
            ('GRID',          (0,0),(-1,-1), 0.5, ZINC_200),
            ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
        ]))
        story.append(st)

        if tech_all:
            story.append(Spacer(1, 3*mm))
            story.append(Paragraph(
                "<b>Detected Technologies:</b> " + ", ".join(sorted(tech_all)[:30]),
                self.styles['RSBodySm']))

        story.append(Spacer(1, 4*mm))
        story.append(Paragraph("Discovered Hosts", self.styles['RSSubH']))

        hdr = [
            Paragraph('<b>Subdomain</b>',  self.styles['RSBodySm']),
            Paragraph('<b>IP Address</b>', self.styles['RSBodySm']),
            Paragraph('<b>Status</b>',     self.styles['RSBodySm']),
            Paragraph('<b>Page Title</b>', self.styles['RSBodySm']),
            Paragraph('<b>Tech Stack</b>', self.styles['RSBodySm']),
        ]
        rows = [hdr]
        for a in assets:
            code = a.get('status_code')
            sc   = self._status_color(code)
            tech = ', '.join((a.get('tech_stack') or [])[:4])
            rows.append([
                Paragraph(a.get('subdomain','—') or '—', self.styles['RSMono']),
                Paragraph(a.get('ip','—')         or '—', self.styles['RSMono']),
                Paragraph(f"<font color='{sc.hexval()}'><b>{code or '—'}</b></font>",
                          self.styles['RSBodySm']),
                Paragraph((a.get('title') or '—')[:50], self.styles['RSBodySm']),
                Paragraph(tech or '—', self.styles['RSBodySm']),
            ])

        CHUNK = 35
        for i in range(0, len(rows), CHUNK):
            chunk = rows[i:i+CHUNK]
            t = Table(chunk, colWidths=[50*mm, 30*mm, 18*mm, 42*mm, 30*mm])
            t.setStyle(TableStyle([
                ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
                ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
                ('FONTSIZE',      (0,0),(-1,-1), 8),
                ('TOPPADDING',    (0,0),(-1,-1), 4),
                ('BOTTOMPADDING', (0,0),(-1,-1), 4),
                ('LEFTPADDING',   (0,0),(-1,-1), 5),
                ('GRID',          (0,0),(-1,-1), 0.3, ZINC_200),
                ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
                ('VALIGN',        (0,0),(-1,-1), 'TOP'),
            ]))
            story.append(t)
            if i + CHUNK < len(rows):
                story.append(Spacer(1, 2*mm))

        story.append(PageBreak())

    # ── Section 3: Critical Findings ──────────────────────────────────────────

    def _finding_card(self, story, idx, finding, show_rem=True):
        sev  = (finding.get('severity') or 'LOW').upper()
        sev_c  = SEV_COLORS.get(sev, ZINC_600)
        sev_bg = SEV_BG.get(sev, ZINC_100)
        title  = finding.get('title', 'Unnamed Finding') or 'Unnamed Finding'
        desc   = (finding.get('description') or 'No description provided.')
        if len(desc) > 550: desc = desc[:550] + '...'
        cat      = finding.get('category', 'General') or 'General'
        location = finding.get('matched_at', '') or ''
        tags     = finding.get('tags', []) or []

        sev_hex = sev_c.hexval()

        inner_rows = [
            [Paragraph(f"<b>{idx}. {title}</b>",
                       ParagraphStyle('FT', fontName='Helvetica-Bold', fontSize=10,
                                      textColor=ZINC_800, spaceAfter=3)),
             Paragraph(f"<font color='{sev_hex}'><b>{sev}</b></font>",
                       ParagraphStyle('FB', fontName='Helvetica-Bold', fontSize=9,
                                      textColor=sev_c, alignment=TA_RIGHT))],
            [Paragraph(f"<b>Category:</b> {cat}", self.styles['RSBodySm']), ''],
            [Paragraph(f"<b>Description:</b> {desc}", self.styles['RSBody']), ''],
        ]
        if location and location != self.results.get('target'):
            inner_rows.append([Paragraph(f"<b>Location:</b> {location}", self.styles['RSBodySm']), ''])
        if tags:
            t_str = '  '.join(f"[{t}]" for t in tags[:8])
            inner_rows.append([Paragraph(f"<b>Tags:</b> {t_str}", self.styles['RSBodySm']), ''])
        if show_rem:
            rem    = _get_remediation(finding)
            effort = _effort(finding)
            ef_c   = {'Low':'#16a34a','Medium':'#d97706','High':'#dc2626'}.get(effort,'#52525b')
            inner_rows.append([Paragraph(f"<b>Remediation:</b> {rem}", self.styles['RSBody']), ''])
            inner_rows.append([Paragraph(
                f"<b>Effort:</b> <font color='{ef_c}'><b>{effort}</b></font>",
                self.styles['RSBodySm']), ''])

        card = Table(inner_rows, colWidths=[150*mm, 20*mm])
        card.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(-1,-1), sev_bg),
            ('BOX',           (0,0),(-1,-1), 1.5, sev_c),
            ('LINEBEFORE',    (0,0),(0,-1),  4,   sev_c),
            ('TOPPADDING',    (0,0),(-1,-1), 6),
            ('BOTTOMPADDING', (0,0),(-1,-1), 4),
            ('LEFTPADDING',   (0,0),(-1,-1), 10),
            ('RIGHTPADDING',  (0,0),(-1,-1), 8),
            ('SPAN',          (0,1),(-1,1)),
            ('SPAN',          (0,2),(-1,2)),
            ('VALIGN',        (0,0),(-1,-1), 'TOP'),
        ]))
        story.append(KeepTogether([card, Spacer(1, 3*mm)]))

    def _section_3_critical_findings(self, story):
        self._section_title(story, '03', 'Critical Findings')
        findings = self.results.get('findings', [])
        critical = [f for f in findings if (f.get('severity') or '').upper() in ('CRITICAL','HIGH')]

        if not critical:
            story.append(Paragraph(
                "No CRITICAL or HIGH severity findings were identified. See appendix for medium/low findings.",
                self.styles['RSBody']))
            story.append(PageBreak())
            return

        story.append(Paragraph(
            f"The following <b>{len(critical)}</b> critical/high-severity finding(s) require "
            "immediate attention. Each includes a specific remediation step and effort estimate.",
            self.styles['RSBody']))
        story.append(Spacer(1, 3*mm))
        for i, f in enumerate(critical, 1):
            self._finding_card(story, i, f, show_rem=True)
        story.append(PageBreak())

    # ── Section 4: Top Fixes ──────────────────────────────────────────────────

    def _section_4_top_fixes(self, story):
        self._section_title(story, '04', 'Top Fixes')
        findings = self.results.get('findings', [])

        story.append(Paragraph(
            "The table ranks the top 10 highest-impact remediations by severity and effort. "
            "Prioritise <b>Low Effort / High Severity</b> items first.",
            self.styles['RSBody']))
        story.append(Spacer(1, 3*mm))

        if not findings:
            story.append(Paragraph("No findings to prioritise.", self.styles['RSBody']))
            story.append(PageBreak())
            return

        sev_ord    = {'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3}
        effort_ord = {'Low':0,'Medium':1,'High':2}
        ranked = sorted(findings,
            key=lambda f: (sev_ord.get((f.get('severity') or 'LOW').upper(), 3),
                           effort_ord.get(_effort(f), 1)))[:10]

        rows = [['#','Severity','Issue','Effort','Action']]
        for i, f in enumerate(ranked, 1):
            sev    = (f.get('severity') or 'LOW').upper()
            sc     = SEV_COLORS.get(sev, ZINC_600).hexval()
            effort = _effort(f)
            ef_c   = {'Low':'#16a34a','Medium':'#d97706','High':'#dc2626'}.get(effort,'#52525b')
            rem    = _get_remediation(f)
            action = rem[:110] + ('...' if len(rem) > 110 else '')
            rows.append([
                Paragraph(f"<b>{i}</b>",                                        self.styles['RSBodySm']),
                Paragraph(f"<font color='{sc}'><b>{sev}</b></font>",            self.styles['RSBodySm']),
                Paragraph((f.get('title') or '')[:55],                          self.styles['RSBodySm']),
                Paragraph(f"<font color='{ef_c}'><b>{effort}</b></font>",       self.styles['RSBodySm']),
                Paragraph(action,                                                self.styles['RSBodySm']),
            ])

        t = Table(rows, colWidths=[8*mm, 22*mm, 42*mm, 18*mm, 80*mm])
        t.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
            ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
            ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0),(-1,-1), 8),
            ('TOPPADDING',    (0,0),(-1,-1), 5),
            ('BOTTOMPADDING', (0,0),(-1,-1), 5),
            ('LEFTPADDING',   (0,0),(-1,-1), 5),
            ('GRID',          (0,0),(-1,-1), 0.3, ZINC_200),
            ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
            ('VALIGN',        (0,0),(-1,-1), 'TOP'),
        ]))
        story.append(t)

        # Hardening checklist
        story.append(Spacer(1, 5*mm))
        story.append(Paragraph("General Security Hardening Checklist", self.styles['RSSubH']))
        checklist = [
            ("Patch Management",   "Apply OS and application patches within 30 days; critical patches within 72 hours."),
            ("MFA Everywhere",     "Enable multi-factor authentication on all internet-facing admin interfaces."),
            ("TLS Hardening",      "Enforce TLS 1.2+, disable TLS 1.0/1.1. Test at ssllabs.com."),
            ("Security Headers",   "Deploy HSTS, CSP, X-Frame-Options, X-Content-Type-Options."),
            ("Minimal Exposure",   "Close all unused ports. Restrict admin interfaces to VPN/allowlisted IPs."),
            ("Credential Hygiene", "Remove default credentials. Enforce strong passwords and MFA everywhere."),
            ("Incident Response",  "Ensure a tested IR plan is in place before an incident occurs."),
            ("Continuous Scanning","Schedule monthly automated scans and quarterly penetration tests."),
        ]
        crow = [['Area', 'Action']]
        for area, action in checklist:
            crow.append([Paragraph(f"<b>{area}</b>", self.styles['RSBodySm']),
                         Paragraph(action,            self.styles['RSBodySm'])])
        ct = Table(crow, colWidths=[42*mm, 128*mm])
        ct.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
            ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
            ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0),(-1,-1), 8),
            ('TOPPADDING',    (0,0),(-1,-1), 5),
            ('BOTTOMPADDING', (0,0),(-1,-1), 5),
            ('LEFTPADDING',   (0,0),(-1,-1), 8),
            ('GRID',          (0,0),(-1,-1), 0.3, ZINC_200),
            ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
            ('VALIGN',        (0,0),(-1,-1), 'TOP'),
        ]))
        story.append(ct)
        story.append(PageBreak())

    # ── Section 5: Appendix ───────────────────────────────────────────────────

    def _section_2a_dns_email(self, story):
        """Section 2a: DNS & Email Security (paid tier only)"""
        dns_result = self.results.get('dns_result', {})
        
        if not dns_result or not dns_result.get('findings'):
            return  # Skip this section if no DNS data
        
        self._section_title(story, '2a', 'DNS & Email Security')
        story.append(Spacer(1, 2*mm))
        
        email_sec = dns_result.get('email_security', {})
        dns_sec = dns_result.get('dns_security', {})
        
        # === Email Authentication Status ===
        story.append(Paragraph("<b>Email Authentication</b>", self.styles['RSSubH']))
        
        auth_data = []
        
        # SPF
        spf = email_sec.get('spf', {})
        if spf and spf.get('record'):
            enforcement = spf.get('enforcement', 'unknown').upper()
            if enforcement == 'HARDFAIL':
                status_html = '<font color="#16a34a">✓ HARDFAIL</font>'
            elif enforcement == 'SOFTFAIL':
                status_html = '<font color="#d97706">⚠ SOFTFAIL</font>'
            else:
                status_html = f'<font color="#ea580c">⚠ {enforcement}</font>'
            auth_data.append(['SPF', Paragraph(status_html, self.styles['RSBodySm']), Paragraph(spf['record'], self.styles['RSMono'])])
        else:
            auth_data.append(['SPF', Paragraph('<font color="#dc2626">✗ MISSING</font>', self.styles['RSBodySm']), '—'])
        
        # DMARC
        dmarc = email_sec.get('dmarc', {})
        if dmarc and dmarc.get('policy'):
            policy = dmarc['policy'].upper()
            if policy == 'REJECT':
                status_html = '<font color="#16a34a">✓ REJECT</font>'
            elif policy == 'QUARANTINE':
                status_html = '<font color="#d97706">⚠ QUARANTINE</font>'
            elif policy == 'NONE':
                status_html = '<font color="#ea580c">⚠ NONE</font>'
            else:
                status_html = f'<font color="#ea580c">⚠ {policy}</font>'
            auth_data.append(['DMARC', Paragraph(status_html, self.styles['RSBodySm']), Paragraph(dmarc.get('record', ''), self.styles['RSMono'])])
        else:
            auth_data.append(['DMARC', Paragraph('<font color="#dc2626">✗ MISSING</font>', self.styles['RSBodySm']), '—'])
        
        # DKIM
        dkim_selectors = email_sec.get('dkim_selectors', [])
        if dkim_selectors:
            status_html = f'<font color="#16a34a">✓ {len(dkim_selectors)} selector(s)</font>'
            selectors_text = ', '.join(dkim_selectors)
            auth_data.append(['DKIM', Paragraph(status_html, self.styles['RSBodySm']), Paragraph(selectors_text, self.styles['RSBodySm'])])
        else:
            auth_data.append(['DKIM', Paragraph('<font color="#71717a">? UNKNOWN</font>', self.styles['RSBodySm']), '—'])
        
        # Build table
        auth_table = Table(
            [[Paragraph('<b>Protocol</b>', self.styles['RSBodySm']),
              Paragraph('<b>Status</b>', self.styles['RSBodySm']),
              Paragraph('<b>Record</b>', self.styles['RSBodySm'])]] + auth_data,
            colWidths=[40*mm, 35*mm, 95*mm]
        )
        auth_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), ZINC_100),
            ('GRID', (0,0), (-1,-1), 0.5, ZINC_200),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 8),
        ]))
        story.append(auth_table)
        story.append(Spacer(1, 4*mm))
        
        # === MX Records ===
        mx_records = email_sec.get('mx_records', [])
        if mx_records:
            story.append(Paragraph("<b>Mail Servers (MX Records)</b>", self.styles['RSSubH']))
            
            mx_data = [[Paragraph('<b>Priority</b>', self.styles['RSBodySm']),
                        Paragraph('<b>Hostname</b>', self.styles['RSBodySm'])]]
            
            for mx in mx_records[:5]:  # Limit to 5 MX records
                mx_data.append([
                    Paragraph(str(mx['priority']), self.styles['RSBody']),
                    Paragraph(mx['host'], self.styles['RSMono'])
                ])
            
            mx_table = Table(mx_data, colWidths=[30*mm, 140*mm])
            mx_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), ZINC_100),
                ('GRID', (0,0), (-1,-1), 0.5, ZINC_200),
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('FONTSIZE', (0,0), (-1,-1), 8),
            ]))
            story.append(mx_table)
            story.append(Spacer(1, 4*mm))
        
        # === DNS Security ===
        story.append(Paragraph("<b>DNS Security</b>", self.styles['RSSubH']))
        
        dns_data = []
        
        # DNSSEC
        dnssec = dns_sec.get('dnssec', False)
        dns_data.append([
            'DNSSEC',
            Paragraph('<font color="#16a34a">✓ ENABLED</font>' if dnssec else '<font color="#d97706">⚠ DISABLED</font>', self.styles['RSBodySm'])
        ])
        
        # CAA
        caa_records = dns_sec.get('caa', [])
        if caa_records:
            dns_data.append([
                'CAA Records',
                Paragraph(f'<font color="#16a34a">✓ {len(caa_records)} configured</font>', self.styles['RSBodySm'])
            ])
        else:
            dns_data.append([
                'CAA Records',
                Paragraph('<font color="#d97706">⚠ NONE</font>', self.styles['RSBodySm'])
            ])
        
        # Zone Transfer
        zone_vuln = dns_sec.get('zone_transfer_vulnerable', False)
        if zone_vuln:
            dns_data.append([
                'Zone Transfer (AXFR)',
                Paragraph('<font color="#dc2626">✗ VULNERABLE</font>', self.styles['RSBodySm'])
            ])
        else:
            dns_data.append([
                'Zone Transfer (AXFR)',
                Paragraph('<font color="#16a34a">✓ PROTECTED</font>', self.styles['RSBodySm'])
            ])
        
        dns_table = Table(
            [[Paragraph('<b>Check</b>', self.styles['RSBodySm']),
              Paragraph('<b>Status</b>', self.styles['RSBodySm'])]] + dns_data,
            colWidths=[80*mm, 90*mm]
        )
        dns_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), ZINC_100),
            ('GRID', (0,0), (-1,-1), 0.5, ZINC_200),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 8),
        ]))
        story.append(dns_table)
        story.append(Spacer(1, 4*mm))
        
        # === DNS/Email Findings Summary ===
        dns_findings = [f for f in dns_result.get('findings', []) 
                       if f.get('severity', '').upper() in ('CRITICAL', 'HIGH')]
        
        if dns_findings:
            story.append(Paragraph(
                f"<b>Critical DNS/Email Findings:</b> {len(dns_findings)} issue(s) require immediate attention",
                self.styles['RSBody']
            ))
            story.append(Spacer(1, 2*mm))


    def _section_5_appendix(self, story):
        self._section_title(story, '05', 'Appendix')
        findings = self.results.get('findings', [])
        med_low  = [f for f in findings if (f.get('severity') or '').upper() in ('MEDIUM','LOW')]

        # 5A
        story.append(Paragraph("5A — Medium & Low Severity Findings", self.styles['RSSubH']))
        if med_low:
            story.append(Paragraph(
                f"{len(med_low)} finding(s) at medium/low severity. "
                "Remediate in the next scheduled maintenance window.",
                self.styles['RSBody']))
            story.append(Spacer(1, 2*mm))
            for i, f in enumerate(med_low, 1):
                self._finding_card(story, i, f, show_rem=True)
        else:
            story.append(Paragraph("No medium or low severity findings.", self.styles['RSBody']))

        story.append(Spacer(1, 4*mm))

        # 5B
        story.append(self._hr())
        story.append(Paragraph("5B — Scan Methodology & Tools", self.styles['RSSubH']))
        scan_dets = self.results.get('scan_details', {})
        tools_fnd = scan_dets.get('tools_found', {})
        templates = scan_dets.get('templates_used', [])
        assets    = self.results.get('assets', [])

        story.append(Paragraph(
            "Results are a point-in-time snapshot and should be supplemented with manual testing.",
            self.styles['RSBody']))
        story.append(Spacer(1, 2*mm))

        tool_rows = [['Tool','Purpose','Status']]
        
        # Check if asset discovery was attempted (paid scan) - look for assets key, not just length
        asset_discovery_ran = 'assets' in self.results and self.results.get('plan') in ('starter', 'business', 'compliance')
        
        for name, purpose, ran in [
            ('subfinder', 'Subdomain enumeration (passive DNS)', asset_discovery_ran),
            ('httpx',     'Live host probing, tech detection',   asset_discovery_ran),
            ('nmap',      'Port scanning & service detection',   tools_fnd.get('nmap', False)),
            ('nuclei',    'Template-based vulnerability scan',   tools_fnd.get('nuclei', False)),
        ]:
            tool_rows.append([name, purpose, 'Completed' if ran else 'Not run'])
        tt = Table(tool_rows, colWidths=[30*mm, 95*mm, 45*mm])
        tt.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
            ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
            ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0),(-1,-1), 8),
            ('TOPPADDING',    (0,0),(-1,-1), 5),
            ('BOTTOMPADDING', (0,0),(-1,-1), 5),
            ('LEFTPADDING',   (0,0),(-1,-1), 8),
            ('GRID',          (0,0),(-1,-1), 0.3, ZINC_200),
            ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
        ]))
        story.append(tt)

        if templates:
            story.append(Spacer(1, 3*mm))
            tmpl_desc = {
                'cves':'Known CVE detections','misconfiguration':'Server/app misconfigs',
                'exposures':'Information disclosure','takeovers':'Subdomain takeover risk',
                'default-logins':'Default credential checks','technologies':'Tech fingerprinting',
                'ssl':'SSL/TLS configuration','headers':'Security header checks',
                'files':'Sensitive file exposure','network':'Network-level issues',
                'cloud':'Cloud misconfiguration',
            }
            trows = [['Nuclei Template','Coverage']]
            for t in templates:
                trows.append([t.upper(), tmpl_desc.get(t,'Security assessment')])
            nt = Table(trows, colWidths=[45*mm, 125*mm])
            nt.setStyle(TableStyle([
                ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
                ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
                ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
                ('FONTSIZE',      (0,0),(-1,-1), 8),
                ('TOPPADDING',    (0,0),(-1,-1), 4),
                ('BOTTOMPADDING', (0,0),(-1,-1), 4),
                ('LEFTPADDING',   (0,0),(-1,-1), 8),
                ('GRID',          (0,0),(-1,-1), 0.3, ZINC_200),
                ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
            ]))
            story.append(nt)

        # 5C — Scan log
        logs = self.results.get('logs', [])
        if logs:
            story.append(Spacer(1, 4*mm))
            story.append(self._hr())
            story.append(Paragraph("5C — Scan Log (last 60 entries)", self.styles['RSSubH']))
            story.append(Paragraph("Truncated audit trail.", self.styles['RSBodySm']))
            story.append(Spacer(1, 2*mm))
            lrows = [['Time','Level','Message']]
            for e in logs[-60:]:
                t = e.get('time','')
                l = (e.get('level') or 'info').upper()
                m = (e.get('message') or '')[:120]
                lv_c = {'ERROR':'#dc2626','WARNING':'#d97706','SUCCESS':'#16a34a'}.get(l,'#52525b')
                lrows.append([
                    Paragraph(t, self.styles['RSMono']),
                    Paragraph(f"<font color='{lv_c}'>{l}</font>", self.styles['RSBodySm']),
                    Paragraph(m, self.styles['RSMono']),
                ])
            lt = Table(lrows, colWidths=[18*mm, 20*mm, 132*mm])
            lt.setStyle(TableStyle([
                ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
                ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
                ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
                ('FONTSIZE',      (0,0),(-1,-1), 7),
                ('TOPPADDING',    (0,0),(-1,-1), 2),
                ('BOTTOMPADDING', (0,0),(-1,-1), 2),
                ('LEFTPADDING',   (0,0),(-1,-1), 4),
                ('GRID',          (0,0),(-1,-1), 0.2, ZINC_200),
                ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
                ('VALIGN',        (0,0),(-1,-1), 'TOP'),
            ]))
            story.append(lt)

        # 5D — Disclaimer
        story.append(Spacer(1, 4*mm))
        story.append(self._hr())
        story.append(Paragraph("5D — Disclaimer & Scope", self.styles['RSSubH']))
        story.append(Paragraph(
            "This automated security assessment provides a point-in-time snapshot of potential "
            "vulnerabilities and security issues. RedShield Cyber makes no warranties regarding "
            "completeness or accuracy. Results should be supplemented with manual security testing, "
            "code review, and authenticated scanning. The absence of a finding does not guarantee "
            "the absence of a vulnerability.",
            self.styles['RSBody']))
        story.append(Spacer(1, 3*mm))
        story.append(Paragraph(
            f"(c) {datetime.utcnow().year} RedShield Cyber  |  contact@redshieldcyber.com  |  "
            f"Report generated: {self.results.get('scan_date','N/A')}",
            self.styles['RSRight']))

    # ── Entry point ────────────────────────────────────────────────────────────

    def generate(self) -> bool:
        try:
            os.makedirs(os.path.dirname(self.output_path), exist_ok=True)
            doc = SimpleDocTemplate(
                self.output_path,
                pagesize=A4,
                rightMargin=20*mm, leftMargin=20*mm,
                topMargin=15*mm,   bottomMargin=15*mm,
                title="RedShield Cyber Security Report",
                author="RedShield Cyber",
            )
            story = []
            self._cover_page(story)
            self._section_1_summary(story)
            self._section_2_attack_surface(story)
            self._section_2a_dns_email(story)
            self._section_3_critical_findings(story)
            self._section_4_top_fixes(story)
            self._section_5_appendix(story)
            doc.build(story, onFirstPage=self._on_page, onLaterPages=self._on_page)
            print(f"[OK] PDF generated: {self.output_path}")
            return True
        except Exception as e:
            import traceback
            print(f"[ERR] PDF generation failed: {e}")
            traceback.print_exc()
            return False