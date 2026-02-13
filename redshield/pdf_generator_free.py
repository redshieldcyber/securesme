#!/usr/bin/env python3
"""
RedShield Cyber — Free Tier Report Generator
Covers nmap + nuclei results only. Clean, simple layout.
Upgrade prompt included to drive conversion.
"""

import os
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable, KeepTogether
)

# ── Palette ────────────────────────────────────────────────────────────────────
RED      = colors.HexColor('#dc2626')
ZINC_900 = colors.HexColor('#18181b')
ZINC_800 = colors.HexColor('#27272a')
ZINC_600 = colors.HexColor('#52525b')
ZINC_200 = colors.HexColor('#e4e4e7')
ZINC_100 = colors.HexColor('#f4f4f5')
WHITE    = colors.white

SEV_COLORS = {
    'CRITICAL': colors.HexColor('#dc2626'),
    'HIGH':     colors.HexColor('#ea580c'),
    'MEDIUM':   colors.HexColor('#d97706'),
    'LOW':      colors.HexColor('#16a34a'),
}
SEV_BG = {
    'CRITICAL': colors.HexColor('#fef2f2'),
    'HIGH':     colors.HexColor('#fff7ed'),
    'MEDIUM':   colors.HexColor('#fffbeb'),
    'LOW':      colors.HexColor('#f0fdf4'),
}


class FreeReportGenerator:

    def __init__(self, scan_results: dict, output_path: str):
        self.r           = scan_results
        self.output_path = output_path
        self.styles      = getSampleStyleSheet()
        self._add_styles()

    def _add_styles(self):
        S = self.styles
        defs = [
            ('SH',  dict(fontSize=13, textColor=RED,      fontName='Helvetica-Bold', spaceBefore=10, spaceAfter=6)),
            ('SH2', dict(fontSize=10, textColor=ZINC_800, fontName='Helvetica-Bold', spaceBefore=6,  spaceAfter=3)),
            ('B',   dict(fontSize=9,  textColor=ZINC_800, fontName='Helvetica',      leading=14, spaceAfter=3)),
            ('Sm',  dict(fontSize=8,  textColor=ZINC_600, fontName='Helvetica',      leading=12, spaceAfter=2)),
            ('R',   dict(fontSize=7,  textColor=ZINC_600, fontName='Helvetica',      alignment=TA_RIGHT)),
        ]
        for name, kw in defs:
            if name not in S:
                S.add(ParagraphStyle(name=name, parent=S['Normal'], **kw))

    def _hr(self):
        return HRFlowable(width='100%', thickness=0.5, color=ZINC_200, spaceAfter=4, spaceBefore=2)

    def _risk_label(self, score):
        if score >= 75: return 'CRITICAL'
        if score >= 45: return 'HIGH'
        if score >= 15: return 'MEDIUM'
        return 'LOW'

    def _on_page(self, canvas, doc):
        canvas.saveState()
        canvas.setFont('Helvetica', 7)
        canvas.setFillColor(ZINC_600)
        w, h = A4
        canvas.drawString(20*mm, 10*mm, "RedShield Cyber — Free Scan Report")
        canvas.drawRightString(w - 20*mm, 10*mm, f"Page {doc.page}")
        canvas.restoreState()

    # ── Cover ──────────────────────────────────────────────────────────────────

    def _cover(self, story):
        risk_score = self.r.get('risk_score', 0)
        risk_level = self._risk_label(risk_score)
        sev_c      = SEV_COLORS.get(risk_level, ZINC_600)
        sev_bg     = SEV_BG.get(risk_level, ZINC_100)

        # Brand bar
        brand = Table([[Paragraph(
            "<font color='#dc2626'><b>RedShield</b></font><font color='white'>Cyber</font>",
            ParagraphStyle('Br', fontName='Helvetica-Bold', fontSize=22,
                           textColor=WHITE, alignment=TA_CENTER)
        )]], colWidths=[170*mm])
        brand.setStyle(TableStyle([
            ('BACKGROUND', (0,0),(-1,-1), ZINC_900),
            ('TOPPADDING', (0,0),(-1,-1), 22),
            ('BOTTOMPADDING', (0,0),(-1,-1), 10),
        ]))
        story.append(brand)
        story.append(Spacer(1, 6*mm))

        story.append(Paragraph("Security Scan Report — Free Tier",
            ParagraphStyle('CT', fontName='Helvetica-Bold', fontSize=17,
                           textColor=ZINC_800, alignment=TA_CENTER, spaceAfter=3)))
        story.append(Paragraph("Port Scan + Vulnerability Detection",
            ParagraphStyle('CS', fontName='Helvetica', fontSize=10,
                           textColor=ZINC_600, alignment=TA_CENTER, spaceAfter=16)))

        # Risk badge
        badge = Table([[
            Paragraph(f"<b>{risk_level}</b>",
                      ParagraphStyle('BL', fontName='Helvetica-Bold', fontSize=18,
                                     textColor=sev_c, alignment=TA_CENTER)),
            Paragraph(f"<b>{risk_score}</b>/100",
                      ParagraphStyle('BS', fontName='Helvetica-Bold', fontSize=20,
                                     textColor=ZINC_800, alignment=TA_CENTER)),
        ]], colWidths=[85*mm, 85*mm])
        badge.setStyle(TableStyle([
            ('BOX', (0,0),(0,0), 2, sev_c),
            ('BOX', (1,0),(1,0), 2, ZINC_600),
            ('BACKGROUND', (0,0),(0,0), sev_bg),
            ('BACKGROUND', (1,0),(1,0), ZINC_100),
            ('TOPPADDING', (0,0),(-1,-1), 12),
            ('BOTTOMPADDING', (0,0),(-1,-1), 12),
        ]))
        story.append(badge)
        story.append(Spacer(1, 6*mm))

        meta = [
            ['Target',    self.r.get('target','N/A')],
            ['Scan Date', self.r.get('scan_date','N/A')],
            ['Findings',  str(len(self.r.get('findings',[])))],
            ['Scan Tier', 'Free (port scan + basic vulnerability detection)'],
        ]
        mt = Table(meta, colWidths=[40*mm, 130*mm])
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
        story.append(Spacer(1, 6*mm))

        # Upgrade teaser
        self._upgrade_banner(story, cover=True)
        story.append(PageBreak())

    # ── Upgrade banner ─────────────────────────────────────────────────────────

    def _upgrade_banner(self, story, cover=False):
        msg = (
            "<b>Unlock your full attack surface with RedShield Pro:</b>  "
            "Subdomain enumeration (subfinder)  |  Live host probing (httpx)  |  "
            "SSL/TLS certificate analysis  |  OWASP Top 10 detection  |  "
            "Full 5-section executive report.  "
            "<b>Upgrade at redshieldcyber.com/billing</b>"
        )
        tbl = Table([[Paragraph(msg,
            ParagraphStyle('UB', fontName='Helvetica', fontSize=8 if not cover else 9,
                           textColor=WHITE, leading=13)
        )]], colWidths=[170*mm])
        tbl.setStyle(TableStyle([
            ('BACKGROUND',    (0,0),(-1,-1), colors.HexColor('#7f1d1d')),
            ('TOPPADDING',    (0,0),(-1,-1), 10),
            ('BOTTOMPADDING', (0,0),(-1,-1), 10),
            ('LEFTPADDING',   (0,0),(-1,-1), 14),
            ('RIGHTPADDING',  (0,0),(-1,-1), 14),
        ]))
        story.append(tbl)
        story.append(Spacer(1, 3*mm))

    # ── Summary ────────────────────────────────────────────────────────────────

    def _summary(self, story):
        story.append(HRFlowable(width='100%', thickness=1.5, color=RED, spaceAfter=4))
        story.append(Paragraph("Scan Summary", self.styles['SH']))

        findings   = self.r.get('findings', [])
        risk_score = self.r.get('risk_score', 0)
        risk_level = self._risk_label(risk_score)
        scan_dets  = self.r.get('scan_details', {})

        sev_counts = {'CRITICAL':0,'HIGH':0,'MEDIUM':0,'LOW':0}
        for f in findings:
            s = (f.get('severity') or 'LOW').upper()
            if s in sev_counts: sev_counts[s] += 1

        sev_c = SEV_COLORS.get(risk_level, ZINC_600).hexval()
        story.append(Paragraph(
            f"Scan of <b>{self.r.get('target','N/A')}</b> identified <b>{len(findings)}</b> "
            f"finding(s) with an overall risk score of "
            f"<font color='{sev_c}'><b>{risk_score}/100 ({risk_level})</b></font>.",
            self.styles['B']
        ))
        story.append(Spacer(1, 3*mm))

        metrics = [
            ['Metric', 'Value'],
            ['Target',             self.r.get('target','N/A')],
            ['Scan Date',          self.r.get('scan_date','N/A')],
            ['Risk Score',         f"{risk_score}/100  ({risk_level})"],
            ['Total Findings',     str(len(findings))],
            ['Critical / High',    f"{sev_counts['CRITICAL']} / {sev_counts['HIGH']}"],
            ['Medium / Low',       f"{sev_counts['MEDIUM']} / {sev_counts['LOW']}"],
            ['Port Scan',          'Completed' if scan_dets.get('nmap_completed')   else 'Not run'],
            ['Vulnerability Scan', 'Completed' if scan_dets.get('nuclei_completed') else 'Not run'],
        ]
        mt = Table(metrics, colWidths=[60*mm, 110*mm])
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
        story.append(Spacer(1, 3*mm))

        # Severity bar
        total = max(sum(sev_counts.values()), 1)
        sev_rows = [['Severity','Count','Distribution']]
        for sev in ['CRITICAL','HIGH','MEDIUM','LOW']:
            cnt   = sev_counts[sev]
            bar_w = int((cnt/total)*36)
            sev_rows.append([sev, str(cnt), '|'*max(bar_w, 1 if cnt else 0)])
        st = Table(sev_rows, colWidths=[32*mm, 18*mm, 120*mm])
        sts = TableStyle([
            ('BACKGROUND', (0,0),(-1,0), ZINC_800),
            ('TEXTCOLOR',  (0,0),(-1,0), WHITE),
            ('FONTNAME',   (0,0),(-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',   (0,0),(-1,-1), 9),
            ('TOPPADDING', (0,0),(-1,-1), 5),
            ('BOTTOMPADDING',(0,0),(-1,-1), 5),
            ('LEFTPADDING',(0,0),(-1,-1), 10),
            ('GRID',       (0,0),(-1,-1), 0.5, ZINC_200),
        ])
        for i, sev in enumerate(['CRITICAL','HIGH','MEDIUM','LOW'], 1):
            c = SEV_COLORS.get(sev, ZINC_600)
            sts.add('TEXTCOLOR', (0,i),(0,i), c)
            sts.add('FONTNAME',  (0,i),(0,i), 'Helvetica-Bold')
            sts.add('TEXTCOLOR', (2,i),(2,i), c)
        st.setStyle(sts)
        story.append(st)

    # ── Findings ───────────────────────────────────────────────────────────────

    def _findings(self, story):
        findings = self.r.get('findings', [])
        story.append(Spacer(1, 5*mm))
        story.append(self._hr())
        story.append(Paragraph(f"Findings ({len(findings)})", self.styles['SH']))

        if not findings:
            story.append(Paragraph("No vulnerabilities detected.", self.styles['B']))
            return

        sev_order = {'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3}
        sorted_f  = sorted(findings, key=lambda f: sev_order.get((f.get('severity') or 'LOW').upper(), 3))

        for i, f in enumerate(sorted_f, 1):
            sev    = (f.get('severity') or 'LOW').upper()
            sev_c  = SEV_COLORS.get(sev, ZINC_600)
            sev_bg = SEV_BG.get(sev, ZINC_100)
            title  = f.get('title',   'Unnamed Finding') or 'Unnamed Finding'
            desc   = (f.get('description') or 'No description.')[:400]
            cat    = f.get('category', 'General') or 'General'
            loc    = f.get('matched_at', '') or ''

            rows = [
                [Paragraph(f"<b>{i}. {title}</b>",
                    ParagraphStyle('FT', fontName='Helvetica-Bold', fontSize=9,
                                   textColor=ZINC_800, spaceAfter=2)),
                 Paragraph(f"<font color='{sev_c.hexval()}'><b>{sev}</b></font>",
                    ParagraphStyle('FS', fontName='Helvetica-Bold', fontSize=8,
                                   alignment=TA_RIGHT))],
                [Paragraph(f"<b>Category:</b> {cat}", self.styles['Sm']), ''],
                [Paragraph(f"<b>Description:</b> {desc}", self.styles['B']),  ''],
            ]
            if loc and loc != self.r.get('target'):
                rows.append([Paragraph(f"<b>Location:</b> {loc}", self.styles['Sm']), ''])

            card = Table(rows, colWidths=[150*mm, 20*mm])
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

    # ── What's locked behind Pro ───────────────────────────────────────────────

    def _pro_teaser(self, story):
        story.append(Spacer(1, 5*mm))
        story.append(self._hr())
        story.append(Paragraph("Unlock Full Attack Surface Analysis", self.styles['SH']))
        story.append(Paragraph(
            "Your free scan covered port scanning and basic vulnerability detection. "
            "Upgrade to <b>RedShield Pro</b> to get the complete picture:",
            self.styles['B']
        ))
        story.append(Spacer(1, 2*mm))

        features = [
            ['Feature',                       'Free', 'Pro'],
            ['Port scan (nmap)',               '✓',    '✓'],
            ['Vulnerability detection (nuclei)','✓',    '✓'],
            ['Subdomain enumeration (subfinder)','—',   '✓'],
            ['Live host probing (httpx)',       '—',    '✓'],
            ['SSL/TLS certificate analysis',   '—',    '✓'],
            ['OWASP Top 10 detection',         '—',    '✓'],
            ['Full 5-section executive report','—',    '✓'],
            ['Per-finding remediation steps',  '—',    '✓'],
            ['Attack surface map',             '—',    '✓'],
        ]
        ft = Table(features, colWidths=[100*mm, 25*mm, 45*mm])
        fts = TableStyle([
            ('BACKGROUND',    (0,0),(-1,0), ZINC_800),
            ('TEXTCOLOR',     (0,0),(-1,0), WHITE),
            ('FONTNAME',      (0,0),(-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',      (0,0),(-1,-1), 9),
            ('TOPPADDING',    (0,0),(-1,-1), 6),
            ('BOTTOMPADDING', (0,0),(-1,-1), 6),
            ('LEFTPADDING',   (0,0),(-1,-1), 10),
            ('GRID',          (0,0),(-1,-1), 0.5, ZINC_200),
            ('ROWBACKGROUNDS',(0,1),(-1,-1), [WHITE, ZINC_100]),
            ('ALIGN',         (1,0),(-1,-1), 'CENTER'),
        ])
        # Colour the Pro column checkmarks green
        for i in range(1, len(features)):
            if features[i][2] == '✓':
                fts.add('TEXTCOLOR', (2,i),(2,i), colors.HexColor('#16a34a'))
                fts.add('FONTNAME',  (2,i),(2,i), 'Helvetica-Bold')
            if features[i][1] == '—':
                fts.add('TEXTCOLOR', (1,i),(1,i), ZINC_600)
        ft.setStyle(fts)
        story.append(ft)
        story.append(Spacer(1, 4*mm))
        self._upgrade_banner(story)

    # ── Footer ─────────────────────────────────────────────────────────────────

    def _footer(self, story):
        story.append(Spacer(1, 5*mm))
        story.append(self._hr())
        story.append(Paragraph(
            "This free scan provides a basic security overview. "
            "Results are point-in-time only. RedShield Cyber makes no warranties regarding completeness.",
            ParagraphStyle('Disc', fontName='Helvetica-Oblique', fontSize=7,
                           textColor=ZINC_600, spaceAfter=3)
        ))
        story.append(Paragraph(
            f"(c) {datetime.utcnow().year} RedShield Cyber  |  contact@redshieldcyber.com  |  "
            f"Report: {self.r.get('scan_date','N/A')}",
            self.styles['R']
        ))

    # ── Entry point ────────────────────────────────────────────────────────────

    def generate(self) -> bool:
        try:
            os.makedirs(os.path.dirname(self.output_path), exist_ok=True)
            doc = SimpleDocTemplate(
                self.output_path, pagesize=A4,
                rightMargin=20*mm, leftMargin=20*mm,
                topMargin=15*mm,   bottomMargin=15*mm,
            )
            story = []
            self._cover(story)
            self._summary(story)
            self._findings(story)
            self._pro_teaser(story)
            self._footer(story)
            doc.build(story, onFirstPage=self._on_page, onLaterPages=self._on_page)
            print(f"[OK] Free PDF: {self.output_path}")
            return True
        except Exception as e:
            import traceback
            print(f"[ERR] Free PDF failed: {e}")
            traceback.print_exc()
            return False