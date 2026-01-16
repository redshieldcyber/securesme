#!/usr/bin/env python3
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from datetime import datetime
import os

class VulnerabilityReportGenerator:
    def __init__(self, scan_results, output_path):
        self.results = scan_results
        self.output_path = output_path
        self.styles = getSampleStyleSheet()
        self._create_custom_styles()
    
    def _create_custom_styles(self):
        """Create custom styles for the report"""
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#dc2626'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#dc2626'),
            spaceAfter=12,
            spaceBefore=12,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='FindingTitle',
            fontSize=12,
            textColor=colors.black,
            fontName='Helvetica-Bold',
            spaceAfter=6
        ))
    
    def _get_risk_color(self, severity):
        """Return color based on severity level"""
        colors_map = {
            'CRITICAL': colors.HexColor('#dc2626'),
            'HIGH': colors.HexColor('#ea580c'),
            'MEDIUM': colors.HexColor('#eab308'),
            'LOW': colors.HexColor('#16a34a')
        }
        return colors_map.get(severity, colors.grey)
    
    def _create_header(self, story):
        """Create report header"""
        title = Paragraph("RedShield Cyber", self.styles['CustomTitle'])
        subtitle = Paragraph("Vulnerability Assessment Report", self.styles['Heading2'])
        
        story.append(title)
        story.append(subtitle)
        story.append(Spacer(1, 0.3*inch))
    
    def _create_executive_summary(self, story):
        """Create executive summary section"""
        story.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        
        target = self.results.get('target', 'N/A')
        scan_date = self.results.get('scan_date', 'N/A')
        risk_score = self.results.get('risk_score', 0)
        findings_count = len(self.results.get('findings', []))
        
        # Determine risk level
        if risk_score >= 75:
            risk_level = "CRITICAL"
        elif risk_score >= 45:
            risk_level = "HIGH"
        elif risk_score >= 15:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        summary_data = [
            ['Target', target],
            ['Scan Date', scan_date],
            ['Risk Score', f"{risk_score}/100"],
            ['Risk Level', risk_level],
            ['Total Findings', str(findings_count)]
        ]
        
        summary_table = Table(summary_data, colWidths=[2*inch, 4*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#27272a')),
            ('TEXTCOLOR', (0, 0), (0, -1), colors.white),
            ('BACKGROUND', (1, 0), (1, -1), colors.HexColor('#f4f4f5')),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey)
        ]))
        
        story.append(summary_table)
        story.append(Spacer(1, 0.3*inch))
    
    def _create_findings_section(self, story):
        """Create detailed findings section"""
        findings = self.results.get('findings', [])
        
        if not findings:
            story.append(Paragraph("Findings", self.styles['SectionHeader']))
            story.append(Paragraph("No vulnerabilities detected.", self.styles['Normal']))
            return
        
        story.append(Paragraph(f"Detailed Findings ({len(findings)} issues)", self.styles['SectionHeader']))
        
        # Group findings by severity
        severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        grouped = {sev: [] for sev in severity_order}
        
        for finding in findings:
            sev = finding.get('severity', 'LOW').upper()
            if sev in grouped:
                grouped[sev].append(finding)
        
        # Display findings by severity
        for severity in severity_order:
            severity_findings = grouped[severity]
            if not severity_findings:
                continue
            
            story.append(Spacer(1, 0.2*inch))
            color_hex = self._get_risk_color(severity).hexval()
            severity_header = Paragraph(
                f"<font color='{color_hex}'>{severity} Severity ({len(severity_findings)})</font>",
                self.styles['Heading3']
            )
            story.append(severity_header)
            story.append(Spacer(1, 0.1*inch))
            
            for idx, finding in enumerate(severity_findings, 1):
                title = finding.get('title', 'Unnamed Issue')
                description = finding.get('description', 'No description provided')
                category = finding.get('category', 'General')
                
                # Finding box
                finding_data = [
                    [Paragraph(f"<b>{idx}. {title}</b>", self.styles['FindingTitle'])],
                    [Paragraph(f"<b>Category:</b> {category}", self.styles['Normal'])],
                    [Paragraph(f"<b>Description:</b> {description}", self.styles['Normal'])]
                ]
                
                finding_table = Table(finding_data, colWidths=[6.5*inch])
                finding_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#fafafa')),
                    ('BOX', (0, 0), (-1, -1), 1, colors.grey),
                    ('LEFTPADDING', (0, 0), (-1, -1), 12),
                    ('RIGHTPADDING', (0, 0), (-1, -1), 12),
                    ('TOPPADDING', (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                ]))
                
                story.append(finding_table)
                story.append(Spacer(1, 0.15*inch))
    
    def _create_recommendations(self, story):
        """Create recommendations section"""
        story.append(PageBreak())
        story.append(Paragraph("Recommendations", self.styles['SectionHeader']))
        
        recommendations = [
            "1. Address all CRITICAL and HIGH severity findings immediately",
            "2. Implement a regular vulnerability scanning schedule",
            "3. Keep all software and dependencies up to date",
            "4. Review and strengthen authentication mechanisms",
            "5. Implement proper input validation and output encoding",
            "6. Enable comprehensive logging and monitoring",
            "7. Conduct regular security awareness training for staff",
            "8. Implement a responsible disclosure policy"
        ]
        
        for rec in recommendations:
            story.append(Paragraph(rec, self.styles['Normal']))
            story.append(Spacer(1, 0.1*inch))
    
    def _create_footer_section(self, story):
        """Create footer with disclaimer"""
        story.append(Spacer(1, 0.5*inch))
        story.append(Paragraph("Disclaimer", self.styles['SectionHeader']))
        
        disclaimer = """This report is provided for informational purposes only. RedShield Cyber makes no 
        warranties regarding the accuracy or completeness of this assessment. This scan provides a point-in-time 
        view of potential vulnerabilities and should be supplemented with continuous monitoring and additional 
        security measures."""
        
        story.append(Paragraph(disclaimer, self.styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        footer = Paragraph(
            f"© {datetime.now().year} RedShield Cyber. All rights reserved.",
            self.styles['Normal']
        )
        story.append(footer)
    
    def generate(self):
        """Generate the PDF report"""
        try:
            # Ensure output directory exists
            os.makedirs(os.path.dirname(self.output_path), exist_ok=True)
            
            # Create PDF document
            doc = SimpleDocTemplate(
                self.output_path,
                pagesize=letter,
                rightMargin=72,
                leftMargin=72,
                topMargin=72,
                bottomMargin=18
            )
            
            story = []
            
            # Build report sections
            self._create_header(story)
            self._create_executive_summary(story)
            self._create_findings_section(story)
            self._create_recommendations(story)
            self._create_footer_section(story)
            
            # Build PDF
            doc.build(story)
            
            return True
        except Exception as e:
            print(f"[!] PDF Generation Error: {e}")
            return False
