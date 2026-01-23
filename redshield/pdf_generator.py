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
        
        self.styles.add(ParagraphStyle(
            name='CategoryBadge',
            fontSize=9,
            textColor=colors.white,
            fontName='Helvetica-Bold'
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
    
    def _get_category_color(self, category):
        """Return color based on category"""
        colors_map = {
            'CVE': colors.HexColor('#b91c1c'),
            'Misconfiguration': colors.HexColor('#c2410c'),
            'Information Exposure': colors.HexColor('#ca8a04'),
            'Takeover Risk': colors.HexColor('#dc2626'),
            'Default Credentials': colors.HexColor('#991b1b'),
            'SSL/TLS': colors.HexColor('#ea580c'),
            'Technology Detection': colors.HexColor('#0891b2'),
            'Infrastructure': colors.HexColor('#4338ca')
        }
        return colors_map.get(category, colors.HexColor('#6b7280'))
    
    def _create_header(self, story):
        """Create report header"""
        title = Paragraph("RedShield Cyber", self.styles['CustomTitle'])
        subtitle = Paragraph("Comprehensive Security Assessment Report", self.styles['Heading2'])
        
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
        
        # Get scan details
        scan_details = self.results.get('scan_details', {})
        nmap_completed = scan_details.get('nmap_completed', False)
        nuclei_completed = scan_details.get('nuclei_completed', False)
        templates_used = scan_details.get('templates_used', [])
        
        summary_data = [
            ['Target', target],
            ['Scan Date', scan_date],
            ['Risk Score', f"{risk_score}/100"],
            ['Risk Level', risk_level],
            ['Total Findings', str(findings_count)],
            ['Port Scan', 'Completed ✓' if nmap_completed else 'Skipped'],
            ['Vulnerability Scan', 'Completed ✓' if nuclei_completed else 'Skipped'],
            ['Template Categories', f"{len(templates_used)} categories" if templates_used else 'N/A']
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
        
        # Add severity breakdown if available
        severity_breakdown = scan_details.get('severity_breakdown', {})
        if severity_breakdown and any(severity_breakdown.values()):
            story.append(Paragraph("Severity Breakdown", self.styles['Heading3']))
            
            breakdown_data = [['Severity', 'Count']]
            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                count = severity_breakdown.get(severity, 0)
                if count > 0:
                    breakdown_data.append([severity, str(count)])
            
            if len(breakdown_data) > 1:  # Only create table if there's data
                breakdown_table = Table(breakdown_data, colWidths=[2*inch, 1.5*inch])
                breakdown_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#27272a')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 11),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
                    ('TOPPADDING', (0, 0), (-1, -1), 10),
                    ('GRID', (0, 0), (-1, -1), 1, colors.grey)
                ]))
                story.append(breakdown_table)
                story.append(Spacer(1, 0.3*inch))
    
    def _create_findings_section(self, story):
        """Create detailed findings section"""
        findings = self.results.get('findings', [])
        
        if not findings:
            story.append(Paragraph("Findings", self.styles['SectionHeader']))
            story.append(Paragraph("✓ No vulnerabilities detected. Target appears secure.", self.styles['Normal']))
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
                f"<font color='{color_hex}'>{severity} Severity ({len(severity_findings)} findings)</font>",
                self.styles['Heading3']
            )
            story.append(severity_header)
            story.append(Spacer(1, 0.1*inch))
            
            for idx, finding in enumerate(severity_findings, 1):
                title = finding.get('title', 'Unnamed Issue')
                description = finding.get('description', 'No description provided')
                category = finding.get('category', 'General')
                matched_at = finding.get('matched_at', '')
                tags = finding.get('tags', [])
                
                # Clean up description (remove excessive detail if too long)
                if len(description) > 500:
                    description = description[:500] + "..."
                
                # Build finding content
                finding_content = [
                    [Paragraph(f"<b>{idx}. {title}</b>", self.styles['FindingTitle'])]
                ]
                
                # Add category badge
                category_color = self._get_category_color(category).hexval()
                category_text = Paragraph(
                    f"<font color='white' bgcolor='{category_color}'> {category} </font>",
                    self.styles['Normal']
                )
                finding_content.append([category_text])
                
                # Add description
                finding_content.append([Paragraph(f"<b>Description:</b> {description}", self.styles['Normal'])])
                
                # Add matched location if different from target
                if matched_at and matched_at != self.results.get('target'):
                    finding_content.append([Paragraph(f"<b>Location:</b> {matched_at}", self.styles['Normal'])])
                
                # Add tags if present
                if tags and len(tags) > 0:
                    tags_str = ', '.join(tags[:5])  # Limit to 5 tags
                    if len(tags) > 5:
                        tags_str += f' (+{len(tags)-5} more)'
                    finding_content.append([Paragraph(f"<b>Tags:</b> {tags_str}", self.styles['Normal'])])
                
                finding_table = Table(finding_content, colWidths=[6.5*inch])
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
    
    def _create_scan_methodology(self, story):
        """Create methodology section explaining scan tools and templates"""
        story.append(PageBreak())
        story.append(Paragraph("Scan Methodology", self.styles['SectionHeader']))
        
        scan_details = self.results.get('scan_details', {})
        templates_used = scan_details.get('templates_used', [])
        tools_found = scan_details.get('tools_found', {})
        
        methodology_text = """This comprehensive security assessment utilized industry-standard tools 
        and methodologies to identify vulnerabilities, misconfigurations, and security exposures across 
        your infrastructure."""
        
        story.append(Paragraph(methodology_text, self.styles['Normal']))
        story.append(Spacer(1, 0.15*inch))
        
        # Tools used
        story.append(Paragraph("Tools Utilized:", self.styles['Heading3']))
        
        tools_data = [['Tool', 'Purpose', 'Status']]
        
        if tools_found.get('nmap'):
            tools_data.append(['Nmap', 'Port scanning & service detection', '✓ Available'])
        else:
            tools_data.append(['Nmap', 'Port scanning & service detection', '✗ Not found'])
            
        if tools_found.get('nuclei'):
            tools_data.append(['Nuclei', 'Vulnerability detection', '✓ Available'])
        else:
            tools_data.append(['Nuclei', 'Vulnerability detection', '✗ Not found'])
        
        tools_table = Table(tools_data, colWidths=[1.5*inch, 3*inch, 1.5*inch])
        tools_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#27272a')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
            ('TOPPADDING', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey)
        ]))
        story.append(tools_table)
        story.append(Spacer(1, 0.2*inch))
        
        # Template categories if nuclei was used
        if templates_used:
            story.append(Paragraph("Vulnerability Detection Templates:", self.styles['Heading3']))
            
            template_descriptions = {
                'cves': 'Known Common Vulnerabilities and Exposures',
                'misconfiguration': 'Server and application misconfigurations',
                'exposures': 'Information disclosure vulnerabilities',
                'takeovers': 'Subdomain and service takeover risks',
                'default-logins': 'Default credential detection',
                'technologies': 'Technology stack identification',
                'ssl': 'SSL/TLS configuration issues',
                'headers': 'Security header misconfigurations',
                'files': 'Sensitive file exposures',
                'network': 'Network-level vulnerabilities',
                'cloud': 'Cloud infrastructure misconfigurations'
            }
            
            template_data = [['Category', 'Description']]
            for template in templates_used:
                desc = template_descriptions.get(template, 'Security assessment')
                template_data.append([template.upper(), desc])
            
            template_table = Table(template_data, colWidths=[1.5*inch, 4.5*inch])
            template_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#27272a')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('GRID', (0, 0), (-1, -1), 1, colors.grey)
            ]))
            story.append(template_table)
            story.append(Spacer(1, 0.2*inch))
    
    def _create_recommendations(self, story):
        """Create recommendations section"""
        story.append(PageBreak())
        story.append(Paragraph("Remediation Recommendations", self.styles['SectionHeader']))
        
        risk_score = self.results.get('risk_score', 0)
        
        # Priority recommendations based on risk score
        if risk_score >= 75:
            priority_text = """<font color='#dc2626'><b>⚠ CRITICAL PRIORITY:</b></font> Your infrastructure 
            has critical security issues requiring immediate attention. We recommend engaging a security 
            professional within 24-48 hours."""
            story.append(Paragraph(priority_text, self.styles['Normal']))
            story.append(Spacer(1, 0.15*inch))
        elif risk_score >= 45:
            priority_text = """<font color='#ea580c'><b>⚠ HIGH PRIORITY:</b></font> Several significant 
            security issues were identified. Address these findings within the next week to reduce risk exposure."""
            story.append(Paragraph(priority_text, self.styles['Normal']))
            story.append(Spacer(1, 0.15*inch))
        
        story.append(Paragraph("General Security Best Practices:", self.styles['Heading3']))
        
        recommendations = [
            "1. <b>Immediate Action:</b> Address all CRITICAL and HIGH severity findings within 7 days",
            "2. <b>Patch Management:</b> Implement a regular update schedule for all software, frameworks, and dependencies",
            "3. <b>Access Control:</b> Review and strengthen authentication mechanisms; enable multi-factor authentication (MFA)",
            "4. <b>Configuration Hardening:</b> Apply security hardening guidelines to all servers and services",
            "5. <b>Monitoring:</b> Implement comprehensive logging, monitoring, and alerting for security events",
            "6. <b>Incident Response:</b> Develop and test an incident response plan",
            "7. <b>Security Training:</b> Conduct regular security awareness training for all staff",
            "8. <b>Continuous Assessment:</b> Schedule quarterly vulnerability assessments and penetration tests",
            "9. <b>Backup & Recovery:</b> Ensure regular backups are performed and tested",
            "10. <b>Network Segmentation:</b> Isolate critical systems and implement proper network segmentation"
        ]
        
        for rec in recommendations:
            story.append(Paragraph(rec, self.styles['Normal']))
            story.append(Spacer(1, 0.08*inch))
        
        story.append(Spacer(1, 0.2*inch))
        
        # Category-specific recommendations based on findings
        findings = self.results.get('findings', [])
        categories_found = set(f.get('category', '') for f in findings)
        
        if categories_found:
            story.append(Paragraph("Specific Recommendations by Category:", self.styles['Heading3']))
            
            category_recommendations = {
                'CVE': 'Apply vendor security patches immediately. Subscribe to security advisories for your technology stack.',
                'Misconfiguration': 'Review and harden server/application configurations using CIS benchmarks as a guide.',
                'Information Exposure': 'Implement proper access controls and remove unnecessary information disclosure.',
                'Takeover Risk': 'Audit DNS records and remove unused subdomains. Implement monitoring for orphaned resources.',
                'Default Credentials': 'Change all default passwords immediately. Implement a strong password policy.',
                'SSL/TLS': 'Update SSL/TLS configurations to use modern cipher suites and protocols (TLS 1.2+).',
                'Technology Detection': 'Minimize information leakage about your technology stack in HTTP headers and responses.',
                'Infrastructure': 'Close unnecessary ports and services. Implement network segmentation and firewall rules.'
            }
            
            for category in categories_found:
                if category in category_recommendations:
                    rec_text = f"<b>{category}:</b> {category_recommendations[category]}"
                    story.append(Paragraph(rec_text, self.styles['Normal']))
                    story.append(Spacer(1, 0.08*inch))
    
    def _create_footer_section(self, story):
        """Create footer with disclaimer"""
        story.append(Spacer(1, 0.5*inch))
        story.append(Paragraph("Disclaimer & Scope", self.styles['SectionHeader']))
        
        disclaimer = """This automated security assessment provides a point-in-time snapshot of potential 
        vulnerabilities and security issues. RedShield Cyber makes no warranties regarding the completeness 
        or accuracy of this assessment. This scan should be supplemented with:
        
        • Manual security testing and code review
        • Authenticated scanning where applicable
        • Regular continuous monitoring
        • Professional penetration testing
        • Security architecture review
        
        The findings in this report are based on publicly available security templates and scanning 
        methodologies. Not all vulnerabilities may be detected by automated tools. This assessment does 
        not guarantee the absence of security issues beyond those identified."""
        
        story.append(Paragraph(disclaimer, self.styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        contact_info = """<b>Contact Information:</b><br/>
        For questions about this report or to schedule a comprehensive security assessment, contact 
        RedShield Cyber at contact@redshieldcyber.com"""
        
        story.append(Paragraph(contact_info, self.styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        footer = Paragraph(
            f"© {datetime.now().year} RedShield Cyber. All rights reserved. | Report Generated: {self.results.get('scan_date', 'N/A')}",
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
            self._create_scan_methodology(story)
            self._create_recommendations(story)
            self._create_footer_section(story)
            
            # Build PDF
            doc.build(story)
            
            print(f"[✓] PDF report generated: {self.output_path}")
            return True
            
        except Exception as e:
            print(f"[!] PDF Generation Error: {e}")
            import traceback
            traceback.print_exc()
            return False