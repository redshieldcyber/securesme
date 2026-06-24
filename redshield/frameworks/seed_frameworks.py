"""
RedShield Compliance OS — Framework Seed Data
Seeds: CBN Cybersecurity Framework 2024, ISO/IEC 27001:2022
Includes cross-framework control mappings.

Run after schema migration:
    python frameworks/seed_frameworks.py
"""

import sqlite3
import json
from datetime import datetime
import os

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv('DB_PATH', os.path.join(_BASE_DIR, 'data', 'redshield.db'))


# =============================================================================
# FRAMEWORKS
# =============================================================================

FRAMEWORKS = [
    # code, name, version, description, issuer, region, sort_order
    ('CBN',      'CBN Cybersecurity Framework',        '2024',
     'Central Bank of Nigeria Cybersecurity Framework for Banks and Payment Service Providers.',
     'Central Bank of Nigeria', 'NG', 1),

    ('ISO27001', 'ISO/IEC 27001',                      '2022',
     'International standard for information security management systems (ISMS).',
     'ISO/IEC', 'GLOBAL', 2),

    ('NIST_CSF', 'NIST Cybersecurity Framework',       '2.0',
     'NIST framework for improving critical infrastructure cybersecurity.',
     'NIST', 'GLOBAL', 3),

    ('PCI_DSS',  'PCI DSS',                            '4.0',
     'Payment Card Industry Data Security Standard.',
     'PCI SSC', 'GLOBAL', 4),

    ('NDPA',     'Nigeria Data Protection Act',        '2023',
     'Nigeria Data Protection Act 2023 — governs processing of personal data.',
     'NITDA/NDPC', 'NG', 5),

    ('ISO31000', 'ISO 31000 Risk Management',          '2018',
     'International standard for risk management principles and guidelines.',
     'ISO', 'GLOBAL', 6),
]


# =============================================================================
# CBN DOMAINS (sections)
# =============================================================================

CBN_DOMAINS = [
    # (code, title, description, weight, sort_order)
    ('1.0',     'Governance, Risk & Compliance',
     'Board oversight, CISO, ISSC, policies and regulatory compliance.',       2.0,  1),
    ('2.0',     'Risk Management',
     'Cyber risk framework, third-party risk, asset management.',              1.5,  2),
    ('3.0',     'Cyber Resilience',
     'Access control, SOC, incident response, BCP/DR, data protection.',      2.0,  3),
    ('4.0',     'Emerging Technology',
     'Cloud, API, AI/ML, IoT security requirements.',                          1.0,  4),
    ('5.0',     'Metrics & Reporting',
     'KRI/KPI dashboard and monthly security metrics reporting.',              1.0,  5),
    ('6.0',     'Regulatory Compliance',
     'NDPA, Cybercrimes Act, regulatory change management.',                   1.5,  6),
    ('7.0',     'Enforcement & Sanctions',
     'Outstanding CBN sanctions tracking and prior exam findings.',            1.0,  7),
    ('APP_I',   'Appendix I — Required Policies',
     'Mandatory policy documents required by CBN.',                            1.0,  8),
    ('APP_II',  'Appendix II — CTI Programme',
     'Monthly Cyber Threat Intelligence reports to CBN.',                      1.0,  9),
    ('APP_III', 'Appendix III — Penetration Testing',
     'Annual penetration testing requirements.',                               1.0, 10),
    ('APP_IV',  'Appendix IV — BCP/DR Testing',
     'Annual Business Continuity and Disaster Recovery testing.',              1.0, 11),
    ('APP_V',   'Appendix V — Third-Party Risk',
     'Vendor register and risk assessment requirements.',                      1.0, 12),
    ('APP_VI',  'Appendix VI — Cloud Security',
     'Cloud security baseline and asset inventory.',                           1.0, 13),
    ('APP_VII', 'Appendix VII — Incident Reporting',
     'CBN-format incident reporting and 24-hour SLA requirements.',            1.0, 14),
]


# =============================================================================
# CBN CONTROLS
# =============================================================================
# (domain_code, ref_code, title, description, guidance, weight, is_critical)

CBN_CONTROLS = [
    # ── 1.0 Governance ─────────────────────────────────────────────────────
    ('1.0','1.1.i',  'Board-Level Cybersecurity Oversight',
     'The Board must have formal responsibility for cybersecurity risk oversight.',
     'Evidence: Board charter, board cybersecurity committee minutes, approved policy.', 2.0, 1),
    ('1.0','1.1.ii', 'CISO Appointment',
     'A Chief Information Security Officer (CISO) must be formally appointed.',
     'Evidence: CISO appointment letter, job description, organisational chart.', 2.0, 1),
    ('1.0','1.1.iii','Cybersecurity Strategy',
     'A Board-approved cybersecurity strategy aligned to business objectives must exist.',
     'Evidence: Cybersecurity strategy document, board approval minutes.', 1.5, 1),
    ('1.0','1.1.iv', 'Cybersecurity Budget',
     'An approved annual cybersecurity budget must exist.',
     'Evidence: Budget approval document, finance records.', 1.0, 0),
    ('1.0','1.1.v',  'Security Awareness Training',
     'All staff must receive cybersecurity awareness training at least annually.',
     'Evidence: Training records, completion certificates, LMS reports.', 1.5, 1),
    ('1.0','1.1.vi', 'CISO Reporting Line',
     'CISO must report directly to the Board/CEO — not to IT management.',
     'Evidence: Org chart showing CISO reporting line.', 1.5, 1),
    ('1.0','1.1.vii','Cybersecurity Policy Framework',
     'A comprehensive set of cybersecurity policies must exist, reviewed annually.',
     'Evidence: Policy index, review dates, board/management approval.', 1.5, 1),
    ('1.0','1.1.viii','Quarterly Board Cybersecurity Report',
     'CISO must present a cybersecurity report to the Board quarterly.',
     'Evidence: Board meeting minutes with cybersecurity agenda, CISO reports.', 1.5, 1),
    ('1.0','1.2.i',  'Cyber Risk Framework',
     'A formal cyber risk management framework must be adopted and implemented.',
     'Evidence: Risk framework document, risk register, risk appetite statement.', 1.5, 1),
    ('1.0','1.3.i',  'Regulatory Compliance Register',
     'All applicable CBN cybersecurity regulations must be tracked in a compliance register.',
     'Evidence: Compliance register, regulatory mapping document.', 1.0, 0),
    ('1.0','1.4.i',  'CBN Exam Preparedness',
     'The organisation must maintain readiness for CBN cybersecurity examinations.',
     'Evidence: Internal audit reports, pre-exam assessment records.', 1.5, 1),
    ('1.0','1.5.i',  'ISSC Establishment',
     'An Information Security Steering Committee (ISSC) must be formally established.',
     'Evidence: ISSC charter, Terms of Reference, membership list.', 1.5, 1),
    ('1.0','1.5.ii', 'ISSC Quarterly Meetings',
     'The ISSC must meet at least quarterly.',
     'Evidence: Meeting minutes for all four quarters.', 1.5, 1),
    ('1.0','1.5.iii','ISSC Action Tracking',
     'All ISSC action items must be formally tracked to closure.',
     'Evidence: Action tracker with status updates.', 1.0, 0),
    # ── 2.0 Risk Management ────────────────────────────────────────────────
    ('2.0','2.1.i',  'Cyber Risk Register',
     'A cyber risk register must be maintained and reviewed at least quarterly.',
     'Evidence: Risk register with ratings, mitigations, and review dates.', 2.0, 1),
    ('2.0','2.1.ii', 'Risk Appetite Statement',
     'A board-approved cyber risk appetite statement must be in place.',
     'Evidence: Risk appetite document with board approval.', 1.5, 1),
    ('2.0','2.2.i',  'Information Asset Register',
     'All critical information assets must be identified, classified, and registered.',
     'Evidence: Asset register with classification levels.', 1.5, 1),
    ('2.0','2.3.i',  'Third-Party Risk Policy',
     'A formal third-party risk management policy must govern all vendor relationships.',
     'Evidence: TPRM policy, vendor risk assessment template, vendor register.', 1.5, 1),
    ('2.0','2.3.ii', 'Critical Vendor Risk Assessment',
     'All critical vendors must undergo annual cybersecurity risk assessments.',
     'Evidence: Vendor risk assessments with ratings and remediation plans.', 1.5, 1),
    ('2.0','2.4.i',  'Vulnerability Management Programme',
     'A vulnerability management programme covering scanning, patching, and tracking must exist.',
     'Evidence: VM policy, scan reports, patching SLA evidence.', 1.5, 1),
    # ── 3.0 Cyber Resilience ───────────────────────────────────────────────
    ('3.0','3.1.i',  'Network Segmentation',
     'Critical systems must be on isolated network segments with enforced access controls.',
     'Evidence: Network diagram, firewall rules, segmentation test results.', 1.5, 1),
    ('3.0','3.1.ii', 'Firewall & IPS/IDS Policy',
     'Firewall and IPS/IDS systems must be deployed and regularly reviewed.',
     'Evidence: Firewall policy, IPS/IDS config, quarterly rule reviews.', 1.5, 1),
    ('3.0','3.2.i',  'Access Control Policy',
     'A role-based access control (RBAC) policy must govern all system access.',
     'Evidence: Access control policy, RBAC matrix, user provisioning process.', 2.0, 1),
    ('3.0','3.2.ii', 'Multi-Factor Authentication (MFA)',
     'MFA must be enforced for all privileged and remote access.',
     'Evidence: MFA policy, configuration screenshots, audit reports.', 2.0, 1),
    ('3.0','3.2.iii','Privileged Access Management',
     'Privileged accounts must be managed through a PAM solution with session recording.',
     'Evidence: PAM policy, tool configuration, quarterly access review reports.', 1.5, 1),
    ('3.0','3.2.iv', 'Quarterly Access Reviews',
     'User access rights must be reviewed at least quarterly.',
     'Evidence: Access review reports for each quarter with sign-off.', 1.5, 1),
    ('3.0','3.3.i',  'Security Operations Centre (SOC)',
     'A SOC (internal or outsourced) providing 24/7 monitoring must be operational.',
     'Evidence: SOC charter/SLA, monitoring coverage documentation.', 2.0, 1),
    ('3.0','3.3.ii', 'SIEM Implementation',
     'A SIEM system must be implemented and actively monitored.',
     'Evidence: SIEM configuration, log sources inventory, alert rule documentation.', 1.5, 1),
    ('3.0','3.3.iii','Log Retention Policy',
     'Security logs must be retained for a minimum of 12 months (90 days online).',
     'Evidence: Log retention policy, storage configuration evidence.', 1.5, 0),
    ('3.0','3.4.i',  'Incident Response Plan',
     'A formal IRP covering preparation, detection, containment, eradication, recovery must exist.',
     'Evidence: IRP document, last review date, approval.', 2.0, 1),
    ('3.0','3.4.ii', 'Incident Response Drills',
     'IRP must be tested at least annually through tabletop exercises or simulations.',
     'Evidence: Exercise report, date, participants, lessons learned.', 1.5, 1),
    ('3.0','3.4.iii','CBN 24-Hour Incident Notification',
     'Material incidents must be reported to CBN within 24 hours of detection.',
     'Evidence: Incident logs showing detection and CBN notification timestamps.', 2.0, 1),
    ('3.0','3.5.i',  'Business Continuity Plan',
     'A BCP covering cybersecurity scenarios must exist.',
     'Evidence: BCP document, last test date, approval.', 1.5, 1),
    ('3.0','3.5.ii', 'Disaster Recovery Plan',
     'A DR Plan with defined RTO/RPO for critical systems must exist.',
     'Evidence: DR plan, RTO/RPO targets, last DR test report.', 1.5, 1),
    ('3.0','3.5.iii','Annual BCP/DR Testing',
     'BCP and DR plans must be tested at least annually.',
     'Evidence: Test report, date, participants, results, corrective actions.', 1.5, 1),
    ('3.0','3.6.i',  'Data Loss Prevention (DLP)',
     'DLP controls must be implemented to prevent unauthorised data exfiltration.',
     'Evidence: DLP policy, tool configuration, incident reports.', 1.5, 0),
    ('3.0','3.6.ii', 'Encryption Policy',
     'Sensitive data must be encrypted at rest and in transit (AES-256, TLS 1.2+).',
     'Evidence: Encryption policy, configuration evidence, key management procedure.', 1.5, 1),
    ('3.0','3.7.i',  'Change Management Policy',
     'A formal change management process covering security review must exist.',
     'Evidence: Change management policy, CAB approval records.', 1.0, 0),
    ('3.0','3.7.ii', 'Secure Software Development',
     'Secure SDLC practices must be implemented.',
     'Evidence: SSDLC policy, code review records, security testing results.', 1.0, 0),
    # ── 4.0 Emerging Technology ────────────────────────────────────────────
    ('4.0','4.1.i',  'Cloud Security Policy',
     'A cloud security policy governing use of cloud services must exist.',
     'Evidence: Cloud security policy, approved cloud service register.', 1.5, 1),
    ('4.0','4.1.ii', 'Cloud Shared Responsibility Matrix',
     'A shared responsibility matrix with each cloud provider must be documented.',
     'Evidence: Shared responsibility matrix per provider, signed agreements.', 1.0, 0),
    ('4.0','4.2.i',  'API Security Policy',
     'An API security policy covering authentication, authorisation, rate limiting must exist.',
     'Evidence: API security policy, API inventory, security testing results.', 1.5, 1),
    ('4.0','4.2.ii', 'API Inventory & Risk Assessment',
     'All APIs must be inventoried and risk-assessed.',
     'Evidence: API inventory with risk ratings, last review date.', 1.0, 0),
    ('4.0','4.3.i',  'AI/ML Risk Assessment',
     'Any AI/ML systems must undergo a risk assessment.',
     'Evidence: AI/ML risk assessment, governance policy.', 1.0, 0),
    ('4.0','4.4.i',  'IoT Security Policy',
     'If IoT devices are deployed, an IoT security policy must govern them.',
     'Evidence: IoT policy, approved device register, security standards.', 1.0, 0),
    # ── 5.0 Metrics & Reporting ────────────────────────────────────────────
    ('5.0','5.1.i',  'KRI/KPI Dashboard',
     'Key Risk Indicators and KPIs for cybersecurity must be defined and tracked.',
     'Evidence: KRI/KPI framework document, dashboard or reporting artefact.', 1.5, 1),
    ('5.0','5.1.ii', 'Monthly Security Metrics Report',
     'Security metrics must be reported to senior management monthly.',
     'Evidence: Monthly reports for the last 3 months.', 1.0, 0),
    # ── 6.0 Regulatory Compliance ─────────────────────────────────────────
    ('6.0','6.1.i',  'NDPA Compliance Programme',
     'An NDPA compliance programme must be in place.',
     'Evidence: NDPA compliance assessment, DPO appointment, privacy notices.', 1.5, 1),
    ('6.0','6.1.ii', 'Cybercrimes Act Compliance',
     'Policies and controls must address the Cybercrimes (Prohibition, Prevention) Act 2015.',
     'Evidence: Legal review, policy mappings to the Act.', 1.0, 0),
    ('6.0','6.1.iii','Regulatory Change Management',
     'A process to monitor and respond to regulatory changes must exist.',
     'Evidence: Regulatory monitoring log, policy update process.', 1.0, 0),
    # ── 7.0 Enforcement ────────────────────────────────────────────────────
    ('7.0','7.1.i',  'Outstanding CBN Sanctions Tracking',
     'Any outstanding CBN cybersecurity sanctions must be formally tracked.',
     'Evidence: Sanctions register, remediation plan with timelines.', 1.5, 1),
    ('7.0','7.1.ii', 'Prior CBN Exam Findings Remediated',
     'All prior CBN examination findings must be remediated or have approved action plans.',
     'Evidence: Prior exam report, remediation tracker with completion evidence.', 1.5, 1),
    # ── Appendices ─────────────────────────────────────────────────────────
    ('APP_I','APP1.1',  'Information Security Policy', 'Signed by MD/CEO.', '', 1.0, 0),
    ('APP_I','APP1.2',  'Acceptable Use Policy', '', '', 1.0, 0),
    ('APP_I','APP1.3',  'Access Control Policy', '', '', 1.0, 0),
    ('APP_I','APP1.4',  'Incident Response Policy', '', '', 1.0, 0),
    ('APP_I','APP1.5',  'BCP & DR Policy', '', '', 1.0, 0),
    ('APP_I','APP1.6',  'Third-Party Risk Policy', '', '', 1.0, 0),
    ('APP_I','APP1.7',  'Data Classification Policy', '', '', 1.0, 0),
    ('APP_I','APP1.8',  'Cryptography Policy', '', '', 1.0, 0),
    ('APP_I','APP1.9',  'Change Management Policy', '', '', 1.0, 0),
    ('APP_I','APP1.10', 'Vulnerability Management Policy', '', '', 1.0, 0),
    ('APP_II','APP2.1', 'CTI Programme Documentation', 'Formal CTI programme document.', '', 1.0, 0),
    ('APP_II','APP2.2', 'Threat Intelligence Platform / Sources', '', '', 1.0, 0),
    ('APP_II','APP2.3', 'Monthly CTI Report to CBN', 'Due by 5th of each month.', '', 1.5, 1),
    ('APP_III','APP3.1','Pen Test Scope Document', '', '', 1.0, 0),
    ('APP_III','APP3.2','Pen Test Report (Annual)', '', '', 1.5, 1),
    ('APP_III','APP3.3','Remediation Evidence', '', '', 1.5, 1),
    ('APP_IV','APP4.1', 'BCP Document', '', '', 1.0, 0),
    ('APP_IV','APP4.2', 'DR Plan with RTO/RPO', '', '', 1.0, 0),
    ('APP_IV','APP4.3', 'Annual BCP Test Report', '', '', 1.5, 1),
    ('APP_IV','APP4.4', 'Annual DR Test Report', '', '', 1.5, 1),
    ('APP_V','APP5.1',  'Vendor Register', '', '', 1.0, 0),
    ('APP_V','APP5.2',  'Vendor Risk Assessment Template', '', '', 1.0, 0),
    ('APP_V','APP5.3',  'Critical Vendor Reviews (Annual)', '', '', 1.5, 1),
    ('APP_VI','APP6.1', 'Cloud Security Baseline', '', '', 1.0, 0),
    ('APP_VI','APP6.2', 'Cloud Asset Inventory', '', '', 1.0, 0),
    ('APP_VI','APP6.3', 'Cloud Misconfiguration Reviews', '', '', 1.0, 0),
    ('APP_VII','APP7.1','Incident Report Template (CBN format)', '', '', 1.0, 0),
    ('APP_VII','APP7.2','Incident Log (12-month history)', '', '', 1.5, 1),
    ('APP_VII','APP7.3','24-Hour Reporting SLA Compliance Metric', '', '', 1.5, 1),
]


# =============================================================================
# ISO 27001:2022 — Delegated entirely to seed_iso27001.py
# The full standard (93 Annex A controls + all clauses + CBN mappings)
# lives there. The stubs below are kept only so the seed() function below
# can reference the variable names without import errors on legacy runs.
# =============================================================================

ISO27001_DOMAINS = [
    ('A.5',  'Organizational Controls',  'Policies, roles, threat intelligence, asset management, supplier security.', 2.0,  1),
    ('A.6',  'People Controls',          'Screening, terms & conditions, awareness, disciplinary, remote working.', 1.5,  2),
    ('A.7',  'Physical Controls',        'Physical security perimeters, entry controls, equipment security.', 1.0,  3),
    ('A.8',  'Technological Controls',   'Access control, malware, logging, vulnerability management, cryptography.', 2.0,  4),
    ('Cl.4', 'Context of Organisation',  'Understanding the organisation and interested parties.', 1.0,  5),
    ('Cl.5', 'Leadership',               'Leadership commitment, policy, roles and responsibilities.', 1.5,  6),
    ('Cl.6', 'Planning',                 'Risk assessment, risk treatment, information security objectives.', 2.0,  7),
    ('Cl.7', 'Support',                  'Resources, competence, awareness, communication, documentation.', 1.0,  8),
    ('Cl.8', 'Operation',                'Operational planning, risk assessment, risk treatment.', 1.5,  9),
    ('Cl.9', 'Performance Evaluation',   'Monitoring, measurement, internal audit, management review.', 1.5, 10),
    ('Cl.10','Improvement',              'Nonconformity, corrective action, continual improvement.', 1.0, 11),
]


# =============================================================================
# ISO 27001:2022 CONTROLS (Annex A + Clauses — key subset for MVP)
# =============================================================================
# (domain_code, ref_code, title, description, guidance, weight, is_critical)

ISO27001_CONTROLS = [
    # ── A.5 Organizational Controls ────────────────────────────────────────
    ('A.5','A.5.1',  'Policies for information security',
     'Information security policies must be defined, approved, published, and reviewed.',
     'Evidence: IS policy signed by management, review log.', 1.5, 1),
    ('A.5','A.5.2',  'Information security roles and responsibilities',
     'All security roles and responsibilities must be defined and allocated.',
     'Evidence: RACI matrix, job descriptions, org chart.', 1.0, 0),
    ('A.5','A.5.3',  'Segregation of duties',
     'Conflicting duties and areas of responsibility must be segregated.',
     'Evidence: Segregation of duties matrix, access rights review.', 1.0, 0),
    ('A.5','A.5.7',  'Threat intelligence',
     'Threat intelligence about information security threats must be collected and analysed.',
     'Evidence: Threat intelligence programme, reports, sources.', 1.0, 0),
    ('A.5','A.5.14', 'Information transfer',
     'Information transfer rules and procedures must exist for all transfer types.',
     'Evidence: Information transfer policy, NDAs, classification procedures.', 1.0, 0),
    ('A.5','A.5.15', 'Access control',
     'Rules to control physical and logical access to information must be established.',
     'Evidence: Access control policy, RBAC matrix, provisioning process.', 2.0, 1),
    ('A.5','A.5.16', 'Identity management',
     'The full lifecycle of identities must be managed.',
     'Evidence: Identity management procedure, IAM system configuration.', 1.5, 1),
    ('A.5','A.5.17', 'Authentication information',
     'Allocation and management of authentication information must be controlled.',
     'Evidence: Password policy, MFA configuration, secret management.', 1.5, 1),
    ('A.5','A.5.18', 'Access rights',
     'Access rights must be provisioned, reviewed, modified, and removed per policy.',
     'Evidence: Access review reports, joiner-mover-leaver process.', 1.5, 1),
    ('A.5','A.5.19', 'Information security in supplier relationships',
     'Processes and procedures must be defined to manage supplier information security risk.',
     'Evidence: Supplier security policy, contract clauses, assessments.', 1.5, 1),
    ('A.5','A.5.20', 'Addressing security within supplier agreements',
     'Relevant security requirements must be included in supplier agreements.',
     'Evidence: Supplier contracts with security annexes.', 1.0, 0),
    ('A.5','A.5.23', 'Information security for use of cloud services',
     'Processes for acquiring, using, managing, and exiting cloud services must exist.',
     'Evidence: Cloud security policy, cloud provider agreements, exit plans.', 1.5, 1),
    ('A.5','A.5.24', 'Information security incident management planning',
     'Organisation must plan, prepare for, and manage IS incidents.',
     'Evidence: IRP, IRP testing records, lessons-learned reports.', 2.0, 1),
    ('A.5','A.5.25', 'Assessment and decision on information security events',
     'IS events must be assessed and decided if they qualify as incidents.',
     'Evidence: Incident classification criteria, triage procedure.', 1.0, 0),
    ('A.5','A.5.26', 'Response to information security incidents',
     'Incidents must be responded to per documented procedures.',
     'Evidence: Incident tickets, response timeline, closure reports.', 1.5, 1),
    ('A.5','A.5.29', 'Information security during disruption',
     'Security controls must be maintained during disruption.',
     'Evidence: BCP with security requirements, DR plan.', 1.5, 1),
    ('A.5','A.5.30', 'ICT readiness for business continuity',
     'ICT readiness must be planned, implemented, and tested.',
     'Evidence: ITDR plan, RTO/RPO targets, test results.', 1.5, 1),
    ('A.5','A.5.36', 'Compliance with policies',
     'Compliance with the organisation\'s IS policy must be regularly reviewed.',
     'Evidence: Internal audit reports, compliance review records.', 1.0, 0),
    ('A.5','A.5.37', 'Documented operating procedures',
     'Operating procedures for IT processing must be documented.',
     'Evidence: Operations manual, procedure register.', 1.0, 0),
    # ── A.6 People Controls ────────────────────────────────────────────────
    ('A.6','A.6.1',  'Screening',
     'Background verification checks must be carried out on all candidates.',
     'Evidence: Screening policy, screening records.', 1.0, 0),
    ('A.6','A.6.3',  'Information security awareness, education, and training',
     'All personnel must receive appropriate IS awareness and training.',
     'Evidence: Training policy, training records, completion rates.', 1.5, 1),
    ('A.6','A.6.8',  'Information security event reporting',
     'Personnel must be able to report IS events through appropriate channels.',
     'Evidence: Reporting procedure, helpdesk/SIEM ticketing, awareness materials.', 1.0, 0),
    # ── A.7 Physical Controls ──────────────────────────────────────────────
    ('A.7','A.7.1',  'Physical security perimeters',
     'Security perimeters must be defined and used to protect sensitive areas.',
     'Evidence: Physical security policy, CCTV/access control evidence.', 1.0, 0),
    ('A.7','A.7.2',  'Physical entry',
     'Secure areas must be protected by appropriate entry controls.',
     'Evidence: Entry log, access card records, visitor procedures.', 1.0, 0),
    # ── A.8 Technological Controls ─────────────────────────────────────────
    ('A.8','A.8.1',  'User endpoint devices',
     'Information stored on, processed by, or accessible via endpoint devices must be protected.',
     'Evidence: Endpoint security policy, MDM configuration, AV reports.', 1.5, 1),
    ('A.8','A.8.2',  'Privileged access rights',
     'Allocation and use of privileged access rights must be restricted and managed.',
     'Evidence: PAM solution, privileged account inventory, usage logs.', 2.0, 1),
    ('A.8','A.8.3',  'Information access restriction',
     'Access to information and systems must be restricted per the access control policy.',
     'Evidence: Access control matrix, system permission reports.', 1.5, 1),
    ('A.8','A.8.4',  'Access to source code',
     'Access to source code, development tools, and software libraries must be managed.',
     'Evidence: Code repository access controls, developer access review.', 1.0, 0),
    ('A.8','A.8.5',  'Secure authentication',
     'Secure authentication technologies and procedures must be implemented.',
     'Evidence: Authentication policy, MFA configuration, login audit logs.', 2.0, 1),
    ('A.8','A.8.6',  'Capacity management',
     'The use of resources must be monitored and adjusted to meet capacity requirements.',
     'Evidence: Capacity monitoring reports, scaling policies.', 1.0, 0),
    ('A.8','A.8.7',  'Protection against malware',
     'Protection against malware must be implemented and supported by user awareness.',
     'Evidence: AV/EDR policy, tool configuration, scan reports.', 1.5, 1),
    ('A.8','A.8.8',  'Management of technical vulnerabilities',
     'Technical vulnerabilities must be identified, evaluated, and remediated.',
     'Evidence: VM programme, scan reports, patch records, SLA compliance.', 2.0, 1),
    ('A.8','A.8.9',  'Configuration management',
     'Configurations of hardware, software, services, and networks must be managed.',
     'Evidence: Configuration baselines, hardening standards, CMDB.', 1.5, 1),
    ('A.8','A.8.10', 'Information deletion',
     'Information stored in IS systems must be deleted when no longer required.',
     'Evidence: Data retention policy, deletion records, certificate of destruction.', 1.0, 0),
    ('A.8','A.8.11', 'Data masking',
     'Data masking must be used in accordance with the organisation\'s topic-specific policy.',
     'Evidence: Data masking policy, masking configuration in non-prod environments.', 1.0, 0),
    ('A.8','A.8.12', 'Data leakage prevention',
     'Data leakage prevention measures must be applied to systems processing sensitive data.',
     'Evidence: DLP policy, DLP tool configuration, alert reports.', 1.5, 1),
    ('A.8','A.8.15', 'Logging',
     'Logs that record activities, exceptions, faults, and events must be produced, stored, and protected.',
     'Evidence: Logging policy, SIEM log sources, retention configuration.', 1.5, 1),
    ('A.8','A.8.16', 'Monitoring activities',
     'Networks, systems, and applications must be monitored for anomalous behaviour.',
     'Evidence: SOC procedures, monitoring dashboard, alert escalation process.', 1.5, 1),
    ('A.8','A.8.20', 'Networks security',
     'Networks and network devices must be secured, managed, and controlled.',
     'Evidence: Network security policy, firewall rules, network diagram.', 1.5, 1),
    ('A.8','A.8.21', 'Security of network services',
     'Security mechanisms, service levels, and management requirements for network services must be identified.',
     'Evidence: Network service agreements, security requirements documentation.', 1.0, 0),
    ('A.8','A.8.22', 'Segregation of networks',
     'Groups of information services, users, and systems must be segregated in networks.',
     'Evidence: Network segmentation diagram, VLAN configuration.', 1.5, 1),
    ('A.8','A.8.24', 'Use of cryptography',
     'Rules for the effective use of cryptography must be defined and implemented.',
     'Evidence: Cryptography policy, key management procedure, encryption configuration.', 1.5, 1),
    ('A.8','A.8.25', 'Secure development lifecycle',
     'Rules for the secure development of software and systems must be established.',
     'Evidence: SDLC policy, code review process, security testing records.', 1.5, 1),
    ('A.8','A.8.28', 'Secure coding',
     'Secure coding principles must be applied to software development.',
     'Evidence: Secure coding standards, SAST/DAST reports, training records.', 1.5, 1),
    # ── Clauses (ISMS management requirements) ────────────────────────────
    ('Cl.4','Cl.4.1', 'Understanding the organisation and its context',
     'The organisation must determine external and internal issues relevant to the ISMS.',
     'Evidence: Context analysis document, SWOT/PESTLE, stakeholder register.', 1.0, 0),
    ('Cl.5','Cl.5.1', 'Leadership and commitment',
     'Top management must demonstrate leadership and commitment to the ISMS.',
     'Evidence: IS policy signed by top management, management review records.', 1.5, 1),
    ('Cl.5','Cl.5.2', 'Policy',
     'Top management must establish an information security policy.',
     'Evidence: IS policy document, distribution evidence.', 1.5, 1),
    ('Cl.6','Cl.6.1', 'Information security risk assessment',
     'A risk assessment process must be defined and applied.',
     'Evidence: Risk assessment methodology, risk register, treatment plan.', 2.0, 1),
    ('Cl.6','Cl.6.2', 'Information security risk treatment',
     'A risk treatment plan must be developed and implemented.',
     'Evidence: Risk treatment plan, control implementation evidence, SOA.', 2.0, 1),
    ('Cl.9','Cl.9.1', 'Monitoring, measurement, analysis, and evaluation',
     'The ISMS performance and effectiveness must be evaluated.',
     'Evidence: Metrics framework, measurement reports, KPI dashboards.', 1.5, 1),
    ('Cl.9','Cl.9.2', 'Internal audit',
     'Internal audits must be conducted at planned intervals.',
     'Evidence: Audit programme, audit reports, corrective action tracker.', 1.5, 1),
    ('Cl.9','Cl.9.3', 'Management review',
     'Top management must review the ISMS at planned intervals.',
     'Evidence: Management review meeting minutes, decisions and actions.', 1.5, 1),
    ('Cl.10','Cl.10.1','Continual improvement',
     'The ISMS must be continually improved.',
     'Evidence: Improvement log, corrective action records, trend analysis.', 1.0, 0),
]


# =============================================================================
# CONTROL MAPPINGS: CBN ↔ ISO 27001
# =============================================================================
# (cbn_ref, iso_ref, confidence, mapping_type, notes)

CBN_ISO_MAPPINGS = [
    # Access Control
    ('3.2.i',   'A.5.15', 1.0, 'equivalent',
     'Both require documented RBAC-based access control policy.'),
    ('3.2.i',   'A.5.18', 0.8, 'partial',
     'CBN 3.2.i covers policy; ISO A.5.18 extends to access rights lifecycle.'),
    ('3.2.ii',  'A.8.5',  1.0, 'equivalent',
     'Both mandate MFA for privileged and remote access.'),
    ('3.2.iii', 'A.8.2',  1.0, 'equivalent',
     'Both require PAM with session recording for privileged accounts.'),
    ('3.2.iv',  'A.5.18', 0.9, 'equivalent',
     'Both require periodic (quarterly) access rights reviews.'),
    # Incident Response
    ('3.4.i',   'A.5.24', 1.0, 'equivalent',
     'Both require a documented Incident Response Plan.'),
    ('3.4.i',   'A.5.26', 0.9, 'partial',
     'CBN 3.4.i covers planning; ISO A.5.26 covers the response procedure.'),
    ('3.4.ii',  'A.5.24', 0.8, 'partial',
     'ISO A.5.24 includes testing; CBN 3.4.ii is the explicit drill requirement.'),
    ('3.4.iii', 'A.5.26', 0.7, 'related',
     'Both cover incident response, but CBN 3.4.iii is specifically 24h CBN notification.'),
    # BCP/DR
    ('3.5.i',   'A.5.29', 0.9, 'equivalent',
     'Both require BCP with security controls maintained during disruption.'),
    ('3.5.ii',  'A.5.30', 1.0, 'equivalent',
     'Both require DR plan with RTO/RPO for critical systems.'),
    ('3.5.iii', 'A.5.30', 0.8, 'partial',
     'ISO A.5.30 includes testing requirement; CBN 3.5.iii makes it explicit.'),
    # Vulnerability Management
    ('2.4.i',   'A.8.8',  1.0, 'equivalent',
     'Both require vulnerability management programme with scanning and patching.'),
    # Logging / Monitoring
    ('3.3.i',   'A.8.16', 0.9, 'equivalent',
     'CBN requires SOC; ISO requires monitoring — equivalent intent.'),
    ('3.3.ii',  'A.8.15', 0.9, 'equivalent',
     'Both require SIEM or equivalent logging infrastructure.'),
    ('3.3.iii', 'A.8.15', 0.8, 'partial',
     'ISO A.8.15 covers logging protection; CBN 3.3.iii adds 12-month retention.'),
    # Data Protection
    ('3.6.ii',  'A.8.24', 1.0, 'equivalent',
     'Both require encryption of sensitive data at rest and in transit.'),
    ('3.6.i',   'A.8.12', 0.9, 'equivalent',
     'Both require DLP controls for data exfiltration prevention.'),
    # Network
    ('3.1.i',   'A.8.22', 1.0, 'equivalent',
     'Both require network segmentation for critical systems.'),
    ('3.1.ii',  'A.8.20', 0.9, 'equivalent',
     'Both require firewall/IPS policy and periodic review.'),
    # Secure Development
    ('3.7.ii',  'A.8.25', 1.0, 'equivalent',
     'Both require secure SDLC practices.'),
    ('3.7.ii',  'A.8.28', 0.8, 'partial',
     'ISO A.8.28 is the secure coding subset of A.8.25.'),
    # Policies
    ('1.1.vii', 'A.5.1',  0.9, 'equivalent',
     'Both require a comprehensive IS policy framework reviewed annually.'),
    ('APP1.1',  'A.5.1',  1.0, 'equivalent',
     'CBN Appendix I.1 IS Policy = ISO A.5.1 IS Policies.'),
    ('APP1.3',  'A.5.15', 1.0, 'equivalent',
     'CBN Appendix I.3 Access Control Policy = ISO A.5.15 Access Control.'),
    ('APP1.4',  'A.5.24', 1.0, 'equivalent',
     'CBN Appendix I.4 IRP = ISO A.5.24 Incident Management.'),
    ('APP1.5',  'A.5.29', 0.9, 'equivalent',
     'CBN Appendix I.5 BCP/DR Policy = ISO A.5.29 IS during disruption.'),
    ('APP1.6',  'A.5.19', 1.0, 'equivalent',
     'CBN Appendix I.6 TPRM Policy = ISO A.5.19 Supplier security.'),
    ('APP1.8',  'A.8.24', 0.9, 'equivalent',
     'CBN Appendix I.8 Cryptography Policy = ISO A.8.24 Use of cryptography.'),
    # Governance
    ('1.1.ii',  'A.5.2',  0.9, 'equivalent',
     'CISO appointment maps to ISO A.5.2 IS roles and responsibilities.'),
    ('1.1.i',   'Cl.5.1', 0.9, 'equivalent',
     'Board oversight maps to ISO Cl.5.1 Leadership and commitment.'),
    ('1.1.vii', 'Cl.5.2', 0.9, 'equivalent',
     'CBN policy framework maps to ISO Cl.5.2 IS Policy requirement.'),
    # Risk
    ('1.2.i',   'Cl.6.1', 1.0, 'equivalent',
     'Cyber risk framework maps to ISO Cl.6.1 Risk Assessment.'),
    ('2.1.i',   'Cl.6.1', 0.9, 'partial',
     'Cyber risk register is an output of ISO Cl.6.1 Risk Assessment.'),
    ('2.1.ii',  'Cl.6.2', 0.8, 'related',
     'Risk appetite maps to ISO Cl.6.2 Risk Treatment scope.'),
    # Third Party
    ('2.3.i',   'A.5.19', 1.0, 'equivalent',
     'Third-party risk policy = ISO supplier relationship security.'),
    ('2.3.ii',  'A.5.19', 0.9, 'partial',
     'Critical vendor assessment is part of ISO A.5.19 implementation.'),
    ('APP5.1',  'A.5.19', 0.9, 'equivalent',
     'Vendor register supports ISO A.5.19.'),
    # Awareness
    ('1.1.v',   'A.6.3',  1.0, 'equivalent',
     'Both mandate annual security awareness training for all staff.'),
    # Cloud
    ('4.1.i',   'A.5.23', 1.0, 'equivalent',
     'Cloud security policy = ISO A.5.23 IS for cloud services.'),
    # Pen Testing
    ('APP3.2',  'Cl.9.2', 0.7, 'related',
     'Pen test is a form of security audit aligned with ISO internal audit requirements.'),
    # Audit / Compliance
    ('1.1.viii','Cl.9.3', 0.8, 'related',
     'CBN board reports map to ISO management review requirements.'),
    ('1.4.i',   'Cl.9.2', 0.9, 'equivalent',
     'CBN exam preparedness maps to ISO internal audit programme.'),
    ('5.1.i',   'Cl.9.1', 0.9, 'equivalent',
     'KRI/KPI dashboard maps to ISO monitoring, measurement and evaluation.'),
]


# =============================================================================
# SEED FUNCTION
# =============================================================================

def seed(db_path: str = DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    ts = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')

    # ── Frameworks ────────────────────────────────────────────────────────
    for code, name, version, desc, issuer, region, sort_order in FRAMEWORKS:
        cur.execute(
            """INSERT OR IGNORE INTO frameworks
               (code, name, version, description, issuer, region, is_active, sort_order)
               VALUES (?,?,?,?,?,?,1,?)""",
            (code, name, version, desc, issuer, region, sort_order)
        )
    conn.commit()
    print(f'[OK] Seeded {len(FRAMEWORKS)} frameworks')

    # ── CBN Domains ──────────────────────────────────────────────────────
    cbn_id = cur.execute("SELECT id FROM frameworks WHERE code='CBN'").fetchone()['id']
    cur.execute("SELECT COUNT(*) FROM framework_domains WHERE framework_id=?", (cbn_id,))
    if cur.fetchone()[0] == 0:
        for code, title, desc, weight, sort_order in CBN_DOMAINS:
            cur.execute(
                """INSERT OR IGNORE INTO framework_domains
                   (framework_id, code, title, description, weight, sort_order)
                   VALUES (?,?,?,?,?,?)""",
                (cbn_id, code, title, desc, weight, sort_order)
            )
        conn.commit()
        print(f'[OK] Seeded {len(CBN_DOMAINS)} CBN domains')

    # ── CBN Controls ─────────────────────────────────────────────────────
    cur.execute("SELECT COUNT(*) FROM framework_controls WHERE framework_id=?", (cbn_id,))
    if cur.fetchone()[0] == 0:
        for dom_code, ref_code, title, desc, guidance, weight, critical in CBN_CONTROLS:
            dom = cur.execute(
                "SELECT id FROM framework_domains WHERE framework_id=? AND code=?",
                (cbn_id, dom_code)
            ).fetchone()
            if dom:
                cur.execute(
                    """INSERT OR IGNORE INTO framework_controls
                       (domain_id, framework_id, ref_code, title, description,
                        guidance, weight, is_critical, evidence_types, industry_tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (dom['id'], cbn_id, ref_code, title, desc, guidance, weight,
                     critical, '["policy","screenshot","report"]', '["banking","fintech","all"]')
                )
        conn.commit()
        print(f'[OK] Seeded {len(CBN_CONTROLS)} CBN controls')

    # ── ISO 27001:2022 — Full standard via dedicated seed module ──────────
    # Delegates to seed_iso27001.py which contains all 93 Annex A controls,
    # all management system clauses, and all CBN↔ISO bidirectional mappings.
    try:
        import sys, os
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from frameworks.seed_iso27001 import seed_iso27001
        seed_iso27001(conn, cur, ts)
    except Exception as e:
        print(f'[ERROR] ISO 27001 seeding failed: {e}')
        import traceback; traceback.print_exc()

    # ── NIST CSF 2.0 ─────────────────────────────────────────────────────
    try:
        from frameworks.seed_nist import seed_nist
        seed_nist(conn, cur, ts)
    except Exception as e:
        print(f'[ERROR] NIST CSF seeding failed: {e}')

    # ── NDPA 2023 ─────────────────────────────────────────────────────────
    try:
        from frameworks.seed_ndpa import seed_ndpa
        seed_ndpa(conn, cur, ts)
    except Exception as e:
        print(f'[ERROR] NDPA seeding failed: {e}')

    # ── PCI DSS 4.0 ───────────────────────────────────────────────────────
    try:
        from frameworks.seed_pci import seed_pci
        seed_pci(conn, cur, ts)
    except Exception as e:
        print(f'[ERROR] PCI DSS seeding failed: {e}')

    # ── ISO 31000:2018 ────────────────────────────────────────────────────
    try:
        from frameworks.seed_iso31000 import seed_iso31000
        seed_iso31000(conn, cur, ts)
    except Exception as e:
        print(f'[ERROR] ISO 31000 seeding failed: {e}')

    conn.close()
    print('[DONE] Framework seeding complete.')


if __name__ == '__main__':
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else DB_PATH
    seed(path)
