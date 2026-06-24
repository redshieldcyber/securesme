"""
RedShield Compliance OS — PCI DSS 4.0 Seed
Source: PCI Security Standards Council — PCI DSS v4.0 (March 2022)

Structure:
  - 12 Requirements (domains)
  - 79 key controls (principal requirements + critical sub-requirements)
  - ISO 27001 ↔ PCI DSS cross-mappings
  - CBN ↔ PCI DSS cross-mappings

Run standalone:
    python frameworks/seed_pci.py
"""

import sqlite3, os
from datetime import datetime

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv('DB_PATH', os.path.join(_BASE_DIR, 'data', 'redshield.db'))


PCI_DOMAINS = [
    ('PCI.1',  'Build and Maintain a Secure Network',
     'Install and maintain network security controls; apply secure configurations to all system components.',
     2.0, 1),
    ('PCI.2',  'Protect Account Data',
     'Protect stored account data; protect cardholder data with strong cryptography during transmission.',
     2.5, 2),
    ('PCI.3',  'Maintain a Vulnerability Management Program',
     'Protect systems against malware; develop and maintain secure systems and applications.',
     2.0, 3),
    ('PCI.4',  'Implement Strong Access Control Measures',
     'Restrict access to system components and cardholder data by business need to know; '
     'identify and authenticate access; restrict physical access.',
     2.5, 4),
    ('PCI.5',  'Regularly Monitor and Test Networks',
     'Log and monitor all access to system components and cardholder data; test security of '
     'systems and networks regularly.',
     2.0, 5),
    ('PCI.6',  'Maintain an Information Security Policy',
     'Support information security with organizational policies and programs.',
     1.5, 6),
    ('PCI.7',  'Network Security Controls (Req 1)',
     'Detailed controls for firewalls, routers, and network segmentation of the CDE.',
     2.0, 7),
    ('PCI.8',  'Configurations and Hardening (Req 2)',
     'Secure configuration and hardening standards for all in-scope system components.',
     1.5, 8),
    ('PCI.9',  'Account Data Protection (Req 3 & 4)',
     'Protecting stored PANs, SAD, and data in transit across open public networks.',
     2.5, 9),
    ('PCI.10', 'Malware and Secure Development (Req 5 & 6)',
     'Anti-malware protection and secure SDLC including vulnerability management.',
     2.0, 10),
    ('PCI.11', 'Access Control (Req 7, 8, 9)',
     'Least privilege access, strong authentication (MFA), and physical access to the CDE.',
     2.5, 11),
    ('PCI.12', 'Logging, Testing, and Policy (Req 10, 11, 12)',
     'Log management, penetration testing, security awareness and incident response policy.',
     2.0, 12),
]


PCI_CONTROLS = [
    # =========================================================================
    # PCI.1 — Build and Maintain a Secure Network
    # =========================================================================
    ('PCI.1', 'PCI.1.1',
     'Network Security Controls (NSCs) are defined and implemented',
     'Network security controls (firewalls, routers, cloud security groups) that control '
     'traffic flowing into and out of the cardholder data environment (CDE) are installed, '
     'configured, and maintained.',
     'Evidence: Firewall/NSC policy, network diagram showing CDE boundary, '
     'firewall rule sets with justification, quarterly review records.',
     2.0, 1),
    ('PCI.1', 'PCI.1.2',
     'Network access between trusted and untrusted networks is controlled',
     'Inbound and outbound traffic is restricted to that which is necessary for the CDE, '
     'and all other traffic is denied.',
     'Evidence: Firewall rules showing default-deny, allowed service justifications, '
     'traffic flow diagrams, DMZ configuration.',
     2.0, 1),
    ('PCI.1', 'PCI.1.3',
     'Network access from wireless networks is restricted',
     'Wireless networks are restricted from the CDE. Any wireless network connected to the CDE '
     'uses industry best practices for security.',
     'Evidence: Wireless network isolation configuration, WPA3/WPA2 Enterprise deployment, '
     'wireless scanning results.',
     1.5, 1),
    ('PCI.1', 'PCI.1.4',
     'Network connections between trusted and untrusted networks are controlled',
     'Controls are implemented to prevent unauthorized or malicious traffic from entering '
     'or leaving the CDE.',
     'Evidence: IDS/IPS configuration, egress filtering rules, threat detection records.',
     1.5, 1),
    ('PCI.1', 'PCI.1.5',
     'Risks to the CDE from computing devices connecting from untrusted networks are mitigated',
     'Security controls are implemented on devices connecting remotely to the CDE from '
     'untrusted networks.',
     'Evidence: Remote access policy, VPN configuration, endpoint compliance checks for '
     'remote devices (MDM), split-tunnelling controls.',
     1.5, 1),

    # =========================================================================
    # PCI.2 — Apply Secure Configurations
    # =========================================================================
    ('PCI.2', 'PCI.2.1',
     'Processes and mechanisms for applying secure configurations are defined',
     'Configuration standards are developed for all system components covering all known '
     'security vulnerabilities and consistent with industry-hardening standards.',
     'Evidence: System hardening standards (CIS Benchmark alignment), configuration '
     'baseline documents, review and update records.',
     1.5, 1),
    ('PCI.2', 'PCI.2.2',
     'Vendor default accounts are managed',
     'Vendor-supplied defaults are always changed before installing a system on the network. '
     'Unnecessary default accounts are removed or disabled.',
     'Evidence: Default account change procedures, system commissioning checklists, '
     'vulnerability scan results showing no default credentials.',
     2.0, 1),
    ('PCI.2', 'PCI.2.3',
     'Wireless environments are configured and managed securely',
     'Wireless access points transmit only encrypted data and use strong authentication.',
     'Evidence: Wireless configuration records, encryption verification, rogue AP scanning results.',
     1.5, 1),

    # =========================================================================
    # PCI.9 — Protect Account Data (Req 3 & 4)
    # =========================================================================
    ('PCI.9', 'PCI.3.1',
     'Account data storage is kept to a minimum',
     'A data retention and disposal policy exists. Stored cardholder data is kept to minimum '
     'required and purged per defined schedule.',
     'Evidence: Data retention policy, cardholder data inventory, purge/deletion records, '
     'automated deletion configuration.',
     2.0, 1),
    ('PCI.9', 'PCI.3.2',
     'Sensitive authentication data (SAD) is not stored after authorisation',
     'SAD (full magnetic stripe, CVV/CVC, PIN) is not retained after the authorisation process, '
     'even if encrypted.',
     'Evidence: Data flow diagrams confirming SAD is not stored, application code review, '
     'database scan results.',
     2.5, 1),
    ('PCI.9', 'PCI.3.3',
     'Primary account numbers (PANs) are secured',
     'PANs are rendered unreadable anywhere they are stored (via strong cryptography, '
     'truncation, tokenisation, or one-way hashing).',
     'Evidence: Tokenisation implementation, database encryption configuration, '
     'PAN masking in all displays and logs.',
     2.5, 1),
    ('PCI.9', 'PCI.3.4',
     'Access to clear-text PANs is restricted',
     'Access to the cryptographic keys used to protect stored account data is restricted '
     'and managed. Key management procedures are defined.',
     'Evidence: Key management policy, HSM/KMS configuration, key custodian records, '
     'split knowledge and dual control evidence.',
     2.5, 1),
    ('PCI.9', 'PCI.4.1',
     'Strong cryptography is used to safeguard PANs during transmission',
     'Strong cryptography is used to safeguard PAN during transmission over open, '
     'public networks.',
     'Evidence: TLS 1.2+ enforcement, SSL Labs scan results, certificate inventory, '
     'no transmission of PANs over non-encrypted channels.',
     2.5, 1),
    ('PCI.9', 'PCI.4.2',
     'PANs are protected with strong cryptography when sent via end-user messaging',
     'PANs are never sent via end-user messaging technologies (email, SMS, chat) unprotected.',
     'Evidence: Policy prohibiting PAN in email/messaging, DLP rules blocking PAN in email, '
     'awareness training records.',
     2.0, 1),

    # =========================================================================
    # PCI.10 — Malware and Secure Development (Req 5 & 6)
    # =========================================================================
    ('PCI.10', 'PCI.5.1',
     'Processes and mechanisms for protecting against malware are defined',
     'An anti-malware solution is deployed on all system components except those not '
     'commonly affected by malware.',
     'Evidence: AV/EDR deployment records, coverage reports, update frequency records, '
     'exception register with justification.',
     2.0, 1),
    ('PCI.10', 'PCI.5.2',
     'Malware attacks are prevented, or their impacts contained',
     'The deployed anti-malware solution detects, removes, and protects against all known '
     'types of malware.',
     'Evidence: EDR detection statistics, malware incident records, scan frequency, '
     'behavioural detection enabled.',
     2.0, 1),
    ('PCI.10', 'PCI.5.3',
     'Anti-phishing mechanisms protect users against phishing attacks',
     'Processes and automated mechanisms protect personnel against phishing attacks.',
     'Evidence: Email gateway anti-phishing configuration, phishing simulation results, '
     'user reporting rate, awareness training records.',
     1.5, 1),
    ('PCI.10', 'PCI.6.1',
     'Processes and mechanisms for protecting systems and networks from vulnerabilities are defined',
     'Security vulnerabilities are identified and managed through a defined process. '
     'All system components are protected from known vulnerabilities.',
     'Evidence: Vulnerability management policy, patching SLA (critical: 1 month), '
     'VM programme document.',
     2.0, 1),
    ('PCI.10', 'PCI.6.2',
     'Bespoke and custom software is developed securely',
     'Bespoke and custom software is developed securely using secure development practices '
     'aligned to industry standards.',
     'Evidence: Secure coding standards, code review records, SAST/DAST results, '
     'developer secure coding training.',
     2.0, 1),
    ('PCI.10', 'PCI.6.3',
     'Security vulnerabilities are identified and addressed',
     'New security vulnerabilities are identified using industry-recognised sources. '
     'Vulnerabilities are ranked per PCI DSS risk ranking (critical/high/medium/low).',
     'Evidence: CVE monitoring subscription, vulnerability register with PCI risk ranks, '
     'patch compliance metrics.',
     2.0, 1),
    ('PCI.10', 'PCI.6.4',
     'Public-facing web applications are protected against attacks',
     'Public-facing web applications are protected against known attacks via automated '
     'technical solution (WAF) or periodic security assessment.',
     'Evidence: WAF deployment and configuration, WAF rule sets, pen test/web app scan '
     'reports for public-facing applications.',
     2.0, 1),
    ('PCI.10', 'PCI.6.5',
     'Changes to all system components are managed securely',
     'Changes to in-scope system components are managed via a formal change management process.',
     'Evidence: Change management policy, CAB records, pre/post-change security testing, '
     'separation of dev/test/production environments.',
     1.5, 1),

    # =========================================================================
    # PCI.11 — Access Control (Req 7, 8, 9)
    # =========================================================================
    ('PCI.11', 'PCI.7.1',
     'Processes and mechanisms for restricting access to system components are defined',
     'Access to system components and cardholder data is limited to only those individuals '
     'whose jobs require such access (need-to-know / least privilege).',
     'Evidence: Access control policy, RBAC matrix, role definitions, '
     'access approval process.',
     2.0, 1),
    ('PCI.11', 'PCI.7.2',
     'Access to system components and data is appropriately defined and assigned',
     'Access is assigned based on job classification and function. Default deny is applied.',
     'Evidence: User access matrix, provisioning workflow, role-based access review records.',
     2.0, 1),
    ('PCI.11', 'PCI.7.3',
     'Access to system components and data is managed via an access control system',
     'All access to system components is managed by an access control system enforcing '
     'least privilege.',
     'Evidence: IAM system configuration, quarterly access reviews, access rights audit logs.',
     2.0, 1),
    ('PCI.11', 'PCI.8.1',
     'Processes and mechanisms for identifying and authenticating users are defined',
     'All users are assigned a unique ID. Group, shared, and generic user IDs are '
     'prohibited for access to in-scope systems.',
     'Evidence: Unique user ID policy, unique ID configuration, prohibition of shared '
     'accounts enforced by technical controls.',
     2.0, 1),
    ('PCI.11', 'PCI.8.2',
     'User identification and related accounts are managed throughout their lifecycle',
     'All user accounts and related authentication credentials are managed during their '
     'full lifecycle.',
     'Evidence: Joiner-mover-leaver process, account provisioning/deprovisioning records, '
     'inactive account review.',
     2.0, 1),
    ('PCI.11', 'PCI.8.3',
     'User authentication for non-consumer users and administrators is managed',
     'Strong authentication is used for non-consumer users and administrators. '
     'MFA is required for all access into the CDE.',
     'Evidence: MFA implementation (CDE access), authentication policy, MFA coverage reports.',
     2.5, 1),
    ('PCI.11', 'PCI.8.4',
     'MFA is implemented to secure access into the CDE',
     'Multi-factor authentication is implemented for all access into the CDE. '
     'MFA is required for all remote network access.',
     'Evidence: MFA configuration for CDE access, remote access MFA logs, '
     'Conditional Access / Zero Trust policies.',
     2.5, 1),
    ('PCI.11', 'PCI.8.5',
     'MFA systems are configured to prevent misuse',
     'MFA systems are implemented as follows: MFA cannot be bypassed by any users; '
     'MFA is not susceptible to replay attacks.',
     'Evidence: MFA anti-bypass configuration, phishing-resistant MFA (FIDO2 preferred), '
     'MFA policy documentation.',
     2.0, 1),
    ('PCI.11', 'PCI.9.1',
     'Processes and mechanisms for restricting physical access to cardholder data are defined',
     'Controls exist to restrict and monitor physical access to the CDE.',
     'Evidence: Physical access policy, CDE access controls (badge/biometric), '
     'CCTV coverage of CDE, visitor log.',
     1.5, 1),
    ('PCI.11', 'PCI.9.2',
     'Physical access controls manage entry to the CDE',
     'Mechanisms exist to distinguish between onsite personnel and visitors in the CDE.',
     'Evidence: Badge system for employees vs visitor badges, escort procedures, '
     'access log review records.',
     1.5, 1),
    ('PCI.11', 'PCI.9.3',
     'Physical access for personnel and visitors is authorised and managed',
     'Appropriate physical security controls exist to prevent unauthorised access to the CDE.',
     'Evidence: Authorised personnel list, access revocation on termination, '
     'physical access review records.',
     1.5, 1),
    ('PCI.11', 'PCI.9.4',
     'Media with cardholder data is secured',
     'All media containing cardholder data is physically secured.',
     'Evidence: Media storage policy, locked storage for physical media, '
     'media inventory, secure disposal records.',
     1.5, 1),
    ('PCI.11', 'PCI.9.5',
     'Point-of-interaction devices are protected from tampering',
     'POI devices that capture payment card data are protected from tampering and '
     'substitution.',
     'Evidence: POI device inventory, anti-tampering inspection records, '
     'staff training on skimmer detection.',
     1.5, 0),

    # =========================================================================
    # PCI.12 — Logging, Testing, and Policy (Req 10, 11, 12)
    # =========================================================================
    ('PCI.12', 'PCI.10.1',
     'Logging and monitoring of all access to system components is implemented',
     'All access to network resources and cardholder data is logged and monitored.',
     'Evidence: Log management policy, SIEM log sources covering all CDE systems, '
     '12-month log retention, tamper-evident logging.',
     2.0, 1),
    ('PCI.12', 'PCI.10.2',
     'Audit logs capture all individual access to cardholder data',
     'Audit logs capture specified event types for all in-scope system components.',
     'Evidence: Log configuration showing required event types, sample audit logs, '
     'cardholder data access logging configuration.',
     2.0, 1),
    ('PCI.12', 'PCI.10.3',
     'Audit logs are protected from destruction and unauthorised modifications',
     'Audit log files are promptly backed up to a centralised log server that is '
     'difficult to modify.',
     'Evidence: Centralised logging (SIEM), log integrity controls, '
     'log access restriction records.',
     2.0, 1),
    ('PCI.12', 'PCI.10.4',
     'Audit logs are reviewed to identify anomalies',
     'Logs of all system components are reviewed to identify anomalies or suspicious activity.',
     'Evidence: Daily log review procedures or automated alerting, SOC daily review records, '
     'anomaly investigation evidence.',
     2.0, 1),
    ('PCI.12', 'PCI.10.5',
     'Audit log history is retained for at least 12 months',
     'Audit log history is retained for at least 12 months, with at least the most '
     'recent 3 months available for immediate analysis.',
     'Evidence: Log retention policy (12 months minimum), log archiving configuration, '
     'log retrieval test records.',
     1.5, 1),
    ('PCI.12', 'PCI.10.6',
     'Time-synchronisation mechanisms are in place',
     'System clocks and time are synchronised using NTP. Time data is protected.',
     'Evidence: NTP configuration on all CDE systems, NTP server list, '
     'time synchronisation monitoring.',
     1.0, 0),
    ('PCI.12', 'PCI.10.7',
     'Failures of security controls are detected, reported, and responded to',
     'Failures of critical security controls are detected, alerted, and addressed promptly.',
     'Evidence: Security control failure alerting configuration, incident tickets from '
     'control failures, response time records.',
     2.0, 1),
    ('PCI.12', 'PCI.11.1',
     'Processes and mechanisms for testing security of systems are defined',
     'Processes exist to test the security of systems and networks regularly.',
     'Evidence: Security testing programme, testing schedule, scope definition.',
     1.5, 1),
    ('PCI.12', 'PCI.11.2',
     'Wireless access points are identified and monitored',
     'Authorized and unauthorized wireless access points are managed. '
     'Quarterly wireless scans detect rogue access points.',
     'Evidence: Quarterly wireless scan reports, rogue AP detection alerts, '
     'approved wireless AP list.',
     1.5, 1),
    ('PCI.12', 'PCI.11.3',
     'External and internal vulnerabilities are regularly identified, prioritised, and addressed',
     'Internal and external vulnerability scans are performed at least quarterly and '
     'after significant changes.',
     'Evidence: Quarterly scan reports (ASV scan for external), scan schedules, '
     'remediation tracking, post-change scan records.',
     2.0, 1),
    ('PCI.12', 'PCI.11.4',
     'External and internal penetration testing is regularly performed',
     'Penetration testing is performed at least annually and after any significant '
     'infrastructure or application upgrade or modification.',
     'Evidence: Annual pen test reports, network and application layer testing, '
     'remediation evidence, segmentation pen test records.',
     2.0, 1),
    ('PCI.12', 'PCI.11.5',
     'Network intrusions and unexpected file changes are detected and responded to',
     'Intrusion-detection and/or intrusion-prevention techniques are used to detect '
     'and/or prevent intrusions into the network.',
     'Evidence: IDS/IPS deployment and configuration, alert rules, '
     'file-integrity monitoring (FIM) configuration.',
     2.0, 1),
    ('PCI.12', 'PCI.12.1',
     'An information security policy is established, published, maintained, and disseminated',
     'An overall information security policy is established, published, maintained, '
     'and disseminated to all relevant personnel and applicable vendors/business partners.',
     'Evidence: IS policy signed by management, annual review history, '
     'distribution records, staff acknowledgements.',
     1.5, 1),
    ('PCI.12', 'PCI.12.2',
     'Acceptable use policies are implemented',
     'Acceptable use policies for end-user technologies are developed and implemented.',
     'Evidence: AUP document, staff acknowledgement records, AUP coverage in '
     'security awareness training.',
     1.0, 0),
    ('PCI.12', 'PCI.12.3',
     'Risk management practices are implemented',
     'Risks to cardholder data are formally assessed at least once per year.',
     'Evidence: Annual risk assessment report, risk register, risk treatment decisions.',
     2.0, 1),
    ('PCI.12', 'PCI.12.4',
     'PCI DSS compliance is managed',
     'Executive management has established responsibility for the protection of cardholder '
     'data and a PCI DSS compliance programme.',
     'Evidence: Executive ownership of PCI DSS programme, PCI DSS charter, '
     'QSA engagement records, SAQ or ROC.',
     2.0, 1),
    ('PCI.12', 'PCI.12.5',
     'PCI DSS scope is documented and validated',
     'The PCI DSS scope is documented and confirmed at least once every 12 months and '
     'upon significant changes.',
     'Evidence: Annual scope documentation, scope validation records, '
     'data flow diagrams confirming CDE boundaries.',
     2.0, 1),
    ('PCI.12', 'PCI.12.6',
     'Security awareness programme is implemented',
     'A formal security awareness programme makes all personnel aware of cardholder data '
     'security policy and procedures.',
     'Evidence: Annual security awareness training records, completion rates, '
     'PCI-specific training content.',
     1.5, 1),
    ('PCI.12', 'PCI.12.7',
     'Personnel are screened prior to hire',
     'Background checks on potential personnel prior to hire to minimise risks of '
     'attacks from internal sources.',
     'Evidence: Pre-employment screening policy, screening records for CDE-access roles.',
     1.0, 0),
    ('PCI.12', 'PCI.12.8',
     'Risk to information assets associated with third-party service provider relationships is managed',
     'A list of all TSPs with which account data is shared or that affect the security '
     'of cardholder data is maintained.',
     'Evidence: TPSP register, TPSP compliance status (AOC/SAQ), contract security clauses, '
     'annual TPSP assessment.',
     2.0, 1),
    ('PCI.12', 'PCI.12.9',
     'Third-party service providers support their customers PCI DSS compliance',
     'TSPs acknowledge in writing they are responsible for the security of account data '
     'they possess, store, process, or transmit on behalf of the customer.',
     'Evidence: TPSP responsibility matrix, TPSP written acknowledgements, '
     'AOC (Attestation of Compliance) from each TPSP.',
     2.0, 1),
    ('PCI.12', 'PCI.12.10',
     'Suspected and confirmed security incidents that could impact the CDE are responded to',
     'An incident response plan exists and is ready to be activated in the event of a '
     'system breach.',
     'Evidence: PCI-specific IRP, annual IRP test, incident response contact list, '
     'post-incident review records.',
     2.0, 1),
]


# PCI DSS ↔ ISO 27001 Mappings
PCI_ISO_MAPPINGS = [
    ('PCI.1.1',  'A.8.20',  1.0, 'equivalent',  'NSC/firewall requirement = ISO networks security.'),
    ('PCI.1.1',  'A.8.22',  0.9, 'partial',      'CDE segmentation aligns with ISO network segregation.'),
    ('PCI.1.2',  'A.8.22',  1.0, 'equivalent',   'CDE/untrusted network boundary = ISO segregation of networks.'),
    ('PCI.2.1',  'A.8.9',   1.0, 'equivalent',   'Hardening standards = ISO configuration management.'),
    ('PCI.2.2',  'A.8.9',   0.9, 'partial',       'Default account removal is part of ISO configuration management.'),
    ('PCI.3.1',  'A.5.33',  0.9, 'equivalent',   'Cardholder data retention = ISO protection of records.'),
    ('PCI.3.3',  'A.8.24',  1.0, 'equivalent',   'PAN encryption = ISO cryptography.'),
    ('PCI.3.4',  'A.8.24',  1.0, 'equivalent',   'Key management = ISO use of cryptography.'),
    ('PCI.4.1',  'A.8.24',  1.0, 'equivalent',   'TLS for data in transit = ISO cryptography requirement.'),
    ('PCI.5.1',  'A.8.7',   1.0, 'equivalent',   'Anti-malware = ISO protection against malware.'),
    ('PCI.6.1',  'A.8.8',   1.0, 'equivalent',   'Vulnerability management = ISO technical vulnerability management.'),
    ('PCI.6.2',  'A.8.25',  1.0, 'equivalent',   'Secure SDLC = ISO secure development lifecycle.'),
    ('PCI.6.2',  'A.8.28',  0.9, 'partial',       'Secure coding is part of ISO A.8.28 requirement.'),
    ('PCI.6.4',  'A.8.29',  0.9, 'equivalent',   'Web app protection = ISO security testing in development.'),
    ('PCI.7.1',  'A.5.15',  1.0, 'equivalent',   'Need-to-know access control = ISO access control.'),
    ('PCI.7.2',  'A.5.18',  1.0, 'equivalent',   'Access assignment = ISO access rights management.'),
    ('PCI.8.1',  'A.5.16',  1.0, 'equivalent',   'Unique user IDs = ISO identity management.'),
    ('PCI.8.3',  'A.8.5',   1.0, 'equivalent',   'MFA for CDE access = ISO secure authentication.'),
    ('PCI.8.4',  'A.8.5',   1.0, 'equivalent',   'MFA requirement = ISO secure authentication.'),
    ('PCI.8.4',  'A.5.17',  0.9, 'partial',       'MFA is an authentication information control per ISO A.5.17.'),
    ('PCI.9.1',  'A.7.1',   1.0, 'equivalent',   'Physical CDE access = ISO physical security perimeters.'),
    ('PCI.9.2',  'A.7.2',   1.0, 'equivalent',   'Entry controls to CDE = ISO physical entry controls.'),
    ('PCI.10.1', 'A.8.15',  1.0, 'equivalent',   'Logging = ISO logging control.'),
    ('PCI.10.2', 'A.8.15',  0.9, 'partial',       'Audit log event types = ISO logging detail requirement.'),
    ('PCI.10.4', 'A.8.16',  1.0, 'equivalent',   'Log review = ISO monitoring activities.'),
    ('PCI.11.3', 'A.8.8',   0.9, 'equivalent',   'Quarterly scans = ISO vulnerability management programme.'),
    ('PCI.11.4', 'A.5.35',  0.9, 'equivalent',   'Annual pen test = ISO independent review of IS.'),
    ('PCI.11.5', 'A.8.16',  0.9, 'partial',       'IDS/IPS = part of ISO monitoring activities.'),
    ('PCI.12.1', 'A.5.1',   1.0, 'equivalent',   'IS policy = ISO policies for information security.'),
    ('PCI.12.3', 'Cl.6.1.2',1.0, 'equivalent',   'Annual risk assessment = ISO IS risk assessment.'),
    ('PCI.12.6', 'A.6.3',   1.0, 'equivalent',   'Security awareness training = ISO awareness training.'),
    ('PCI.12.7', 'A.6.1',   1.0, 'equivalent',   'Pre-hire screening = ISO screening.'),
    ('PCI.12.8', 'A.5.19',  1.0, 'equivalent',   'TPSP management = ISO IS in supplier relationships.'),
    ('PCI.12.9', 'A.5.20',  1.0, 'equivalent',   'TPSP acknowledgement = ISO IS within supplier agreements.'),
    ('PCI.12.10','A.5.24',  1.0, 'equivalent',   'PCI IRP = ISO IS incident management planning.'),
    ('PCI.6.5',  'A.8.32',  1.0, 'equivalent',   'CDE change management = ISO change management.'),
    ('PCI.6.5',  'A.8.31',  0.9, 'partial',       'CDE env separation = ISO separation of development/test/production.'),
    ('PCI.10.6', 'A.8.17',  1.0, 'equivalent',   'NTP synchronisation = ISO clock synchronisation.'),
]

# PCI DSS ↔ CBN Mappings
PCI_CBN_MAPPINGS = [
    ('PCI.8.3',  '3.2.ii',  1.0, 'equivalent',  'PCI MFA = CBN MFA for privileged/remote access.'),
    ('PCI.7.1',  '3.2.i',   1.0, 'equivalent',  'PCI RBAC = CBN access control policy.'),
    ('PCI.7.2',  '3.2.iv',  0.9, 'equivalent',  'PCI access assignment = CBN quarterly access reviews.'),
    ('PCI.1.2',  '3.1.i',   1.0, 'equivalent',  'PCI CDE segmentation = CBN network segmentation.'),
    ('PCI.6.1',  '2.4.i',   1.0, 'equivalent',  'PCI vulnerability management = CBN VM programme.'),
    ('PCI.10.1', '3.3.ii',  0.9, 'partial',      'PCI logging = CBN SIEM implementation.'),
    ('PCI.10.4', '3.3.i',   0.9, 'partial',      'PCI log review = CBN SOC monitoring requirement.'),
    ('PCI.12.10','3.4.i',   1.0, 'equivalent',  'PCI IRP = CBN Incident Response Plan.'),
    ('PCI.5.1',  '3.3.i',   0.8, 'partial',      'PCI anti-malware = CBN SOC malware monitoring.'),
    ('PCI.12.1', '1.1.vii', 0.9, 'equivalent',  'PCI IS policy = CBN policy framework.'),
    ('PCI.12.3', '1.2.i',   1.0, 'equivalent',  'PCI risk assessment = CBN cyber risk framework.'),
    ('PCI.12.6', '1.1.v',   1.0, 'equivalent',  'PCI awareness training = CBN annual awareness training.'),
    ('PCI.12.8', '2.3.i',   1.0, 'equivalent',  'PCI TPSP management = CBN third-party risk policy.'),
    ('PCI.3.3',  '3.6.ii',  1.0, 'equivalent',  'PCI PAN encryption = CBN encryption at rest/transit.'),
    ('PCI.4.1',  '3.6.ii',  1.0, 'equivalent',  'PCI TLS = CBN encryption in transit requirement.'),
]


def seed_pci(conn, cur, ts):
    pci_row = cur.execute("SELECT id FROM frameworks WHERE code='PCI_DSS'").fetchone()
    if not pci_row:
        print('[ERROR] PCI_DSS framework row not found.')
        return
    pci_id = pci_row['id']

    # Domains
    cur.execute("SELECT COUNT(*) FROM framework_domains WHERE framework_id=?", (pci_id,))
    if cur.fetchone()[0] == 0:
        for code, title, desc, weight, sort_order in PCI_DOMAINS:
            cur.execute(
                """INSERT OR IGNORE INTO framework_domains
                   (framework_id, code, title, description, weight, sort_order)
                   VALUES (?,?,?,?,?,?)""",
                (pci_id, code, title, desc, weight, sort_order)
            )
        conn.commit()
        print(f'[OK] Seeded {len(PCI_DOMAINS)} PCI DSS 4.0 domains (Requirements)')

    # Controls
    cur.execute("SELECT COUNT(*) FROM framework_controls WHERE framework_id=?", (pci_id,))
    if cur.fetchone()[0] == 0:
        seeded = 0
        for dom_code, ref_code, title, desc, guidance, weight, critical in PCI_CONTROLS:
            dom = cur.execute(
                "SELECT id FROM framework_domains WHERE framework_id=? AND code=?",
                (pci_id, dom_code)
            ).fetchone()
            if dom:
                cur.execute(
                    """INSERT OR IGNORE INTO framework_controls
                       (domain_id, framework_id, ref_code, title, description,
                        guidance, weight, is_critical, evidence_types, industry_tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (dom['id'], pci_id, ref_code, title, desc, guidance, weight,
                     critical, '["policy","scan_report","screenshot","certificate"]',
                     '["fintech","banking","retail","ecommerce"]')
                )
                seeded += 1
        conn.commit()
        crit = len([c for c in PCI_CONTROLS if c[6]])
        print(f'[OK] Seeded {seeded} PCI DSS 4.0 controls ({crit} critical)')

    # PCI ↔ ISO mappings
    iso_row = cur.execute("SELECT id FROM frameworks WHERE code='ISO27001'").fetchone()
    if iso_row:
        iso_id = iso_row['id']
        mapped = 0
        for pci_ref, iso_ref, conf, mtype, notes in PCI_ISO_MAPPINGS:
            pci_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (pci_id, pci_ref)
            ).fetchone()
            iso_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (iso_id, iso_ref)
            ).fetchone()
            if pci_ctrl and iso_ctrl:
                for a, b in [(pci_ctrl['id'], iso_ctrl['id']),
                             (iso_ctrl['id'], pci_ctrl['id'])]:
                    cur.execute(
                        """INSERT OR IGNORE INTO control_mappings
                           (control_id_a, control_id_b, confidence, mapping_type, notes, created_at)
                           VALUES (?,?,?,?,?,?)""",
                        (a, b, conf, mtype, notes, ts)
                    )
                mapped += 1
        conn.commit()
        print(f'[OK] Seeded {mapped} PCI↔ISO mappings ({mapped*2} bidirectional)')

    # PCI ↔ CBN mappings
    cbn_row = cur.execute("SELECT id FROM frameworks WHERE code='CBN'").fetchone()
    if cbn_row:
        cbn_id = cbn_row['id']
        mapped = 0
        for pci_ref, cbn_ref, conf, mtype, notes in PCI_CBN_MAPPINGS:
            pci_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (pci_id, pci_ref)
            ).fetchone()
            cbn_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (cbn_id, cbn_ref)
            ).fetchone()
            if pci_ctrl and cbn_ctrl:
                for a, b in [(pci_ctrl['id'], cbn_ctrl['id']),
                             (cbn_ctrl['id'], pci_ctrl['id'])]:
                    cur.execute(
                        """INSERT OR IGNORE INTO control_mappings
                           (control_id_a, control_id_b, confidence, mapping_type, notes, created_at)
                           VALUES (?,?,?,?,?,?)""",
                        (a, b, conf, mtype, notes, ts)
                    )
                mapped += 1
        conn.commit()
        print(f'[OK] Seeded {mapped} PCI↔CBN mappings ({mapped*2} bidirectional)')


def seed(db_path: str = DB_PATH):
    if not os.path.exists(db_path):
        print(f'[ERROR] Database not found: {db_path}'); return
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    ts  = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    seed_pci(conn, cur, ts)
    conn.close()
    print(f'[DONE] PCI DSS 4.0: {len(PCI_CONTROLS)} controls, '
          f'{len(PCI_ISO_MAPPINGS)} ISO + {len(PCI_CBN_MAPPINGS)} CBN mappings')


if __name__ == '__main__':
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else DB_PATH
    seed(path)
