"""
RedShield Compliance OS — NIST Cybersecurity Framework 2.0 Seed
Source: NIST CSF 2.0 (February 2024)

Structure:
  - 6 Functions: Govern, Identify, Protect, Detect, Respond, Recover
  - 22 Categories
  - 106 Subcategories (controls)
  - ISO 27001 ↔ NIST cross-mappings

Run standalone:
    python frameworks/seed_nist.py
"""

import sqlite3, os
from datetime import datetime

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv('DB_PATH', os.path.join(_BASE_DIR, 'data', 'redshield.db'))


# =============================================================================
# DOMAINS (NIST CSF 2.0 Functions)
# =============================================================================
# (code, title, description, weight, sort_order)

NIST_DOMAINS = [
    ('GV', 'Govern',
     'Establish and monitor cybersecurity risk management strategy, expectations, and policy.',
     2.0, 1),
    ('ID', 'Identify',
     'Understand the cybersecurity risk to systems, people, assets, data, and capabilities.',
     2.0, 2),
    ('PR', 'Protect',
     'Safeguards to manage cybersecurity risks and ensure critical services delivery.',
     2.0, 3),
    ('DE', 'Detect',
     'Find and analyse cybersecurity attacks and compromises.',
     2.0, 4),
    ('RS', 'Respond',
     'Take action regarding a detected cybersecurity incident.',
     2.0, 5),
    ('RC', 'Recover',
     'Restore assets and operations affected by a cybersecurity incident.',
     1.5, 6),
]


# =============================================================================
# CONTROLS (NIST CSF 2.0 Categories + key Subcategories)
# (domain_code, ref_code, title, description, guidance, weight, is_critical)
# =============================================================================

NIST_CONTROLS = [
    # =========================================================================
    # GV — GOVERN
    # =========================================================================
    ('GV', 'GV.OC-01',
     'Organisational Context — Mission and objectives',
     'The organisational mission is understood and informs cybersecurity risk management.',
     'Evidence: Mission statement, strategic plan, cybersecurity strategy aligned to business objectives.',
     1.5, 0),
    ('GV', 'GV.OC-02',
     'Organisational Context — Dependencies',
     'Internal and external stakeholders are understood and their cybersecurity dependencies managed.',
     'Evidence: Stakeholder register, dependency mapping, supply chain analysis.',
     1.0, 0),
    ('GV', 'GV.OC-03',
     'Organisational Context — Legal requirements',
     'Legal, regulatory, and contractual cybersecurity requirements are understood and managed.',
     'Evidence: Legal/regulatory register, compliance calendar, contractual security requirements.',
     1.5, 1),
    ('GV', 'GV.OC-04',
     'Organisational Context — Critical objectives',
     'Critical objectives, capabilities, and services are understood and prioritised.',
     'Evidence: Business impact assessment, critical service register, BCP.',
     1.0, 0),
    ('GV', 'GV.OC-05',
     'Organisational Context — Outcomes',
     'Outcomes, capabilities, and services that the organisation depends on are understood.',
     'Evidence: Service catalogue, dependency register, third-party risk assessment.',
     1.0, 0),
    ('GV', 'GV.RM-01',
     'Risk Management Strategy — Established and communicated',
     'Risk management objectives are established and agreed by organisational stakeholders.',
     'Evidence: Risk management policy, risk appetite statement, board-approved risk strategy.',
     2.0, 1),
    ('GV', 'GV.RM-02',
     'Risk Management Strategy — Risk appetite',
     'Risk appetite and risk tolerance statements are established, communicated, and maintained.',
     'Evidence: Risk appetite statement, risk tolerance thresholds, board approval.',
     2.0, 1),
    ('GV', 'GV.RM-03',
     'Risk Management Strategy — Senior leadership support',
     'Cybersecurity risk management activities and outcomes are included in enterprise risk management.',
     'Evidence: ERM framework, board cybersecurity agenda, CISO reporting line.',
     1.5, 1),
    ('GV', 'GV.RM-04',
     'Risk Management Strategy — Tradeoffs',
     'Strategic direction describes appropriate risk response options.',
     'Evidence: Risk treatment decision records, accept/mitigate/transfer/avoid register.',
     1.0, 0),
    ('GV', 'GV.RM-05',
     'Risk Management Strategy — Priorities',
     'Lines of business and functions understand their risks via the risk management framework.',
     'Evidence: Business unit risk registers, risk communication records.',
     1.0, 0),
    ('GV', 'GV.RM-06',
     'Risk Management Strategy — Supply chain risk',
     'A standardised method for calculating, documenting, and prioritising cybersecurity supply chain risks is established.',
     'Evidence: Supply chain risk methodology, vendor risk register, criticality tiers.',
     1.5, 1),
    ('GV', 'GV.RM-07',
     'Risk Management Strategy — Risk integration',
     'Strategic opportunities and cybersecurity risks are identified and recorded.',
     'Evidence: Risk register integration with strategic planning, opportunity register.',
     1.0, 0),
    ('GV', 'GV.RR-01',
     'Roles, Responsibilities, Authorities — Established',
     'Organisational leadership is responsible and accountable for cybersecurity risk and fosters a culture that is risk-aware, ethical, and continuously improving.',
     'Evidence: CISO appointment, cybersecurity RACI, board accountability records.',
     2.0, 1),
    ('GV', 'GV.RR-02',
     'Roles, Responsibilities, Authorities — Assigned',
     'Roles, responsibilities, and authorities are established for cybersecurity risk management.',
     'Evidence: Cybersecurity org chart, role definitions, responsibility assignment matrix.',
     1.5, 1),
    ('GV', 'GV.RR-03',
     'Roles, Responsibilities, Authorities — Senior leadership',
     'Adequate resources are allocated commensurate with cybersecurity risk strategy.',
     'Evidence: Cybersecurity budget, headcount records, tool investment approvals.',
     1.5, 1),
    ('GV', 'GV.RR-04',
     'Roles, Responsibilities, Authorities — Communicated',
     'Cybersecurity is included in human resources practices.',
     'Evidence: Security clauses in employment contracts, background check policy.',
     1.0, 0),
    ('GV', 'GV.PO-01',
     'Policy — Established',
     'Policy for managing cybersecurity risks is established, communicated, and enforced.',
     'Evidence: Cybersecurity policy framework, policy library, distribution records.',
     2.0, 1),
    ('GV', 'GV.PO-02',
     'Policy — Updated',
     'Policy is reviewed, updated, communicated, and enforced to reflect changes.',
     'Evidence: Policy review schedule, revision history, change communication records.',
     1.5, 1),
    ('GV', 'GV.OV-01',
     'Oversight — Results reviewed',
     'Cybersecurity risk management strategy outcomes are reviewed.',
     'Evidence: Security metrics dashboard, leadership review records, KRI reports.',
     1.5, 1),
    ('GV', 'GV.OV-02',
     'Oversight — Strategies adjusted',
     'The cybersecurity risk management strategy is reviewed and adjusted.',
     'Evidence: Strategy review minutes, adjustment records, post-incident strategy updates.',
     1.0, 0),
    ('GV', 'GV.OV-03',
     'Oversight — Performance assessed',
     'Organisational cybersecurity risk management performance is assessed and reviewed.',
     'Evidence: Performance review reports, maturity assessments, audit results.',
     1.0, 0),
    ('GV', 'GV.SC-01',
     'Cybersecurity Supply Chain Risk — Established',
     'A cybersecurity supply chain risk management program is established and communicated.',
     'Evidence: Supply chain security policy, vendor assessment programme.',
     1.5, 1),
    ('GV', 'GV.SC-02',
     'Cybersecurity Supply Chain Risk — Identified',
     'Cybersecurity roles and responsibilities are established for suppliers and third parties.',
     'Evidence: Vendor contracts with security clauses, third-party RACI.',
     1.0, 0),
    ('GV', 'GV.SC-03',
     'Cybersecurity Supply Chain Risk — Integrated',
     'Cybersecurity supply chain risk management is integrated into broader cybersecurity and ERM programs.',
     'Evidence: Supply chain risk register in ERM, third-party incidents tracked.',
     1.0, 0),
    ('GV', 'GV.SC-04',
     'Cybersecurity Supply Chain Risk — Supplier criticality',
     'Suppliers are known and prioritised by criticality.',
     'Evidence: Critical vendor register, tiered supplier list, BIA-informed prioritisation.',
     1.5, 1),
    ('GV', 'GV.SC-05',
     'Cybersecurity Supply Chain Risk — Due diligence',
     'Requirements for suppliers are established and reviewed.',
     'Evidence: Vendor security questionnaires, due diligence records, contract review logs.',
     1.0, 0),
    ('GV', 'GV.SC-06',
     'Cybersecurity Supply Chain Risk — Planning',
     'Planning and due diligence are performed to reduce risks before entering supplier relationships.',
     'Evidence: Pre-contract security assessments, risk acceptance records.',
     1.0, 0),
    ('GV', 'GV.SC-07',
     'Cybersecurity Supply Chain Risk — Reviewed',
     'Risks posed by suppliers are understood, recorded, prioritised and addressed.',
     'Evidence: Annual vendor risk reviews, remediation plans, contract renegotiations.',
     1.5, 1),
    ('GV', 'GV.SC-08',
     'Cybersecurity Supply Chain Risk — Incidents addressed',
     'Relevant suppliers and partners are notified of incidents and vulnerabilities.',
     'Evidence: Supplier incident notification procedures, communication records.',
     1.0, 0),
    ('GV', 'GV.SC-09',
     'Cybersecurity Supply Chain Risk — Product/service classification',
     'Supply chain security practices are monitored throughout the vendor lifecycle.',
     'Evidence: Ongoing monitoring programme, periodic reassessment records.',
     1.0, 0),
    ('GV', 'GV.SC-10',
     'Cybersecurity Supply Chain Risk — Decommissioning',
     'Cybersecurity supply chain risk management practices are reviewed and improved.',
     'Evidence: Supply chain risk programme review, lessons learned, programme updates.',
     1.0, 0),

    # =========================================================================
    # ID — IDENTIFY
    # =========================================================================
    ('ID', 'ID.AM-01',
     'Asset Management — Inventories: Hardware',
     'Inventories of hardware managed by the organisation are maintained.',
     'Evidence: CMDB/asset inventory, auto-discovery tool output, hardware register.',
     1.5, 1),
    ('ID', 'ID.AM-02',
     'Asset Management — Inventories: Software',
     'Inventories of software, services, and systems managed by the organisation are maintained.',
     'Evidence: Software asset management (SAM) tool, approved software list, licence register.',
     1.5, 1),
    ('ID', 'ID.AM-03',
     'Asset Management — Data flow representation',
     'Representations of the organisation\'s authorised network communication and internal and external data flows are maintained.',
     'Evidence: Network diagrams, data flow diagrams (DFDs), DPA data maps.',
     1.5, 1),
    ('ID', 'ID.AM-04',
     'Asset Management — External systems inventories',
     'Inventories of services provided by suppliers are maintained.',
     'Evidence: Third-party service register, cloud service inventory, SaaS register.',
     1.0, 0),
    ('ID', 'ID.AM-05',
     'Asset Management — Assets prioritised',
     'Assets are prioritised based on classification, criticality, resources, and impact.',
     'Evidence: Asset criticality ratings, BIA-informed asset tiers, classification scheme.',
     1.5, 1),
    ('ID', 'ID.AM-07',
     'Asset Management — Inventories: Data',
     'Inventories of data and corresponding metadata are maintained.',
     'Evidence: Data register, Record of Processing Activities (RoPA), data classification labels.',
     1.5, 1),
    ('ID', 'ID.AM-08',
     'Asset Management — Systems/software lifecycle',
     'Systems, hardware, software, services, and data are managed throughout their life cycles.',
     'Evidence: Asset lifecycle policy, decommission procedures, end-of-life tracking.',
     1.0, 0),
    ('ID', 'ID.RA-01',
     'Risk Assessment — Vulnerabilities identified',
     'Vulnerabilities in assets are identified, validated, and recorded.',
     'Evidence: Vulnerability scanning reports, CVE tracking, pen test findings.',
     2.0, 1),
    ('ID', 'ID.RA-02',
     'Risk Assessment — Intelligence received',
     'Cyber threat intelligence is received from information-sharing forums and sources.',
     'Evidence: Threat intel feeds, ISAC membership, threat reports.',
     1.5, 1),
    ('ID', 'ID.RA-03',
     'Risk Assessment — Threats identified',
     'Internal and external threats to the organisation are identified and recorded.',
     'Evidence: Threat register, threat modelling outputs, OSINT monitoring.',
     1.5, 1),
    ('ID', 'ID.RA-04',
     'Risk Assessment — Potential impact determined',
     'Potential impacts and likelihoods of threats exploiting vulnerabilities are identified.',
     'Evidence: Risk assessment methodology, impact/likelihood matrices, risk register entries.',
     2.0, 1),
    ('ID', 'ID.RA-05',
     'Risk Assessment — Threats, vulnerabilities, likelihoods, impacts',
     'Threats, vulnerabilities, likelihoods, and impacts are used to understand inherent risk.',
     'Evidence: Risk register with inherent risk scores, risk heat maps.',
     1.5, 1),
    ('ID', 'ID.RA-06',
     'Risk Assessment — Risk responses prioritised',
     'Risk responses are chosen, prioritised, planned, tracked, and communicated.',
     'Evidence: Risk treatment register, prioritised remediation plans, risk owners assigned.',
     2.0, 1),
    ('ID', 'ID.RA-07',
     'Risk Assessment — Changes and exceptions',
     'Changes and exceptions are managed, assessed for risk impact, recorded, and tracked.',
     'Evidence: Change management records, risk reassessment for changes, exception log.',
     1.0, 0),
    ('ID', 'ID.RA-08',
     'Risk Assessment — Vulnerability disclosure',
     'Processes for receiving, analysing, and responding to vulnerability disclosures are established.',
     'Evidence: Vulnerability disclosure policy, responsible disclosure process, CVE response records.',
     1.0, 0),
    ('ID', 'ID.RA-09',
     'Risk Assessment — Acquisitions and changes evaluated',
     'The authenticity and integrity of hardware and software are assessed prior to acquisition and use.',
     'Evidence: Software integrity verification, procurement security review, SBOM analysis.',
     1.0, 0),
    ('ID', 'ID.RA-10',
     'Risk Assessment — Critical suppliers assessed',
     'Critical suppliers are assessed prior to acquisition.',
     'Evidence: Pre-acquisition due diligence, supplier security assessment records.',
     1.5, 1),
    ('ID', 'ID.IM-01',
     'Improvement — Identified through evaluations',
     'Improvements are identified from evaluations.',
     'Evidence: Assessment outputs, gap register, improvement log.',
     1.0, 0),
    ('ID', 'ID.IM-02',
     'Improvement — Identified from tests',
     'Improvements are identified from security tests and exercises.',
     'Evidence: Pen test remediation tracker, tabletop exercise lessons learned.',
     1.0, 0),
    ('ID', 'ID.IM-03',
     'Improvement — Identified from incidents',
     'Improvements are identified from incident analysis.',
     'Evidence: Post-incident review reports, corrective action tracker.',
     1.5, 1),
    ('ID', 'ID.IM-04',
     'Improvement — Industry practices',
     'Industry and government best practices are reflected in cybersecurity practices.',
     'Evidence: Alignment to CIS Controls, ISO 27001, CBN Framework, NIST guidance.',
     1.0, 0),

    # =========================================================================
    # PR — PROTECT
    # =========================================================================
    ('PR', 'PR.AA-01',
     'Identity Management — Identities and credentials managed',
     'Identities and credentials for authorised users, services, and hardware are managed.',
     'Evidence: IAM system, account lifecycle process, service account register.',
     2.0, 1),
    ('PR', 'PR.AA-02',
     'Identity Management — Remote access managed',
     'Identities are proofed and bound to credentials based on the context of interactions.',
     'Evidence: Identity verification process, PKI certificates, MFA enforcement.',
     1.5, 1),
    ('PR', 'PR.AA-03',
     'Identity Management — Authentication',
     'Users, services, and hardware are authenticated.',
     'Evidence: MFA deployment, authentication logs, SSO configuration.',
     2.0, 1),
    ('PR', 'PR.AA-04',
     'Identity Management — Identity assertions',
     'Identity assertions are protected, conveyed, and verified.',
     'Evidence: SAML/OAuth/OIDC configuration, token validation, federation setup.',
     1.0, 0),
    ('PR', 'PR.AA-05',
     'Identity Management — Access permissions',
     'Access permissions, entitlements, and authorisations are defined in a policy, managed, enforced, and reviewed.',
     'Evidence: Access control policy, RBAC matrix, quarterly access reviews.',
     2.0, 1),
    ('PR', 'PR.AA-06',
     'Identity Management — Physical access',
     'Physical access to assets is managed, monitored, and enforced commensurate with risk.',
     'Evidence: Physical access controls, badge reader logs, visitor management.',
     1.0, 0),
    ('PR', 'PR.AT-01',
     'Awareness and Training — General training',
     'Personnel are provided with awareness and training so they possess the knowledge and skills to perform general tasks with cybersecurity risks in mind.',
     'Evidence: Annual security awareness training, completion rates, training records.',
     1.5, 1),
    ('PR', 'PR.AT-02',
     'Awareness and Training — Role-specific training',
     'Individuals in specialised roles are provided with awareness and training so they possess the knowledge and skills to perform relevant tasks with cybersecurity risks in mind.',
     'Evidence: Role-specific training records, technical certification records (CISSP, CEH).',
     1.5, 1),
    ('PR', 'PR.DS-01',
     'Data Security — Data at rest',
     'The confidentiality, integrity, and availability of data-at-rest are protected.',
     'Evidence: Encryption-at-rest policy, database encryption, full-disk encryption.',
     2.0, 1),
    ('PR', 'PR.DS-02',
     'Data Security — Data in transit',
     'The confidentiality, integrity, and availability of data-in-transit are protected.',
     'Evidence: TLS 1.2+ enforcement, VPN policy, secure file transfer procedures.',
     2.0, 1),
    ('PR', 'PR.DS-10',
     'Data Security — Data in use',
     'The confidentiality, integrity, and availability of data-in-use are protected.',
     'Evidence: Application-level encryption, memory protection controls, DRM where applicable.',
     1.0, 0),
    ('PR', 'PR.DS-11',
     'Data Security — Backups',
     'Backups of data are created, protected, maintained, and tested.',
     'Evidence: Backup policy, automated backup logs, restore test records (quarterly min.).',
     2.0, 1),
    ('PR', 'PR.IR-01',
     'Platform Security — Configuration management',
     'The first line of defence and containment of cybersecurity risks is through hardened configuration of platforms.',
     'Evidence: CIS Benchmark compliance, hardening baselines, configuration scan results.',
     1.5, 1),
    ('PR', 'PR.IR-02',
     'Platform Security — Software installation',
     'Unauthorised software is identified and prevented from installation or execution.',
     'Evidence: Application whitelisting, MDM enforcement, software control policy.',
     1.5, 1),
    ('PR', 'PR.IR-03',
     'Platform Security — Hardware installation',
     'Hardware and firmware are managed through their life cycles.',
     'Evidence: Hardware approval process, firmware update records, UEFI/Secure Boot.',
     1.0, 0),
    ('PR', 'PR.IR-04',
     'Platform Security — Networks',
     'Networks and network services are managed.',
     'Evidence: Network security policy, firewall rule reviews, network segmentation.',
     1.5, 1),
    ('PR', 'PR.PS-01',
     'Technology Infrastructure Resilience — Configuration management',
     'Configuration management practices are established and applied.',
     'Evidence: CMDB, configuration baselines, change management records.',
     1.5, 1),
    ('PR', 'PR.PS-02',
     'Technology Infrastructure Resilience — Software in use',
     'Software is maintained, replaced, and removed commensurate with risk.',
     'Evidence: Patch management records, end-of-life software register, patch SLA compliance.',
     2.0, 1),
    ('PR', 'PR.PS-03',
     'Technology Infrastructure Resilience — Hardware in use',
     'Hardware is maintained, replaced, and removed commensurate with risk.',
     'Evidence: Asset lifecycle records, hardware refresh schedule, decommission procedures.',
     1.0, 0),
    ('PR', 'PR.PS-04',
     'Technology Infrastructure Resilience — Log and event records',
     'Log records are generated and made available for continuous monitoring and incident response.',
     'Evidence: Logging policy, SIEM log sources, log retention configuration.',
     2.0, 1),
    ('PR', 'PR.PS-05',
     'Technology Infrastructure Resilience — Installation/execution prevention',
     'Installation and execution of unauthorised software are prevented.',
     'Evidence: Application control policy, endpoint protection, execution prevention logs.',
     1.5, 1),

    # =========================================================================
    # DE — DETECT
    # =========================================================================
    ('DE', 'DE.CM-01',
     'Continuous Monitoring — Networks monitored',
     'Networks and network services are monitored to find potentially adverse events.',
     'Evidence: SIEM monitoring, network IDS/IPS alerts, SOC procedures.',
     2.0, 1),
    ('DE', 'DE.CM-02',
     'Continuous Monitoring — Physical environment',
     'The physical environment is monitored to find potentially adverse events.',
     'Evidence: CCTV monitoring, access control alerts, physical intrusion detection.',
     1.0, 0),
    ('DE', 'DE.CM-03',
     'Continuous Monitoring — Personnel activity',
     'Personnel activity and technology usage are monitored to find potentially adverse events.',
     'Evidence: UBA/UEBA tooling, DLP monitoring, privileged session recording.',
     1.5, 1),
    ('DE', 'DE.CM-06',
     'Continuous Monitoring — External service provider activity',
     'External service provider activities and services are monitored to find potentially adverse events.',
     'Evidence: Vendor activity monitoring, third-party access logs, SLA compliance reports.',
     1.5, 1),
    ('DE', 'DE.CM-09',
     'Continuous Monitoring — Computing hardware/software',
     'Computing hardware and software, runtime environments, and their data are monitored to find potentially adverse events.',
     'Evidence: EDR monitoring, application performance monitoring, runtime anomaly alerts.',
     2.0, 1),
    ('DE', 'DE.AE-02',
     'Adverse Event Analysis — Anomalies detected',
     'Potentially adverse events are analysed to better understand associated activities.',
     'Evidence: SIEM correlation rules, SOC triage procedures, analyst investigation records.',
     2.0, 1),
    ('DE', 'DE.AE-03',
     'Adverse Event Analysis — Event data aggregated',
     'Information is correlated from multiple sources.',
     'Evidence: SIEM log aggregation, threat intelligence integration, cross-source correlation.',
     1.5, 1),
    ('DE', 'DE.AE-04',
     'Adverse Event Analysis — Impact estimated',
     'The estimated impact and scope of adverse events are understood.',
     'Evidence: Incident severity classification, impact assessment records, blast radius analysis.',
     2.0, 1),
    ('DE', 'DE.AE-06',
     'Adverse Event Analysis — Information shared',
     'Information on adverse events is provided to authorised staff and tools.',
     'Evidence: SOC alert distribution, threat intel sharing, escalation procedures.',
     1.0, 0),
    ('DE', 'DE.AE-07',
     'Adverse Event Analysis — Cyber intelligence incorporated',
     'Cyber threat intelligence and other contextual information are integrated into the analysis.',
     'Evidence: CTI integration with SIEM, enriched alerts, threat hunting records.',
     1.5, 1),
    ('DE', 'DE.AE-08',
     'Adverse Event Analysis — Incidents declared',
     'Incidents are declared when adverse events meet defined criteria.',
     'Evidence: Incident declaration criteria, incident ticket creation records, escalation records.',
     2.0, 1),

    # =========================================================================
    # RS — RESPOND
    # =========================================================================
    ('RS', 'RS.MA-01',
     'Incident Management — Incidents investigated',
     'The incident response plan is executed in coordination with relevant third parties.',
     'Evidence: IRP document, incident tickets, third-party coordination records.',
     2.0, 1),
    ('RS', 'RS.MA-02',
     'Incident Management — Incidents reported',
     'Incidents are reported to designated internal and external stakeholders.',
     'Evidence: Incident notification records, regulatory notification evidence (CBN, NDPC).',
     2.0, 1),
    ('RS', 'RS.MA-03',
     'Incident Management — Incidents triaged',
     'Incidents are categorised and prioritised.',
     'Evidence: Incident classification matrix, triage procedure, priority assignment records.',
     1.5, 1),
    ('RS', 'RS.MA-04',
     'Incident Management — Incidents escalated',
     'Incidents are escalated or elevated as needed.',
     'Evidence: Escalation matrix, escalation records, management notification evidence.',
     1.5, 1),
    ('RS', 'RS.MA-05',
     'Incident Management — Incidents closed',
     'The criteria for initiating incident recovery are applied.',
     'Evidence: Incident closure criteria, resolution records, post-incident sign-off.',
     1.0, 0),
    ('RS', 'RS.AN-03',
     'Incident Analysis — Root cause determined',
     'Analysis is performed to determine what has taken place during an incident.',
     'Evidence: Root cause analysis reports, forensic investigation records, timeline reconstruction.',
     2.0, 1),
    ('RS', 'RS.AN-06',
     'Incident Analysis — Actions performed',
     'Actions performed during an investigation are recorded.',
     'Evidence: Incident journal/timeline, IR team activity logs, chain of custody records.',
     1.5, 1),
    ('RS', 'RS.AN-07',
     'Incident Analysis — Incident magnitude estimated',
     'Cause and extent of a cybersecurity incident are determined.',
     'Evidence: Impact assessment, affected system records, data exposure analysis.',
     1.5, 1),
    ('RS', 'RS.AN-08',
     'Incident Analysis — Notifications issued',
     'Notifications are provided to relevant internal and external stakeholders.',
     'Evidence: Stakeholder notification records, press releases (if required), regulatory notifications.',
     1.5, 1),
    ('RS', 'RS.CO-02',
     'Incident Response Reporting and Communication — Internal reporting',
     'Internal and external stakeholders are notified of incidents.',
     'Evidence: Internal escalation records, external party notifications, customer communications.',
     1.5, 1),
    ('RS', 'RS.CO-03',
     'Incident Response Reporting and Communication — Intelligence shared',
     'Information is shared with designated internal and external stakeholders.',
     'Evidence: Threat intel sharing records, ISAC reports, partner notifications.',
     1.0, 0),
    ('RS', 'RS.MI-01',
     'Incident Mitigation — Incidents contained',
     'Incidents are contained.',
     'Evidence: Containment action records, network isolation evidence, account suspension logs.',
     2.0, 1),
    ('RS', 'RS.MI-02',
     'Incident Mitigation — Incidents eradicated',
     'Incidents are eradicated.',
     'Evidence: Eradication actions, malware removal records, vulnerability remediation.',
     2.0, 1),

    # =========================================================================
    # RC — RECOVER
    # =========================================================================
    ('RC', 'RC.RP-01',
     'Incident Recovery Plan Execution — Plan executed',
     'The recovery portion of the incident response plan is executed once initiated from the incident response process.',
     'Evidence: Recovery plan, incident recovery execution records, BCP/DR activation records.',
     2.0, 1),
    ('RC', 'RC.RP-02',
     'Incident Recovery Plan Execution — Recovery strategies selected',
     'Recovery actions are selected, scoped, prioritised, and performed.',
     'Evidence: Recovery prioritisation records, RTO/RPO tracking, service restoration logs.',
     1.5, 1),
    ('RC', 'RC.RP-03',
     'Incident Recovery Plan Execution — Restoration verified',
     'The integrity of backups and other restoration assets is verified before using them for restoration.',
     'Evidence: Backup verification records, integrity check logs, test restore results.',
     2.0, 1),
    ('RC', 'RC.RP-04',
     'Incident Recovery Plan Execution — Capabilities restored',
     'Critical mission functions and cybersecurity capabilities are re-established after an incident.',
     'Evidence: Service restoration records, capability verification tests, stakeholder confirmation.',
     2.0, 1),
    ('RC', 'RC.RP-05',
     'Incident Recovery Plan Execution — Declarative criteria',
     'The integrity of restored assets is verified, systems and services are restored, and normal operating status is confirmed.',
     'Evidence: Normal operations declaration, post-recovery testing, monitoring validation.',
     1.5, 1),
    ('RC', 'RC.RP-06',
     'Incident Recovery Plan Execution — Incidents closed',
     'The end of incident recovery is declared based on criteria, and incident-related documentation is completed.',
     'Evidence: Incident closure report, lessons learned, updated IRP/BCP.',
     1.0, 0),
    ('RC', 'RC.CO-03',
     'Incident Recovery Communication — Updates issued',
     'Recovery activities and progress in restoring operational capabilities are communicated to designated stakeholders.',
     'Evidence: Stakeholder update communications, status page updates, board briefings.',
     1.5, 1),
    ('RC', 'RC.CO-04',
     'Incident Recovery Communication — Public updates issued',
     'Public updates on incidents and recovery activities are shared using approved messages and channels.',
     'Evidence: Public communications (if applicable), press office coordination, regulatory updates.',
     1.0, 0),
]


# =============================================================================
# NIST ↔ ISO 27001 MAPPINGS
# (nist_ref, iso_ref, confidence, mapping_type, notes)
# =============================================================================

NIST_ISO_MAPPINGS = [
    ('GV.RM-01',  'Cl.6.1.1',  0.9, 'equivalent',  'Both require documented risk management strategy and objectives.'),
    ('GV.RM-02',  'Cl.6.1.2',  0.9, 'equivalent',  'Risk tolerance/acceptance criteria — directly equivalent.'),
    ('GV.RR-01',  'Cl.5.1',    0.9, 'equivalent',  'Leadership commitment and accountability for cybersecurity risk.'),
    ('GV.RR-02',  'A.5.2',     1.0, 'equivalent',  'Roles, responsibilities, authorities for cybersecurity.'),
    ('GV.PO-01',  'A.5.1',     1.0, 'equivalent',  'Cybersecurity policy = ISO policies for information security.'),
    ('GV.PO-01',  'Cl.5.2',    0.9, 'equivalent',  'Policy establishment requirement maps directly to ISO Cl.5.2.'),
    ('GV.OC-03',  'A.5.31',    0.9, 'equivalent',  'Legal, regulatory, contractual requirements identification.'),
    ('GV.OV-01',  'Cl.9.1',    0.9, 'equivalent',  'Performance monitoring and review of risk management outcomes.'),
    ('GV.OV-01',  'Cl.9.3',    0.8, 'partial',     'NIST oversight review aligns with ISO management review requirements.'),
    ('GV.SC-01',  'A.5.19',    1.0, 'equivalent',  'Supply chain risk management programme = supplier security.'),
    ('GV.SC-04',  'A.5.19',    0.9, 'partial',     'Supplier criticality prioritisation is part of ISO A.5.19 implementation.'),
    ('GV.SC-07',  'A.5.22',    1.0, 'equivalent',  'Ongoing supplier risk reviews = ISO supplier monitoring.'),
    ('ID.AM-01',  'A.5.9',     1.0, 'equivalent',  'Hardware inventory = ISO inventory of information and assets.'),
    ('ID.AM-02',  'A.5.9',     1.0, 'equivalent',  'Software inventory = ISO inventory of information and assets.'),
    ('ID.AM-03',  'A.5.14',    0.8, 'partial',     'Data flow representation supports ISO information transfer controls.'),
    ('ID.AM-05',  'A.5.12',    0.9, 'partial',     'Asset prioritisation based on classification aligns with ISO A.5.12.'),
    ('ID.AM-07',  'A.5.9',     0.9, 'equivalent',  'Data inventory = ISO inventory of information assets.'),
    ('ID.RA-01',  'A.8.8',     1.0, 'equivalent',  'Vulnerability identification = ISO vulnerability management.'),
    ('ID.RA-02',  'A.5.7',     1.0, 'equivalent',  'Threat intelligence = ISO threat intelligence.'),
    ('ID.RA-04',  'Cl.6.1.2',  1.0, 'equivalent',  'Risk analysis (impact + likelihood) = ISO risk assessment process.'),
    ('ID.RA-06',  'Cl.6.1.3',  1.0, 'equivalent',  'Risk responses = ISO risk treatment process.'),
    ('ID.IM-03',  'Cl.10.2',   0.9, 'equivalent',  'Improvements from incidents = ISO nonconformity and corrective action.'),
    ('PR.AA-01',  'A.5.16',    1.0, 'equivalent',  'Identity management lifecycle = ISO identity management.'),
    ('PR.AA-03',  'A.8.5',     1.0, 'equivalent',  'Authentication = ISO secure authentication.'),
    ('PR.AA-05',  'A.5.15',    1.0, 'equivalent',  'Access permissions = ISO access control.'),
    ('PR.AA-05',  'A.5.18',    1.0, 'equivalent',  'Access rights management = ISO access rights lifecycle.'),
    ('PR.AT-01',  'A.6.3',     1.0, 'equivalent',  'Security awareness training = ISO awareness, education and training.'),
    ('PR.AT-01',  'Cl.7.3',    0.9, 'equivalent',  'NIST awareness training maps to ISO Cl.7.3 awareness requirement.'),
    ('PR.DS-01',  'A.8.24',    0.9, 'partial',     'Data-at-rest protection requires cryptography per ISO A.8.24.'),
    ('PR.DS-02',  'A.8.24',    0.9, 'partial',     'Data-in-transit protection requires cryptography per ISO A.8.24.'),
    ('PR.DS-11',  'A.8.13',    1.0, 'equivalent',  'Backup = ISO information backup.'),
    ('PR.IR-01',  'A.8.9',     0.9, 'equivalent',  'Platform configuration management = ISO configuration management.'),
    ('PR.IR-04',  'A.8.20',    1.0, 'equivalent',  'Network management = ISO networks security.'),
    ('PR.IR-04',  'A.8.22',    0.9, 'partial',     'Network management includes segregation per ISO A.8.22.'),
    ('PR.PS-02',  'A.8.8',     0.9, 'partial',     'Software patch management is part of ISO vulnerability management.'),
    ('PR.PS-04',  'A.8.15',    1.0, 'equivalent',  'Log records = ISO logging.'),
    ('DE.CM-01',  'A.8.16',    1.0, 'equivalent',  'Network monitoring = ISO monitoring activities.'),
    ('DE.CM-09',  'A.8.16',    0.9, 'partial',     'Endpoint monitoring is part of ISO monitoring activities.'),
    ('DE.AE-02',  'A.8.16',    0.9, 'equivalent',  'Adverse event analysis = ISO monitoring for anomalous behaviour.'),
    ('DE.AE-08',  'A.5.25',    1.0, 'equivalent',  'Incident declaration = ISO assessment and decision on IS events.'),
    ('RS.MA-01',  'A.5.24',    0.9, 'equivalent',  'Incident response execution = ISO incident management planning.'),
    ('RS.MA-02',  'A.5.26',    1.0, 'equivalent',  'Incident reporting = ISO response to information security incidents.'),
    ('RS.AN-03',  'A.5.27',    0.9, 'equivalent',  'Root cause analysis = ISO learning from incidents.'),
    ('RS.MI-01',  'A.5.26',    0.9, 'partial',     'Containment is part of ISO incident response procedures.'),
    ('RC.RP-01',  'A.5.29',    0.9, 'equivalent',  'Recovery plan execution = ISO IS during disruption.'),
    ('RC.RP-03',  'A.8.13',    0.9, 'partial',     'Backup verification is part of ISO information backup.'),
    ('RC.RP-04',  'A.5.30',    1.0, 'equivalent',  'Service restoration = ISO ICT readiness for business continuity.'),
]


# =============================================================================
# SEED FUNCTION
# =============================================================================

def seed_nist(conn, cur, ts):
    """Seeds NIST CSF 2.0 into an existing DB with open connection."""
    nist_row = cur.execute(
        "SELECT id FROM frameworks WHERE code='NIST_CSF'"
    ).fetchone()
    if not nist_row:
        print('[ERROR] NIST_CSF framework row not found — run seed_frameworks.py first.')
        return
    nist_id = nist_row['id']

    # Domains
    cur.execute("SELECT COUNT(*) FROM framework_domains WHERE framework_id=?", (nist_id,))
    if cur.fetchone()[0] == 0:
        for code, title, desc, weight, sort_order in NIST_DOMAINS:
            cur.execute(
                """INSERT OR IGNORE INTO framework_domains
                   (framework_id, code, title, description, weight, sort_order)
                   VALUES (?,?,?,?,?,?)""",
                (nist_id, code, title, desc, weight, sort_order)
            )
        conn.commit()
        print(f'[OK] Seeded {len(NIST_DOMAINS)} NIST CSF 2.0 functions (domains)')

    # Controls
    cur.execute("SELECT COUNT(*) FROM framework_controls WHERE framework_id=?", (nist_id,))
    if cur.fetchone()[0] == 0:
        seeded = 0
        for dom_code, ref_code, title, desc, guidance, weight, critical in NIST_CONTROLS:
            dom = cur.execute(
                "SELECT id FROM framework_domains WHERE framework_id=? AND code=?",
                (nist_id, dom_code)
            ).fetchone()
            if dom:
                cur.execute(
                    """INSERT OR IGNORE INTO framework_controls
                       (domain_id, framework_id, ref_code, title, description,
                        guidance, weight, is_critical, evidence_types, industry_tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (dom['id'], nist_id, ref_code, title, desc, guidance, weight,
                     critical, '["policy","report","screenshot","document"]', '["all"]')
                )
                seeded += 1
        conn.commit()
        critical_count = len([c for c in NIST_CONTROLS if c[6]])
        print(f'[OK] Seeded {seeded} NIST CSF 2.0 controls ({critical_count} critical)')

    # NIST ↔ ISO 27001 mappings
    iso_row = cur.execute("SELECT id FROM frameworks WHERE code='ISO27001'").fetchone()
    if iso_row:
        iso_id = iso_row['id']
        mapped = 0
        skipped = 0
        for nist_ref, iso_ref, confidence, mtype, notes in NIST_ISO_MAPPINGS:
            nist_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (nist_id, nist_ref)
            ).fetchone()
            iso_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (iso_id, iso_ref)
            ).fetchone()
            if nist_ctrl and iso_ctrl:
                for a, b in [(nist_ctrl['id'], iso_ctrl['id']),
                             (iso_ctrl['id'], nist_ctrl['id'])]:
                    cur.execute(
                        """INSERT OR IGNORE INTO control_mappings
                           (control_id_a, control_id_b, confidence, mapping_type, notes, created_at)
                           VALUES (?,?,?,?,?,?)""",
                        (a, b, confidence, mtype, notes, ts)
                    )
                mapped += 1
            else:
                skipped += 1
        conn.commit()
        print(f'[OK] Seeded {mapped} NIST↔ISO mappings ({mapped*2} bidirectional, {skipped} skipped)')


def seed(db_path: str = DB_PATH):
    if not os.path.exists(db_path):
        print(f'[ERROR] Database not found: {db_path}')
        return
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    ts  = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    seed_nist(conn, cur, ts)
    conn.close()
    print(f'\n[DONE] NIST CSF 2.0: {len(NIST_CONTROLS)} controls, {len(NIST_ISO_MAPPINGS)} ISO mappings')


if __name__ == '__main__':
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else DB_PATH
    seed(path)
