"""
RedShield Compliance OS — ISO/IEC 27001:2022 Complete Seed
Source: ISO/IEC 27001:2022 Third Edition (official standard)

Structure:
  - 11 management system clauses (Cl.4 – Cl.10 + sub-clauses)
  - 93 Annex A controls across 4 themes (5 Org, 6 People, 7 Physical, 8 Tech)
  - Evidence types per control
  - Guidance text per control
  - Criticality flags
  - CBN ↔ ISO 27001 bidirectional mappings

Run standalone:
    python frameworks/seed_iso27001.py

Or imported by seed_frameworks.py seed() function.
"""

import sqlite3
import json
import os
from datetime import datetime

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.getenv('DB_PATH', os.path.join(_BASE_DIR, 'data', 'redshield.db'))


# =============================================================================
# ISO 27001:2022 DOMAINS
# Clauses 4–10 (ISMS requirements) + Annex A themes (5–8)
# =============================================================================
# (code, title, description, weight, sort_order)

ISO27001_DOMAINS = [
    # ── ISMS Management Clauses ──────────────────────────────────────────────
    ('Cl.4', 'Context of the Organisation',
     'Understanding the organisation, interested parties and ISMS scope.',
     1.5, 1),
    ('Cl.5', 'Leadership',
     'Top management commitment, IS policy, roles, responsibilities and authorities.',
     2.0, 2),
    ('Cl.6', 'Planning',
     'Risk assessment, risk treatment, IS objectives and planning of changes.',
     2.5, 3),
    ('Cl.7', 'Support',
     'Resources, competence, awareness, communication and documented information.',
     1.5, 4),
    ('Cl.8', 'Operation',
     'Operational planning, risk assessment and risk treatment execution.',
     2.0, 5),
    ('Cl.9', 'Performance Evaluation',
     'Monitoring, measurement, internal audit and management review.',
     2.0, 6),
    ('Cl.10', 'Improvement',
     'Nonconformity, corrective action and continual improvement.',
     1.5, 7),
    # ── Annex A Control Themes ───────────────────────────────────────────────
    ('A.5', 'Organisational Controls',
     '37 controls covering policies, roles, threat intelligence, asset management, '
     'supplier relations, incident management and compliance.',
     2.5, 8),
    ('A.6', 'People Controls',
     '8 controls covering screening, employment terms, awareness, disciplinary '
     'process, remote working and event reporting.',
     1.5, 9),
    ('A.7', 'Physical Controls',
     '14 controls covering physical perimeters, entry, equipment, media, '
     'cabling and maintenance.',
     1.0, 10),
    ('A.8', 'Technological Controls',
     '34 controls covering access, authentication, malware, vulnerability '
     'management, cryptography, secure development, logging and network security.',
     2.5, 11),
]


# =============================================================================
# ISO 27001:2022 CONTROLS — ALL 93 ANNEX A + ALL CLAUSES
# (domain_code, ref_code, title, description, guidance, weight, is_critical)
# =============================================================================

ISO27001_CONTROLS = [

    # =========================================================================
    # CLAUSE 4 — Context of the Organisation
    # =========================================================================
    ('Cl.4', 'Cl.4.1',
     'Understanding the organisation and its context',
     'The organisation shall determine external and internal issues relevant to its '
     'purpose that affect its ability to achieve the intended ISMS outcomes.',
     'Evidence: Context analysis document (SWOT, PESTLE or equivalent), risk register '
     'incorporating internal and external context, stakeholder register.',
     1.5, 0),

    ('Cl.4', 'Cl.4.2',
     'Understanding the needs and expectations of interested parties',
     'The organisation shall determine interested parties relevant to the ISMS, '
     'their requirements, and which requirements will be addressed through the ISMS.',
     'Evidence: Interested party register with requirements, legal and regulatory '
     'obligations register, contractual security requirements.',
     1.5, 0),

    ('Cl.4', 'Cl.4.3',
     'Determining the scope of the ISMS',
     'The organisation shall determine the boundaries and applicability of the ISMS '
     'to establish its scope, considering issues from 4.1, requirements from 4.2, '
     'and interfaces with other organisations.',
     'Evidence: ISMS scope document (available as documented information), '
     'network topology showing scope boundary, exclusion justifications if any.',
     2.0, 1),

    ('Cl.4', 'Cl.4.4',
     'Information security management system',
     'The organisation shall establish, implement, maintain and continually improve '
     'an ISMS including the processes needed and their interactions.',
     'Evidence: ISMS framework document, process interaction diagram, ISMS manual, '
     'management system implementation records.',
     2.0, 1),

    # =========================================================================
    # CLAUSE 5 — Leadership
    # =========================================================================
    ('Cl.5', 'Cl.5.1',
     'Leadership and commitment',
     'Top management shall demonstrate leadership and commitment by ensuring IS policy '
     'and objectives are established, integrating ISMS into processes, providing '
     'resources, communicating importance, promoting continual improvement.',
     'Evidence: IS policy signed by top management, budget approval records, management '
     'review minutes, board/executive cybersecurity agenda items.',
     2.0, 1),

    ('Cl.5', 'Cl.5.2',
     'Policy',
     'Top management shall establish an IS policy appropriate to the organisation, '
     'including IS objectives, commitment to satisfy applicable requirements and '
     'commitment to continual improvement. Policy shall be documented, communicated '
     'and available to interested parties.',
     'Evidence: Signed IS policy document with version control, communication records '
     '(email broadcasts, intranet publication, staff acknowledgements), review history.',
     2.0, 1),

    ('Cl.5', 'Cl.5.3',
     'Organisational roles, responsibilities and authorities',
     'Top management shall ensure IS roles and responsibilities are defined, assigned '
     'and communicated. Responsibility for ISMS conformance and performance reporting '
     'must be assigned.',
     'Evidence: Organisational chart showing IS roles, RACI matrix, CISO/ISO job '
     'description, appointment letter, reporting line documentation.',
     1.5, 1),

    # =========================================================================
    # CLAUSE 6 — Planning
    # =========================================================================
    ('Cl.6', 'Cl.6.1.1',
     'Actions to address risks and opportunities — General',
     'When planning for the ISMS the organisation shall determine risks and opportunities '
     'that need to be addressed to ensure the ISMS achieves its outcomes, prevent '
     'undesired effects and achieve continual improvement.',
     'Evidence: Risk and opportunities register, ISMS planning documentation showing '
     'how risks and opportunities are addressed and evaluated.',
     2.0, 1),

    ('Cl.6', 'Cl.6.1.2',
     'Information security risk assessment',
     'The organisation shall define and apply an IS risk assessment process that '
     'establishes risk criteria, ensures consistent comparable results, identifies '
     'risks (CIA triad), identifies risk owners, analyses consequences and likelihood, '
     'determines risk levels, and evaluates risks against criteria.',
     'Evidence: Risk assessment methodology document, risk register with CIA ratings, '
     'risk owner assignments, likelihood and impact scoring matrix, risk treatment '
     'decisions documented.',
     2.5, 1),

    ('Cl.6', 'Cl.6.1.3',
     'Information security risk treatment',
     'The organisation shall define and apply a risk treatment process to select '
     'treatment options, determine necessary controls, compare with Annex A, produce '
     'a Statement of Applicability (SoA), formulate a risk treatment plan, and obtain '
     'risk owner approval of the plan and residual risk acceptance.',
     'Evidence: Risk treatment plan, Statement of Applicability (SoA) with justifications '
     'for inclusion/exclusion of all Annex A controls, risk owner sign-off, residual '
     'risk acceptance records.',
     2.5, 1),

    ('Cl.6', 'Cl.6.2',
     'Information security objectives and planning to achieve them',
     'The organisation shall establish IS objectives at relevant functions and levels. '
     'Objectives shall be consistent with IS policy, measurable, monitored, communicated, '
     'updated as appropriate and available as documented information. Planning shall '
     'specify what, resources, responsibility, timeline, evaluation method.',
     'Evidence: IS objectives register, objective measurement records/KPIs, '
     'objective review reports, resource allocation records.',
     1.5, 0),

    ('Cl.6', 'Cl.6.3',
     'Planning of changes',
     'When the organisation determines the need for changes to the ISMS, the changes '
     'shall be carried out in a planned manner.',
     'Evidence: Change management process covering ISMS changes, change log with '
     'impact assessments, change approval records.',
     1.0, 0),

    # =========================================================================
    # CLAUSE 7 — Support
    # =========================================================================
    ('Cl.7', 'Cl.7.1',
     'Resources',
     'The organisation shall determine and provide the resources needed for '
     'establishment, implementation, maintenance and continual improvement of the ISMS.',
     'Evidence: Approved IS budget, resource allocation records, headcount for '
     'IS function, tool and technology procurement records.',
     1.0, 0),

    ('Cl.7', 'Cl.7.2',
     'Competence',
     'The organisation shall determine necessary IS competence, ensure persons are '
     'competent based on education/training/experience, take actions to acquire '
     'needed competence, and retain documented information as evidence.',
     'Evidence: Competence framework for IS roles, training records, certification '
     'records (CISSP, CISM, ISO 27001 LA), skills gap analysis, CPD records.',
     1.5, 0),

    ('Cl.7', 'Cl.7.3',
     'Awareness',
     'Persons doing work under the organisation\'s control shall be aware of the IS '
     'policy, their contribution to ISMS effectiveness, and implications of not '
     'conforming with ISMS requirements.',
     'Evidence: Security awareness training programme, completion records and rates, '
     'phishing simulation results, policy acknowledgement sign-offs, intranet content.',
     1.5, 1),

    ('Cl.7', 'Cl.7.4',
     'Communication',
     'The organisation shall determine the need for internal and external communications '
     'relevant to the ISMS: what, when, with whom, and how to communicate.',
     'Evidence: Communications plan for IS, records of IS communications to staff '
     'and stakeholders, escalation procedures, contact with authorities records.',
     1.0, 0),

    ('Cl.7', 'Cl.7.5',
     'Documented information',
     'The ISMS shall include documented information required by the standard and '
     'determined necessary for effectiveness. Document controls shall cover creation, '
     'updating, distribution, storage, change control, retention and disposal.',
     'Evidence: Document management procedure, document register with version history, '
     'access controls on sensitive documents, retention schedule, disposal records.',
     1.5, 1),

    # =========================================================================
    # CLAUSE 8 — Operation
    # =========================================================================
    ('Cl.8', 'Cl.8.1',
     'Operational planning and control',
     'The organisation shall plan, implement and control processes to meet requirements '
     'and implement risk treatment actions. Documented information shall be available '
     'to the extent necessary. Planned changes shall be controlled; unintended changes '
     'reviewed and mitigated. Externally provided relevant processes shall be controlled.',
     'Evidence: Operational procedures for IS processes, change management records, '
     'outsourcing/supplier controls evidence, process monitoring records.',
     2.0, 1),

    ('Cl.8', 'Cl.8.2',
     'Information security risk assessment',
     'The organisation shall perform IS risk assessments at planned intervals or when '
     'significant changes occur, retaining documented results.',
     'Evidence: Dated risk assessment reports (at least annual), risk assessment '
     'trigger log (change-triggered assessments), retained risk registers.',
     2.0, 1),

    ('Cl.8', 'Cl.8.3',
     'Information security risk treatment',
     'The organisation shall implement the IS risk treatment plan and retain documented '
     'information of the risk treatment results.',
     'Evidence: Risk treatment plan with implementation evidence, control implementation '
     'records, residual risk register, treatment progress tracking.',
     2.0, 1),

    # =========================================================================
    # CLAUSE 9 — Performance Evaluation
    # =========================================================================
    ('Cl.9', 'Cl.9.1',
     'Monitoring, measurement, analysis and evaluation',
     'The organisation shall determine what needs to be monitored/measured, '
     'methods for monitoring, when performed, who monitors, when results are analysed, '
     'and who analyses them. Documented information shall be available as evidence.',
     'Evidence: IS metrics framework, KPI/KRI dashboards, measurement reports, '
     'SIEM monitoring records, monthly/quarterly security reports.',
     2.0, 1),

    ('Cl.9', 'Cl.9.2',
     'Internal audit',
     'The organisation shall conduct internal audits at planned intervals to determine '
     'ISMS conformance and effective implementation. Audit programme shall consider '
     'process importance and previous audit results. Audit criteria, scope, '
     'auditor objectivity and result reporting are required.',
     'Evidence: Internal audit programme, audit schedule, audit reports, audit criteria '
     'and scope documents, corrective action tracker from audits.',
     2.0, 1),

    ('Cl.9', 'Cl.9.3',
     'Management review',
     'Top management shall review the ISMS at planned intervals for continuing '
     'suitability, adequacy and effectiveness. Inputs include: previous actions, '
     'external/internal changes, interested party changes, IS performance trends, '
     'interested party feedback, risk assessment results, improvement opportunities.',
     'Evidence: Management review meeting agenda and minutes, management review inputs '
     'report, decisions and action items with ownership and dates, frequency at least annual.',
     2.0, 1),

    # =========================================================================
    # CLAUSE 10 — Improvement
    # =========================================================================
    ('Cl.10', 'Cl.10.1',
     'Continual improvement',
     'The organisation shall continually improve the suitability, adequacy and '
     'effectiveness of the ISMS.',
     'Evidence: Improvement register or log, ISMS maturity assessments, trend analysis '
     'of metrics showing improvement over time, ISMS roadmap.',
     1.5, 0),

    ('Cl.10', 'Cl.10.2',
     'Nonconformity and corrective action',
     'When a nonconformity occurs: react and correct it, deal with consequences, '
     'determine causes, check for similar nonconformities, implement action, '
     'review effectiveness, make ISMS changes if necessary. Retain documented '
     'information of nonconformities and corrective actions.',
     'Evidence: Nonconformity register, root cause analysis records, corrective '
     'action plans with completion evidence, effectiveness reviews.',
     1.5, 1),

    # =========================================================================
    # ANNEX A — ORGANISATIONAL CONTROLS (A.5.1 – A.5.37)
    # =========================================================================
    ('A.5', 'A.5.1',
     'Policies for information security',
     'Information security policy and topic-specific policies shall be defined, '
     'approved by management, published, communicated to and acknowledged by relevant '
     'personnel and interested parties, and reviewed at planned intervals and if '
     'significant changes occur.',
     'Evidence: IS policy document signed by CEO/Board, topic-specific policies '
     '(access control, cryptography, BYOD, etc.), distribution/acknowledgement records, '
     'review history and approval logs.',
     2.0, 1),

    ('A.5', 'A.5.2',
     'Information security roles and responsibilities',
     'IS roles and responsibilities shall be defined and allocated according to '
     'the organisation\'s needs.',
     'Evidence: RACI matrix for IS processes, job descriptions for IS roles, '
     'CISO/ISO appointment letter, organisational chart with IS roles.',
     1.5, 1),

    ('A.5', 'A.5.3',
     'Segregation of duties',
     'Conflicting duties and conflicting areas of responsibility shall be segregated.',
     'Evidence: Segregation of duties (SoD) matrix, access rights review showing '
     'conflicting roles separated, system controls enforcing SoD (e.g. ERP, financial systems).',
     1.5, 1),

    ('A.5', 'A.5.4',
     'Management responsibilities',
     'Management shall require all personnel to apply information security in accordance '
     'with the organisation\'s IS policy, topic-specific policies and procedures.',
     'Evidence: Policy acknowledgement records, disciplinary process covering IS violations, '
     'performance objectives including IS responsibilities, manager briefing records.',
     1.0, 0),

    ('A.5', 'A.5.5',
     'Contact with authorities',
     'The organisation shall establish and maintain contact with relevant authorities.',
     'Evidence: Contacts register for regulatory bodies (CBN, NITDA, NDPC, NCC, police), '
     'records of communications with authorities, incident reporting procedures referencing authorities.',
     1.0, 0),

    ('A.5', 'A.5.6',
     'Contact with special interest groups',
     'The organisation shall establish and maintain contact with special interest '
     'groups or other specialist security forums and professional associations.',
     'Evidence: Membership records for IS forums (ISAC, FS-ISAC, CREST), threat '
     'intelligence subscription records, professional body memberships.',
     1.0, 0),

    ('A.5', 'A.5.7',
     'Threat intelligence',
     'Information relating to IS threats shall be collected and analysed to produce '
     'threat intelligence.',
     'Evidence: Threat intelligence programme document, threat intelligence feeds/subscriptions, '
     'threat reports produced, integration with SIEM, evidence of intelligence-driven decisions.',
     1.5, 1),

    ('A.5', 'A.5.8',
     'Information security in project management',
     'Information security shall be integrated into project management.',
     'Evidence: Project management methodology showing IS checkpoints, IS risk assessment '
     'for projects, project security sign-off records, SDLC integration evidence.',
     1.0, 0),

    ('A.5', 'A.5.9',
     'Inventory of information and other associated assets',
     'An inventory of information and other associated assets, including owners, '
     'shall be developed and maintained.',
     'Evidence: Asset register/CMDB with asset owners, data classification register, '
     'asset review records, automated discovery tool outputs.',
     1.5, 1),

    ('A.5', 'A.5.10',
     'Acceptable use of information and other associated assets',
     'Rules for the acceptable use and procedures for handling information and other '
     'associated assets shall be identified, documented and implemented.',
     'Evidence: Acceptable use policy (AUP), AUP acknowledgement records, training '
     'on acceptable use, incident records related to AUP violations.',
     1.0, 0),

    ('A.5', 'A.5.11',
     'Return of assets',
     'Personnel and other interested parties shall return all the organisation\'s '
     'assets upon change or termination of employment, contract or agreement.',
     'Evidence: Leavers/offboarding checklist including asset return, asset return '
     'receipts, exit interview records, HR system integration.',
     1.0, 0),

    ('A.5', 'A.5.12',
     'Classification of information',
     'Information shall be classified according to IS needs based on confidentiality, '
     'integrity, availability and relevant interested party requirements.',
     'Evidence: Data classification policy with classification levels (e.g. Public, '
     'Internal, Confidential, Secret), classification examples, training on classification.',
     1.5, 1),

    ('A.5', 'A.5.13',
     'Labelling of information',
     'An appropriate set of procedures for information labelling shall be developed '
     'and implemented in accordance with the information classification scheme.',
     'Evidence: Labelling procedure, labelled document examples, DLP tool configuration '
     'enforcing labels, email labelling examples.',
     1.0, 0),

    ('A.5', 'A.5.14',
     'Information transfer',
     'Information transfer rules, procedures, or agreements shall be in place for '
     'all types of transfer facilities within the organisation and between the '
     'organisation and other parties.',
     'Evidence: Information transfer policy, secure file transfer procedures, '
     'NDA/data sharing agreements, encrypted email configuration, secure portal evidence.',
     1.5, 1),

    ('A.5', 'A.5.15',
     'Access control',
     'Rules to control physical and logical access to information and other associated '
     'assets shall be established and implemented based on business and IS requirements.',
     'Evidence: Access control policy, RBAC matrix, user provisioning/de-provisioning '
     'process, access rights review records, system access control configurations.',
     2.0, 1),

    ('A.5', 'A.5.16',
     'Identity management',
     'The full life cycle of identities shall be managed.',
     'Evidence: Identity management procedure, IAM system configuration (Active Directory, '
     'Entra ID, Okta), joiner-mover-leaver process records, identity review reports.',
     2.0, 1),

    ('A.5', 'A.5.17',
     'Authentication information',
     'Allocation and management of authentication information shall be controlled '
     'by a management process, including advising personnel on appropriate handling.',
     'Evidence: Password policy with complexity requirements, MFA configuration screenshots, '
     'password manager deployment, privileged account authentication evidence, '
     'staff guidance on authentication.',
     2.0, 1),

    ('A.5', 'A.5.18',
     'Access rights',
     'Access rights to information and other associated assets shall be provisioned, '
     'reviewed, modified and removed in accordance with the access control policy.',
     'Evidence: Access rights provisioning records (tickets/workflow), quarterly access '
     'review reports with sign-off, account removal records for leavers, '
     'privileged access review evidence.',
     2.0, 1),

    ('A.5', 'A.5.19',
     'Information security in supplier relationships',
     'Processes and procedures shall be defined and implemented to manage the IS risks '
     'associated with the use of supplier\'s products or services.',
     'Evidence: Supplier risk management policy/procedure, supplier risk register, '
     'supplier security assessments, contract security requirements, annual review evidence.',
     1.5, 1),

    ('A.5', 'A.5.20',
     'Addressing information security within supplier agreements',
     'Relevant IS requirements shall be established and agreed with each supplier '
     'based on the type of supplier relationship.',
     'Evidence: Supplier contracts/MSAs with IS annexes/clauses, standard IS contract '
     'addendum template, DPA agreements where applicable.',
     1.5, 1),

    ('A.5', 'A.5.21',
     'Managing information security in the ICT supply chain',
     'Processes and procedures shall be defined and implemented to manage the IS risks '
     'associated with the ICT products and services supply chain.',
     'Evidence: ICT supply chain risk assessment, software bill of materials (SBOM) '
     'where applicable, vendor vetting records, component integrity verification.',
     1.0, 0),

    ('A.5', 'A.5.22',
     'Monitoring, review and change management of supplier services',
     'The organisation shall regularly monitor, review, evaluate and manage change '
     'in supplier IS practices and service delivery.',
     'Evidence: Supplier review meeting minutes, SLA compliance reports, supplier '
     'security incident records, change management records for supplier changes.',
     1.0, 0),

    ('A.5', 'A.5.23',
     'Information security for use of cloud services',
     'Processes for acquisition, use, management and exit from cloud services shall '
     'be established in accordance with the organisation\'s IS requirements.',
     'Evidence: Cloud security policy, approved cloud services register, shared '
     'responsibility matrices per provider, cloud exit strategy documents.',
     1.5, 1),

    ('A.5', 'A.5.24',
     'Information security incident management planning and preparation',
     'The organisation shall plan and prepare for managing IS incidents by defining, '
     'establishing and communicating IS incident management processes, roles and '
     'responsibilities.',
     'Evidence: Incident response plan (IRP), IR team roles and contact list, '
     'IRP communication records, incident classification criteria, playbooks.',
     2.0, 1),

    ('A.5', 'A.5.25',
     'Assessment and decision on information security events',
     'The organisation shall assess IS events and decide if they are to be '
     'categorised as IS incidents.',
     'Evidence: Incident triage procedure, event classification criteria, SIEM alert '
     'triage records, evidence of events being assessed and categorised.',
     1.5, 1),

    ('A.5', 'A.5.26',
     'Response to information security incidents',
     'Information security incidents shall be responded to in accordance with '
     'documented procedures.',
     'Evidence: Incident response records/tickets, timeline of incidents and responses, '
     'containment and eradication actions, post-incident reviews.',
     2.0, 1),

    ('A.5', 'A.5.27',
     'Learning from information security incidents',
     'Knowledge gained from IS incidents shall be used to strengthen and improve '
     'the IS controls.',
     'Evidence: Lessons-learned reports, control improvements implemented after incidents, '
     'recurring incident trend analysis, IRP update history.',
     1.5, 0),

    ('A.5', 'A.5.28',
     'Collection of evidence',
     'The organisation shall establish and implement procedures for identification, '
     'collection, acquisition and preservation of evidence related to IS events.',
     'Evidence: Digital forensics procedure, chain of custody records, evidence '
     'preservation tools and configuration, legal hold procedures.',
     1.0, 0),

    ('A.5', 'A.5.29',
     'Information security during disruption',
     'The organisation shall plan how to maintain information security at an '
     'appropriate level during disruption.',
     'Evidence: BCP with IS requirements section, DR plan incorporating IS controls, '
     'BCP test results showing IS maintained, crisis communications with IS considerations.',
     1.5, 1),

    ('A.5', 'A.5.30',
     'ICT readiness for business continuity',
     'ICT readiness shall be planned, implemented, maintained and tested based '
     'on business continuity objectives and ICT continuity requirements.',
     'Evidence: IT DR plan with RTO/RPO targets, DR test reports (at least annual), '
     'backup policy and test records, failover configuration evidence.',
     1.5, 1),

    ('A.5', 'A.5.31',
     'Legal, statutory, regulatory and contractual requirements',
     'Legal, statutory, regulatory and contractual requirements relevant to IS and '
     'the organisation\'s approach to meet these requirements shall be identified, '
     'documented and kept up to date.',
     'Evidence: Legal and regulatory compliance register, compliance calendar, '
     'legal review records, regulatory change tracking process.',
     1.5, 1),

    ('A.5', 'A.5.32',
     'Intellectual property rights',
     'The organisation shall implement appropriate procedures to protect '
     'intellectual property rights.',
     'Evidence: IP rights policy, software licence management records, licence '
     'compliance audit results, IP assignment agreements in employment contracts.',
     1.0, 0),

    ('A.5', 'A.5.33',
     'Protection of records',
     'Records shall be protected from loss, destruction, falsification, '
     'unauthorised access and unauthorised release.',
     'Evidence: Records management policy, retention schedule, archive access controls, '
     'backup and restore test records, tamper-evident storage evidence.',
     1.0, 0),

    ('A.5', 'A.5.34',
     'Privacy and protection of personal identifiable information (PII)',
     'The organisation shall identify and meet the requirements regarding preservation '
     'of privacy and protection of PII according to applicable laws, regulations '
     'and contractual requirements.',
     'Evidence: Privacy policy, DPO appointment record, DPIA records, data mapping/RoPA, '
     'NDPA compliance programme, DSAR handling procedure.',
     1.5, 1),

    ('A.5', 'A.5.35',
     'Independent review of information security',
     'The organisation\'s approach to managing IS and its implementation including '
     'people, processes and technologies shall be reviewed independently at planned '
     'intervals or when significant changes occur.',
     'Evidence: External audit/assessment reports, penetration test reports, '
     'third-party IS review reports, ISO 27001 certification audit reports.',
     1.5, 1),

    ('A.5', 'A.5.36',
     'Compliance with policies, rules and standards for information security',
     'Compliance with the organisation\'s IS policy, topic-specific policies, '
     'rules and standards shall be regularly reviewed.',
     'Evidence: Internal compliance review records, policy compliance check results, '
     'management self-assessment records, technical configuration compliance scans.',
     1.5, 1),

    ('A.5', 'A.5.37',
     'Documented operating procedures',
     'Operating procedures for information processing facilities shall be documented '
     'and made available to personnel who need them.',
     'Evidence: IT operations manual, runbooks, procedure library, change log showing '
     'procedures are kept current, access evidence showing procedures available to relevant staff.',
     1.0, 0),

    # =========================================================================
    # ANNEX A — PEOPLE CONTROLS (A.6.1 – A.6.8)
    # =========================================================================
    ('A.6', 'A.6.1',
     'Screening',
     'Background verification checks on all candidates to become personnel shall be '
     'carried out prior to joining the organisation and on an ongoing basis, taking '
     'into consideration applicable laws, regulations, ethics, business requirements, '
     'classification of information accessed and perceived risks.',
     'Evidence: Pre-employment screening policy, screening records (criminal, '
     'employment history, qualification verification), screening provider agreements, '
     're-screening schedule for sensitive roles.',
     1.5, 1),

    ('A.6', 'A.6.2',
     'Terms and conditions of employment',
     'The employment contractual agreements shall state the personnel\'s and the '
     'organisation\'s responsibilities for information security.',
     'Evidence: Employment contract with IS responsibilities clause, NDA/confidentiality '
     'agreement, IS responsibilities in contractor agreements, signed copies on file.',
     1.0, 0),

    ('A.6', 'A.6.3',
     'Information security awareness, education and training',
     'Personnel and relevant interested parties shall receive appropriate IS awareness, '
     'education and training and regular updates of the organisation\'s IS policy, '
     'topic-specific policies and procedures, relevant for their job function.',
     'Evidence: Annual IS awareness training records and completion rates (target 100%), '
     'role-specific technical training records, phishing simulation results, '
     'training content showing policy coverage.',
     2.0, 1),

    ('A.6', 'A.6.4',
     'Disciplinary process',
     'A disciplinary process shall be formalised and communicated to take actions '
     'against personnel and other relevant interested parties who have committed '
     'an IS policy violation.',
     'Evidence: Disciplinary policy referencing IS violations, HR disciplinary '
     'procedure, records of IS-related disciplinary actions (anonymised), '
     'communication records showing process is known.',
     1.0, 0),

    ('A.6', 'A.6.5',
     'Responsibilities after termination or change of employment',
     'IS responsibilities and duties that remain valid after termination or change '
     'of employment shall be defined, enforced and communicated to relevant personnel '
     'and other interested parties.',
     'Evidence: Termination procedure with post-employment IS obligations, '
     'exit interview records, NDA covering post-employment period, '
     'account revocation and access removal records.',
     1.0, 0),

    ('A.6', 'A.6.6',
     'Confidentiality or non-disclosure agreements',
     'Confidentiality or non-disclosure agreements reflecting the organisation\'s '
     'needs for the protection of information shall be identified, documented, '
     'regularly reviewed and signed by personnel and other relevant interested parties.',
     'Evidence: Standard NDA template, signed NDAs on file for employees and contractors, '
     'NDA review history, third-party NDA register.',
     1.0, 0),

    ('A.6', 'A.6.7',
     'Remote working',
     'Security measures shall be implemented when personnel are working remotely '
     'to protect information accessed, processed or stored outside the '
     'organisation\'s premises.',
     'Evidence: Remote working policy, VPN configuration, endpoint security for remote '
     'devices, MDM enrolment records, clean desk/screen guidance for remote workers.',
     1.5, 1),

    ('A.6', 'A.6.8',
     'Information security event reporting',
     'The organisation shall provide a mechanism for personnel to report observed or '
     'suspected IS events through appropriate channels in a timely manner.',
     'Evidence: IS event reporting procedure, reporting channel (helpdesk, email, app), '
     'awareness training on how to report, event reporting statistics.',
     1.5, 1),

    # =========================================================================
    # ANNEX A — PHYSICAL CONTROLS (A.7.1 – A.7.14)
    # =========================================================================
    ('A.7', 'A.7.1',
     'Physical security perimeters',
     'Security perimeters shall be defined and used to protect areas that contain '
     'information and other associated assets.',
     'Evidence: Physical security policy, floor plan showing security zones/perimeters, '
     'CCTV coverage diagram, perimeter control implementation evidence (fencing, walls, barriers).',
     1.5, 1),

    ('A.7', 'A.7.2',
     'Physical entry',
     'Secure areas shall be protected by appropriate entry controls and access points.',
     'Evidence: Access card/badge system records, visitor log, reception/escort '
     'procedures, biometric access records, CCTV footage retention policy.',
     1.5, 1),

    ('A.7', 'A.7.3',
     'Securing offices, rooms and facilities',
     'Physical security for offices, rooms and facilities shall be designed '
     'and implemented.',
     'Evidence: Physical security design documentation, server room access controls, '
     'clean desk policy compliance records, sensitive area security measures.',
     1.0, 0),

    ('A.7', 'A.7.4',
     'Physical security monitoring',
     'Premises shall be continuously monitored for unauthorised physical access.',
     'Evidence: CCTV system configuration and coverage, CCTV recording retention '
     'evidence, security guard logs, intrusion detection system records.',
     1.0, 0),

    ('A.7', 'A.7.5',
     'Protecting against physical and environmental threats',
     'Protection against physical and environmental threats, such as natural disasters '
     'and other intentional or unintentional physical threats to infrastructure shall '
     'be designed and implemented.',
     'Evidence: Environmental risk assessment, fire suppression system records, '
     'UPS and power protection records, flood protection measures, temperature '
     'monitoring records.',
     1.0, 0),

    ('A.7', 'A.7.6',
     'Working in secure areas',
     'Security measures for working in secure areas shall be designed and implemented.',
     'Evidence: Secure area access procedure, need-to-know enforcement records, '
     'prohibition of unescorted visitor access, clean desk in secure areas.',
     1.0, 0),

    ('A.7', 'A.7.7',
     'Clear desk and clear screen',
     'Clear desk rules for papers and removable storage media and clear screen rules '
     'for information processing facilities shall be defined and appropriately enforced.',
     'Evidence: Clear desk/screen policy, compliance audit results (spot checks), '
     'screen lock configuration (15 min max timeout), secure document destruction.',
     1.0, 0),

    ('A.7', 'A.7.8',
     'Equipment siting and protection',
     'Equipment shall be sited securely and protected.',
     'Evidence: Data centre/server room physical layout, equipment labelling, '
     'cable management records, equipment protection from environmental threats.',
     1.0, 0),

    ('A.7', 'A.7.9',
     'Security of assets off-premises',
     'Off-site assets shall be protected.',
     'Evidence: Mobile device management (MDM) enrolment, laptop encryption evidence '
     '(BitLocker/FileVault), remote wipe capability, off-site asset register.',
     1.5, 1),

    ('A.7', 'A.7.10',
     'Storage media',
     'Storage media shall be managed through their life cycle of acquisition, use, '
     'transportation and disposal in accordance with the organisation\'s classification '
     'scheme and handling requirements.',
     'Evidence: Media handling policy, encrypted USB controls, media disposal records '
     '(certificate of destruction), media transport procedures.',
     1.0, 0),

    ('A.7', 'A.7.11',
     'Supporting utilities',
     'Information processing facilities shall be protected from power failures and '
     'other disruptions caused by failures in supporting utilities.',
     'Evidence: UPS maintenance records, generator test records, power monitoring '
     'alerts, cooling system maintenance records, utility failure incident records.',
     1.0, 0),

    ('A.7', 'A.7.12',
     'Cabling security',
     'Cables carrying power, data or supporting information services shall be protected '
     'from interception, interference or damage.',
     'Evidence: Cable management documentation, structured cabling records, cable '
     'labelling, separation of power and data cables, cable route diagrams.',
     1.0, 0),

    ('A.7', 'A.7.13',
     'Equipment maintenance',
     'Equipment shall be maintained correctly to ensure availability, integrity '
     'and confidentiality of information.',
     'Evidence: Maintenance schedule and records, authorised maintenance personnel '
     'list, maintenance supervision procedures, sanitisation before maintenance.',
     1.0, 0),

    ('A.7', 'A.7.14',
     'Secure disposal or re-use of equipment',
     'Items of equipment containing storage media shall be verified to ensure that '
     'any sensitive data and licensed software has been removed or securely overwritten '
     'prior to disposal or re-use.',
     'Evidence: Secure disposal procedure, certificate of destruction for equipment, '
     'NIST 800-88 or DoD 5220.22-M wiping records, disposal vendor agreements.',
     1.5, 1),

    # =========================================================================
    # ANNEX A — TECHNOLOGICAL CONTROLS (A.8.1 – A.8.34)
    # =========================================================================
    ('A.8', 'A.8.1',
     'User end point devices',
     'Information stored on, processed by or accessible via user end point devices '
     'shall be protected.',
     'Evidence: Endpoint security policy, EDR/AV tool deployment records, MDM '
     'enrolment and compliance reports, patch compliance for endpoints, '
     'full disk encryption evidence.',
     2.0, 1),

    ('A.8', 'A.8.2',
     'Privileged access rights',
     'The allocation and use of privileged access rights shall be restricted '
     'and managed.',
     'Evidence: Privileged access management (PAM) solution deployment, privileged '
     'account inventory, just-in-time access records, session recording evidence, '
     'quarterly privileged access reviews.',
     2.0, 1),

    ('A.8', 'A.8.3',
     'Information access restriction',
     'Access to information and other associated assets shall be restricted in '
     'accordance with the access control policy.',
     'Evidence: System access control configurations, user permission reports, '
     'need-to-know enforcement evidence, database access controls.',
     2.0, 1),

    ('A.8', 'A.8.4',
     'Access to source code',
     'Read and write access to source code, development tools and software libraries '
     'shall be appropriately managed.',
     'Evidence: Code repository access controls (GitHub/GitLab permissions), '
     'developer access review records, branch protection rules, code signing.',
     1.0, 0),

    ('A.8', 'A.8.5',
     'Secure authentication',
     'Secure authentication technologies and procedures shall be implemented based '
     'on IS access restrictions and the access control policy.',
     'Evidence: MFA enforcement records (Conditional Access/Zero Trust policy), '
     'MFA enrolment rates, authentication logs, SSO configuration, '
     'passwordless authentication evidence where deployed.',
     2.0, 1),

    ('A.8', 'A.8.6',
     'Capacity management',
     'The use of resources shall be monitored and adjusted in line with current '
     'and expected capacity requirements.',
     'Evidence: Capacity monitoring dashboard, resource utilisation reports, '
     'capacity planning documents, auto-scaling configuration, '
     'storage capacity alerts.',
     1.0, 0),

    ('A.8', 'A.8.7',
     'Protection against malware',
     'Protection against malware shall be implemented and supported by appropriate '
     'user awareness.',
     'Evidence: AV/EDR tool deployment and coverage reports, malware detection '
     'statistics, email filtering records, web proxy filtering, '
     'malware awareness training records.',
     2.0, 1),

    ('A.8', 'A.8.8',
     'Management of technical vulnerabilities',
     'Information about technical vulnerabilities of IS in use shall be obtained, '
     'exposure evaluated and appropriate measures taken.',
     'Evidence: Vulnerability management programme document, regular scan reports '
     '(at least monthly), patching SLA compliance metrics, '
     'CVE tracking records, penetration test reports and remediation evidence.',
     2.0, 1),

    ('A.8', 'A.8.9',
     'Configuration management',
     'Configurations, including security configurations, of hardware, software, '
     'services and networks shall be established, documented, implemented, '
     'monitored and reviewed.',
     'Evidence: Hardening baselines (CIS Benchmarks), CMDB/configuration inventory, '
     'configuration compliance scan results, baseline deviation alerts, '
     'configuration change records.',
     1.5, 1),

    ('A.8', 'A.8.10',
     'Information deletion',
     'Information stored in IS, devices or in any other storage media shall be '
     'deleted when no longer required.',
     'Evidence: Data retention and deletion policy, automated deletion records, '
     'DSAR deletion evidence, storage purge audit logs, '
     'end-of-life data deletion certificates.',
     1.0, 0),

    ('A.8', 'A.8.11',
     'Data masking',
     'Data masking shall be used in accordance with the organisation\'s topic-specific '
     'policy on access control and other related policies, business requirements, '
     'taking applicable legislation into consideration.',
     'Evidence: Data masking policy, masking implementation in non-production '
     'environments (test/dev), tokenisation records for payment data, '
     'anonymisation evidence for analytics.',
     1.0, 0),

    ('A.8', 'A.8.12',
     'Data leakage prevention',
     'Data leakage prevention measures shall be applied to systems, networks and '
     'any other devices that process, store or transmit sensitive information.',
     'Evidence: DLP tool deployment and policy configuration, DLP alert and incident '
     'records, email DLP enforcement, endpoint DLP records, '
     'USB/removable media control evidence.',
     1.5, 1),

    ('A.8', 'A.8.13',
     'Information backup',
     'Backup copies of information, software and systems shall be maintained and '
     'regularly tested in accordance with the backup policy.',
     'Evidence: Backup policy with RPO/RTO, automated backup configuration, '
     'backup success/failure reports, restore test records (at least quarterly), '
     'offsite/cloud backup evidence.',
     1.5, 1),

    ('A.8', 'A.8.14',
     'Redundancy of information processing facilities',
     'Information processing facilities shall be implemented with redundancy '
     'sufficient to meet availability requirements.',
     'Evidence: High-availability architecture diagram, redundant component records '
     '(load balancers, failover clusters), uptime/availability SLA reports, '
     'failover test results.',
     1.5, 1),

    ('A.8', 'A.8.15',
     'Logging',
     'Logs that record activities, exceptions, faults and other relevant events '
     'shall be produced, stored, protected and analysed.',
     'Evidence: Logging policy with retention period (minimum 90 days online, '
     '12 months total), SIEM log source inventory, log integrity protection, '
     'log review procedures and evidence.',
     2.0, 1),

    ('A.8', 'A.8.16',
     'Monitoring activities',
     'Networks, systems and applications shall be monitored for anomalous behaviour '
     'and appropriate actions taken to evaluate potential IS incidents.',
     'Evidence: SOC procedures and SLA, SIEM monitoring dashboard, alert rules '
     'and thresholds, anomaly detection evidence, 24/7 monitoring coverage records.',
     2.0, 1),

    ('A.8', 'A.8.17',
     'Clock synchronisation',
     'The clocks of IS systems used by the organisation shall be synchronised '
     'to approved time sources.',
     'Evidence: NTP configuration records, time synchronisation policy, '
     'clock drift monitoring, approved time source documentation (NTP pool/GPS).',
     1.0, 0),

    ('A.8', 'A.8.18',
     'Use of privileged utility programs',
     'The use of utility programs that can be capable of overriding system and '
     'application controls shall be restricted and tightly controlled.',
     'Evidence: Privileged utility register, usage approval and logging records, '
     'just-in-time access for utilities, monitoring of utility program execution.',
     1.0, 0),

    ('A.8', 'A.8.19',
     'Installation of software on operational systems',
     'Procedures and measures shall be implemented to securely manage software '
     'installation on operational systems.',
     'Evidence: Software installation policy, approved software list, MDM/GPO '
     'enforcement records, application whitelisting configuration, '
     'patch/change approval records.',
     1.5, 1),

    ('A.8', 'A.8.20',
     'Networks security',
     'Networks and network devices shall be secured, managed and controlled to '
     'protect information in systems and applications.',
     'Evidence: Network security policy, firewall rule review records, IDS/IPS '
     'configuration, network topology diagram, network access control (NAC), '
     'Wi-Fi security configuration.',
     2.0, 1),

    ('A.8', 'A.8.21',
     'Security of network services',
     'Security mechanisms, service levels and service requirements of network services '
     'shall be identified, implemented and monitored.',
     'Evidence: Network service inventory, security requirements per service, '
     'SLA reports for network services, network service security review records.',
     1.0, 0),

    ('A.8', 'A.8.22',
     'Segregation of networks',
     'Groups of information services, users and IS shall be segregated in '
     'the organisation\'s networks.',
     'Evidence: Network segmentation design/diagram, VLAN configuration records, '
     'firewall rules enforcing segmentation, DMZ architecture, '
     'micro-segmentation evidence where deployed.',
     2.0, 1),

    ('A.8', 'A.8.23',
     'Web filtering',
     'Access to external websites shall be managed to reduce exposure to malicious content.',
     'Evidence: Web proxy/URL filtering configuration, blocked category list, '
     'filtering policy, web filtering logs and blocked request statistics.',
     1.0, 0),

    ('A.8', 'A.8.24',
     'Use of cryptography',
     'Rules for the effective use of cryptography, including cryptographic key '
     'management, shall be defined and implemented.',
     'Evidence: Cryptography policy specifying approved algorithms (AES-256, RSA-2048+, '
     'TLS 1.2+), key management procedure, HSM or KMS usage records, '
     'certificate inventory and renewal records, SSL Labs scan results.',
     2.0, 1),

    ('A.8', 'A.8.25',
     'Secure development life cycle',
     'Rules for the secure development of software and systems shall be established '
     'and applied.',
     'Evidence: Secure SDLC policy, security requirements in development standards, '
     'threat modelling records, security review checkpoints in project lifecycle, '
     'developer security training records.',
     1.5, 1),

    ('A.8', 'A.8.26',
     'Application security requirements',
     'IS requirements shall be identified, specified and approved when developing '
     'or acquiring applications.',
     'Evidence: Security requirements documentation per project, application security '
     'standards, security acceptance criteria, procurement security questionnaires.',
     1.5, 1),

    ('A.8', 'A.8.27',
     'Secure system architecture and engineering principles',
     'Principles for engineering secure systems shall be established, documented, '
     'maintained and applied to any IS development activities.',
     'Evidence: Security architecture principles document, security design review '
     'records, reference security architecture, design pattern library.',
     1.5, 1),

    ('A.8', 'A.8.28',
     'Secure coding',
     'Secure coding principles shall be applied to software development.',
     'Evidence: Secure coding standards (OWASP Top 10 reference), SAST/DAST scan '
     'results and remediation records, code review checklist, developer '
     'secure coding training records.',
     1.5, 1),

    ('A.8', 'A.8.29',
     'Security testing in development and acceptance',
     'Security testing processes shall be defined and implemented in the '
     'development life cycle.',
     'Evidence: Security testing procedure, SAST/DAST results per release, '
     'penetration testing reports for new applications, UAT security acceptance criteria.',
     1.5, 1),

    ('A.8', 'A.8.30',
     'Outsourced development',
     'The organisation shall direct, monitor and review the activities related '
     'to outsourced system development.',
     'Evidence: Outsourced development security requirements in contracts, '
     'code review of outsourced work, security assessment of outsourced code, '
     'developer background screening evidence.',
     1.0, 0),

    ('A.8', 'A.8.31',
     'Separation of development, test and production environments',
     'Development, testing and production environments shall be separated and secured.',
     'Evidence: Environment separation architecture diagram, access controls between '
     'environments, production data masking in lower environments, '
     'change management preventing direct production deployment.',
     1.5, 1),

    ('A.8', 'A.8.32',
     'Change management',
     'Changes to information processing facilities and IS shall be subject to '
     'change management procedures.',
     'Evidence: Change management policy, Change Advisory Board (CAB) records, '
     'change tickets with approval and testing evidence, emergency change procedure.',
     1.5, 1),

    ('A.8', 'A.8.33',
     'Test information',
     'Test information shall be appropriately selected, protected and managed.',
     'Evidence: Test data management policy, data masking/anonymisation for test '
     'data, test environment access controls, production data in test prohibition records.',
     1.0, 0),

    ('A.8', 'A.8.34',
     'Protection of information systems during audit testing',
     'Audit tests and other assurance activities involving assessment of operational '
     'systems shall be planned and agreed between the tester and appropriate management.',
     'Evidence: Audit testing agreement/rules of engagement, audit scheduling records, '
     'management approval for audit access, audit activity logging.',
     1.0, 0),
]


# =============================================================================
# CBN ↔ ISO 27001:2022 COMPLETE MAPPINGS
# (cbn_ref, iso_ref, confidence, mapping_type, notes)
# =============================================================================

CBN_ISO_MAPPINGS = [
    # ── Access Control ────────────────────────────────────────────────────────
    ('3.2.i',    'A.5.15',  1.0, 'equivalent',
     'CBN RBAC-based access control policy = ISO access control rules.'),
    ('3.2.i',    'A.5.18',  0.8, 'partial',
     'CBN 3.2.i covers policy; ISO A.5.18 extends to full access rights lifecycle.'),
    ('3.2.ii',   'A.8.5',   1.0, 'equivalent',
     'Both mandate MFA for privileged and remote access.'),
    ('3.2.iii',  'A.8.2',   1.0, 'equivalent',
     'Both require PAM with session recording for privileged accounts.'),
    ('3.2.iv',   'A.5.18',  0.9, 'equivalent',
     'Both require periodic (quarterly) access rights reviews.'),
    ('3.2.i',    'A.5.16',  0.8, 'partial',
     'CBN access control covers identity lifecycle aspects of ISO A.5.16.'),
    ('3.2.ii',   'A.5.17',  0.9, 'equivalent',
     'CBN MFA requirement aligns with ISO authentication information management.'),
    # ── Incident Response ─────────────────────────────────────────────────────
    ('3.4.i',    'A.5.24',  1.0, 'equivalent',
     'Both require a documented Incident Response Plan with defined roles.'),
    ('3.4.i',    'A.5.26',  0.9, 'partial',
     'CBN 3.4.i covers planning; ISO A.5.26 covers documented response procedures.'),
    ('3.4.ii',   'A.5.24',  0.8, 'partial',
     'ISO A.5.24 includes testing; CBN 3.4.ii is the explicit annual drill requirement.'),
    ('3.4.iii',  'A.5.26',  0.7, 'related',
     'CBN 24h notification is jurisdiction-specific; ISO A.5.26 covers response broadly.'),
    ('3.4.i',    'A.5.25',  0.8, 'partial',
     'CBN IRP includes event triage; ISO A.5.25 specifically covers event assessment.'),
    ('3.4.i',    'A.5.27',  0.7, 'related',
     'CBN incident drills generate lessons-learned aligned with ISO A.5.27.'),
    # ── BCP/DR ────────────────────────────────────────────────────────────────
    ('3.5.i',    'A.5.29',  0.9, 'equivalent',
     'Both require BCP with IS controls maintained during disruption.'),
    ('3.5.ii',   'A.5.30',  1.0, 'equivalent',
     'Both require IT DR plan with RTO/RPO for critical systems.'),
    ('3.5.iii',  'A.5.30',  0.8, 'partial',
     'ISO A.5.30 includes testing; CBN 3.5.iii is the explicit annual test requirement.'),
    ('3.5.ii',   'A.8.13',  0.8, 'partial',
     'CBN DR plan incorporates backup requirements covered by ISO A.8.13.'),
    ('3.5.ii',   'A.8.14',  0.8, 'partial',
     'CBN DR requirement for critical systems aligns with ISO redundancy requirement.'),
    # ── Vulnerability Management ──────────────────────────────────────────────
    ('2.4.i',    'A.8.8',   1.0, 'equivalent',
     'Both require VM programme with scanning, patching and tracking.'),
    # ── Logging / Monitoring / SOC ────────────────────────────────────────────
    ('3.3.i',    'A.8.16',  0.9, 'equivalent',
     'CBN SOC requirement = ISO monitoring activities requirement.'),
    ('3.3.ii',   'A.8.15',  0.9, 'equivalent',
     'Both require SIEM/equivalent logging infrastructure.'),
    ('3.3.iii',  'A.8.15',  0.8, 'partial',
     'ISO A.8.15 covers log protection; CBN 3.3.iii adds 12-month retention specifics.'),
    # ── Data Protection ───────────────────────────────────────────────────────
    ('3.6.ii',   'A.8.24',  1.0, 'equivalent',
     'Both require encryption of sensitive data at rest and in transit.'),
    ('3.6.i',    'A.8.12',  0.9, 'equivalent',
     'Both require DLP controls to prevent data exfiltration.'),
    # ── Network Security ──────────────────────────────────────────────────────
    ('3.1.i',    'A.8.22',  1.0, 'equivalent',
     'Both require network segmentation for critical systems.'),
    ('3.1.ii',   'A.8.20',  0.9, 'equivalent',
     'Both require firewall/IPS policy and periodic review.'),
    # ── Secure Development ────────────────────────────────────────────────────
    ('3.7.ii',   'A.8.25',  1.0, 'equivalent',
     'Both require secure SDLC practices.'),
    ('3.7.ii',   'A.8.28',  0.8, 'partial',
     'ISO A.8.28 secure coding is a core part of CBN SSDLC requirement.'),
    ('3.7.i',    'A.8.32',  0.9, 'equivalent',
     'Both require formal change management covering security review.'),
    # ── Policies / Governance ─────────────────────────────────────────────────
    ('1.1.vii',  'A.5.1',   0.9, 'equivalent',
     'CBN policy framework requirement = ISO IS policies requirement.'),
    ('APP1.1',   'A.5.1',   1.0, 'equivalent',
     'CBN IS Policy = ISO A.5.1 Policies for information security.'),
    ('APP1.3',   'A.5.15',  1.0, 'equivalent',
     'CBN Access Control Policy = ISO A.5.15 Access control.'),
    ('APP1.4',   'A.5.24',  1.0, 'equivalent',
     'CBN IRP = ISO A.5.24 Incident management planning.'),
    ('APP1.5',   'A.5.29',  0.9, 'equivalent',
     'CBN BCP/DR Policy = ISO A.5.29 IS during disruption.'),
    ('APP1.6',   'A.5.19',  1.0, 'equivalent',
     'CBN TPRM Policy = ISO A.5.19 IS in supplier relationships.'),
    ('APP1.7',   'A.5.12',  1.0, 'equivalent',
     'CBN Data Classification Policy = ISO A.5.12 Classification of information.'),
    ('APP1.8',   'A.8.24',  0.9, 'equivalent',
     'CBN Cryptography Policy = ISO A.8.24 Use of cryptography.'),
    ('APP1.10',  'A.8.8',   0.9, 'equivalent',
     'CBN VM Policy = ISO A.8.8 Management of technical vulnerabilities.'),
    # ── Leadership / Governance ───────────────────────────────────────────────
    ('1.1.ii',   'A.5.2',   0.9, 'equivalent',
     'CISO appointment = ISO A.5.2 IS roles and responsibilities.'),
    ('1.1.i',    'Cl.5.1',  0.9, 'equivalent',
     'Board oversight = ISO Cl.5.1 Leadership and commitment.'),
    ('1.1.vii',  'Cl.5.2',  0.9, 'equivalent',
     'CBN policy framework = ISO Cl.5.2 IS Policy requirement.'),
    ('1.1.iii',  'Cl.5.2',  0.8, 'partial',
     'CBN cybersecurity strategy aligns with ISO policy setting requirements.'),
    # ── Risk ──────────────────────────────────────────────────────────────────
    ('1.2.i',    'Cl.6.1.2',1.0, 'equivalent',
     'CBN cyber risk framework = ISO IS risk assessment process.'),
    ('2.1.i',    'Cl.6.1.2',0.9, 'partial',
     'CBN risk register is an output of ISO Cl.6.1.2 Risk Assessment.'),
    ('2.1.ii',   'Cl.6.1.3',0.8, 'related',
     'CBN risk appetite aligns with ISO Cl.6.1.3 risk treatment options.'),
    ('1.2.i',    'Cl.8.2',  0.9, 'equivalent',
     'CBN periodic cyber risk assessment = ISO operational risk assessment.'),
    # ── Third-Party ───────────────────────────────────────────────────────────
    ('2.3.i',    'A.5.19',  1.0, 'equivalent',
     'CBN TPRM policy = ISO IS in supplier relationships.'),
    ('2.3.ii',   'A.5.19',  0.9, 'partial',
     'CBN critical vendor assessment = part of ISO A.5.19 implementation.'),
    ('2.3.i',    'A.5.20',  0.9, 'equivalent',
     'CBN vendor security requirements = ISO IS within supplier agreements.'),
    ('APP5.1',   'A.5.19',  0.9, 'equivalent',
     'CBN vendor register supports ISO A.5.19 supplier management.'),
    ('APP5.3',   'A.5.22',  0.9, 'equivalent',
     'CBN critical vendor annual reviews = ISO supplier monitoring requirement.'),
    # ── Awareness / People ────────────────────────────────────────────────────
    ('1.1.v',    'A.6.3',   1.0, 'equivalent',
     'Both mandate annual IS awareness training for all staff.'),
    ('1.1.v',    'Cl.7.3',  0.9, 'equivalent',
     'CBN awareness training = ISO Cl.7.3 Awareness requirement.'),
    # ── Cloud ─────────────────────────────────────────────────────────────────
    ('4.1.i',    'A.5.23',  1.0, 'equivalent',
     'CBN cloud security policy = ISO IS for use of cloud services.'),
    ('4.1.ii',   'A.5.23',  0.8, 'partial',
     'CBN shared responsibility matrix is a component of ISO A.5.23 implementation.'),
    ('APP6.1',   'A.5.23',  0.9, 'equivalent',
     'CBN cloud security baseline supports ISO A.5.23 cloud security.'),
    # ── Penetration Testing / Audit ───────────────────────────────────────────
    ('APP3.2',   'Cl.9.2',  0.7, 'related',
     'CBN annual pen test is a form of independent security review aligning with internal audit.'),
    ('APP3.2',   'A.5.35',  0.9, 'equivalent',
     'CBN annual pen test = ISO independent review of IS.'),
    # ── Board Reports / Management Review ─────────────────────────────────────
    ('1.1.viii', 'Cl.9.3',  0.8, 'related',
     'CBN quarterly board reports align with ISO management review requirements.'),
    ('1.4.i',   'Cl.9.2',  0.9, 'equivalent',
     'CBN exam preparedness = ISO internal audit programme.'),
    ('5.1.i',   'Cl.9.1',  0.9, 'equivalent',
     'CBN KRI/KPI dashboard = ISO monitoring, measurement and evaluation.'),
    # ── Asset Management ──────────────────────────────────────────────────────
    ('2.2.i',    'A.5.9',   0.9, 'equivalent',
     'CBN information asset register = ISO inventory of information and assets.'),
    ('2.2.i',    'A.5.12',  0.8, 'partial',
     'CBN asset classification = ISO classification of information requirement.'),
    # ── Regulatory Compliance ─────────────────────────────────────────────────
    ('6.1.i',    'A.5.34',  0.9, 'equivalent',
     'CBN NDPA compliance programme = ISO PII privacy and protection requirement.'),
    ('6.1.i',    'A.5.31',  0.8, 'partial',
     'CBN regulatory compliance aligns with ISO legal, statutory and regulatory requirements.'),
    ('1.3.i',    'A.5.31',  0.9, 'equivalent',
     'CBN regulatory register = ISO legal and regulatory requirements identification.'),
    # ── Segregation of Duties ─────────────────────────────────────────────────
    ('1.5.i',    'A.5.3',   0.7, 'related',
     'ISSC establishment supports segregation of IS oversight duties (ISO A.5.3).'),
    # ── Endpoint / Malware ────────────────────────────────────────────────────
    ('3.3.i',    'A.8.7',   0.8, 'partial',
     'CBN SOC includes malware monitoring aligned with ISO A.8.7 protection requirement.'),
    # ── Backup ────────────────────────────────────────────────────────────────
    ('3.5.ii',   'A.8.13',  0.8, 'partial',
     'CBN DR plan RTO/RPO targets require backup capability aligned with ISO A.8.13.'),
]


# =============================================================================
# SEED FUNCTION
# =============================================================================

def seed_iso27001(conn, cur, ts):
    """
    Seeds ISO 27001:2022 domains, controls, and CBN↔ISO mappings.
    Called by the main seed() function with an open DB connection.
    """
    iso_id = cur.execute(
        "SELECT id FROM frameworks WHERE code='ISO27001'"
    ).fetchone()
    if not iso_id:
        print('[ERROR] ISO27001 framework row not found — run seed_frameworks.py first.')
        return
    iso_id = iso_id['id']

    # ── Domains ───────────────────────────────────────────────────────────────
    cur.execute(
        "SELECT COUNT(*) FROM framework_domains WHERE framework_id=?", (iso_id,)
    )
    if cur.fetchone()[0] == 0:
        for code, title, desc, weight, sort_order in ISO27001_DOMAINS:
            cur.execute(
                """INSERT OR IGNORE INTO framework_domains
                   (framework_id, code, title, description, weight, sort_order)
                   VALUES (?,?,?,?,?,?)""",
                (iso_id, code, title, desc, weight, sort_order)
            )
        conn.commit()
        print(f'[OK] Seeded {len(ISO27001_DOMAINS)} ISO 27001:2022 domains')
    else:
        print('[INFO] ISO 27001 domains already exist — skipping domain seed.')

    # ── Controls ──────────────────────────────────────────────────────────────
    cur.execute(
        "SELECT COUNT(*) FROM framework_controls WHERE framework_id=?", (iso_id,)
    )
    if cur.fetchone()[0] == 0:
        seeded = 0
        for dom_code, ref_code, title, desc, guidance, weight, critical in ISO27001_CONTROLS:
            dom = cur.execute(
                "SELECT id FROM framework_domains WHERE framework_id=? AND code=?",
                (iso_id, dom_code)
            ).fetchone()
            if dom:
                cur.execute(
                    """INSERT OR IGNORE INTO framework_controls
                       (domain_id, framework_id, ref_code, title, description,
                        guidance, weight, is_critical, evidence_types, industry_tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (dom['id'], iso_id, ref_code, title, desc, guidance, weight,
                     critical,
                     '["policy","document","certificate","screenshot","report"]',
                     '["all"]')
                )
                seeded += 1
            else:
                print(f'[WARNING] Domain not found for control {ref_code} (domain={dom_code})')
        conn.commit()
        print(f'[OK] Seeded {seeded} ISO 27001:2022 controls '
              f'({len([c for c in ISO27001_CONTROLS if c[6]])} critical)')
    else:
        print('[INFO] ISO 27001 controls already exist — skipping control seed.')

    # ── CBN ↔ ISO Mappings ────────────────────────────────────────────────────
    cbn_id = cur.execute(
        "SELECT id FROM frameworks WHERE code='CBN'"
    ).fetchone()
    if not cbn_id:
        print('[WARNING] CBN framework not found — skipping cross-mappings.')
        return
    cbn_id = cbn_id['id']

    cur.execute("SELECT COUNT(*) FROM control_mappings")
    if cur.fetchone()[0] == 0:
        mapped = 0
        skipped = 0
        for cbn_ref, iso_ref, confidence, mtype, notes in CBN_ISO_MAPPINGS:
            cbn_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (cbn_id, cbn_ref)
            ).fetchone()
            iso_ctrl = cur.execute(
                "SELECT id FROM framework_controls WHERE framework_id=? AND ref_code=?",
                (iso_id, iso_ref)
            ).fetchone()
            if cbn_ctrl and iso_ctrl:
                # Bidirectional mapping
                for a, b in [(cbn_ctrl['id'], iso_ctrl['id']),
                             (iso_ctrl['id'], cbn_ctrl['id'])]:
                    cur.execute(
                        """INSERT OR IGNORE INTO control_mappings
                           (control_id_a, control_id_b, confidence,
                            mapping_type, notes, created_at)
                           VALUES (?,?,?,?,?,?)""",
                        (a, b, confidence, mtype, notes, ts)
                    )
                mapped += 1
            else:
                missing = []
                if not cbn_ctrl: missing.append(f'CBN:{cbn_ref}')
                if not iso_ctrl: missing.append(f'ISO:{iso_ref}')
                print(f'[WARNING] Mapping skipped — not found: {", ".join(missing)}')
                skipped += 1
        conn.commit()
        print(f'[OK] Seeded {mapped} CBN↔ISO mappings '
              f'({mapped * 2} bidirectional, {skipped} skipped)')
    else:
        print('[INFO] Control mappings already exist — skipping mapping seed.')


def seed(db_path: str = DB_PATH):
    """Standalone entry point — seeds ISO 27001:2022 into an existing DB."""
    if not os.path.exists(db_path):
        print(f'[ERROR] Database not found: {db_path}')
        print('        Run init_db.py first.')
        return

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    ts  = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')

    # Ensure ISO27001 framework row exists
    cur.execute(
        """INSERT OR IGNORE INTO frameworks
           (code, name, version, description, issuer, region, is_active, sort_order)
           VALUES (?,?,?,?,?,?,1,?)""",
        ('ISO27001', 'ISO/IEC 27001', '2022',
         'International standard for information security management systems (ISMS).',
         'ISO/IEC', 'GLOBAL', 2)
    )
    conn.commit()

    seed_iso27001(conn, cur, ts)

    conn.close()
    print('\n[DONE] ISO 27001:2022 seeding complete.')
    print(f'       Controls: {len(ISO27001_CONTROLS)} '
          f'(Clauses: {len([c for c in ISO27001_CONTROLS if c[0].startswith("Cl.")])}, '
          f'Annex A: {len([c for c in ISO27001_CONTROLS if c[0].startswith("A.")])})')
    print(f'       Mappings: {len(CBN_ISO_MAPPINGS)} CBN↔ISO pairs')


if __name__ == '__main__':
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else DB_PATH
    seed(path)
