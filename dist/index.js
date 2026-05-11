#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
const server = new McpServer({
    name: "complianceiq-gap-analysis-mcp",
    version: "0.1.0",
});
const MATURITY_LABELS = {
    0: "Non-existent",
    1: "Initial / Ad hoc",
    2: "Developing / Repeatable",
    3: "Defined / Documented",
    4: "Managed / Measured",
    5: "Optimized / Continuous",
};
// ── Framework Control Libraries ──────────────────────────────────────
const FRAMEWORK_DOMAINS = {
    soc2: [
        {
            id: "CC1",
            name: "Control Environment",
            description: "Integrity, ethical values, board oversight, organizational structure",
            controls: [
                { ref: "CC1.1", title: "COSO Principle 1 — Integrity & Ethics", description: "Organization demonstrates commitment to integrity and ethical values", criticality: "high", evidence: ["Code of conduct", "Ethics training records", "Whistleblower policy"], commonGaps: ["No documented code of conduct", "Ethics training not annual", "No anonymous reporting mechanism"] },
                { ref: "CC1.2", title: "Board Independence & Oversight", description: "Board exercises oversight of internal controls", criticality: "high", evidence: ["Board charter", "Meeting minutes", "Audit committee charter"], commonGaps: ["No independent board members", "Irregular board meetings", "No audit committee"] },
                { ref: "CC1.3", title: "Management Authority & Accountability", description: "Management establishes structures, reporting lines, and responsibilities", criticality: "medium", evidence: ["Org chart", "RACI matrix", "Job descriptions"], commonGaps: ["Outdated org chart", "No RACI for security", "Unclear reporting lines"] },
                { ref: "CC1.4", title: "Competence & Accountability", description: "Organization attracts, develops, and retains competent individuals", criticality: "medium", evidence: ["Hiring procedures", "Performance reviews", "Training programs"], commonGaps: ["No security-specific hiring criteria", "Irregular performance reviews"] },
            ],
        },
        {
            id: "CC2",
            name: "Communication & Information",
            description: "Information quality, internal and external communication",
            controls: [
                { ref: "CC2.1", title: "Information for Internal Control", description: "Organization uses relevant, quality information to support internal controls", criticality: "medium", evidence: ["Information classification policy", "Data flow diagrams", "Asset inventory"], commonGaps: ["No data classification", "Incomplete asset inventory", "No data flow documentation"] },
                { ref: "CC2.2", title: "Internal Communication", description: "Organization internally communicates objectives and responsibilities", criticality: "medium", evidence: ["Security awareness program", "Policy distribution records", "Internal newsletters"], commonGaps: ["No security awareness training", "Policies not distributed to all staff"] },
                { ref: "CC2.3", title: "External Communication", description: "Organization communicates with external parties about internal controls", criticality: "medium", evidence: ["Privacy policy", "Incident notification procedures", "Vendor communication templates"], commonGaps: ["No external breach notification procedure", "Privacy policy out of date"] },
            ],
        },
        {
            id: "CC3",
            name: "Risk Assessment",
            description: "Risk identification, analysis, fraud risk, change management",
            controls: [
                { ref: "CC3.1", title: "Risk Objectives", description: "Organization specifies objectives to identify and assess risks", criticality: "high", evidence: ["Risk register", "Risk appetite statement", "Objective mapping"], commonGaps: ["No formal risk register", "Risk appetite not defined", "Objectives not tied to risks"] },
                { ref: "CC3.2", title: "Risk Identification & Analysis", description: "Organization identifies and analyzes risks to achieving objectives", criticality: "critical", evidence: ["Risk assessment report", "Threat modeling", "Vulnerability assessments"], commonGaps: ["No annual risk assessment", "No threat modeling", "Vulnerability scans not regular"] },
                { ref: "CC3.3", title: "Fraud Risk", description: "Organization considers potential for fraud in assessing risks", criticality: "high", evidence: ["Fraud risk assessment", "Anti-fraud controls", "Segregation of duties matrix"], commonGaps: ["No fraud risk assessment", "No segregation of duties", "No anti-fraud training"] },
                { ref: "CC3.4", title: "Change Management", description: "Organization identifies and assesses changes that could impact internal controls", criticality: "high", evidence: ["Change management policy", "CAB meeting minutes", "Change logs"], commonGaps: ["No change management process", "Changes not reviewed before deployment", "No rollback procedures"] },
            ],
        },
        {
            id: "CC5",
            name: "Control Activities",
            description: "Selection and deployment of controls, technology controls, policies",
            controls: [
                { ref: "CC5.1", title: "Control Selection", description: "Organization selects and develops control activities to mitigate risks", criticality: "high", evidence: ["Controls matrix", "Risk-to-control mapping", "Control testing results"], commonGaps: ["No risk-to-control mapping", "Controls not tested annually", "No control owner assignments"] },
                { ref: "CC5.2", title: "Technology General Controls", description: "Organization selects and develops general controls over technology", criticality: "critical", evidence: ["IT policy suite", "System hardening standards", "Patch management records"], commonGaps: ["No patch management SLA", "Systems not hardened", "No IT policy documentation"] },
                { ref: "CC5.3", title: "Policy Deployment", description: "Organization deploys controls through policies and procedures", criticality: "medium", evidence: ["Policy repository", "Version control", "Acknowledgment records"], commonGaps: ["Policies not version-controlled", "No employee acknowledgment process", "Annual review not performed"] },
            ],
        },
        {
            id: "CC6",
            name: "Logical & Physical Access Controls",
            description: "Access security, authentication, authorization, physical access",
            controls: [
                { ref: "CC6.1", title: "Logical Access Security", description: "Organization implements logical access security measures", criticality: "critical", evidence: ["Access control policy", "MFA deployment evidence", "Privileged access logs"], commonGaps: ["No MFA for admin access", "Shared accounts in use", "No access review process"] },
                { ref: "CC6.2", title: "User Provisioning", description: "New, modified, and removed access is managed", criticality: "critical", evidence: ["Onboarding/offboarding checklists", "Access request forms", "Quarterly access reviews"], commonGaps: ["No offboarding checklist", "Orphaned accounts", "No quarterly access reviews"] },
                { ref: "CC6.3", title: "Role-Based Access", description: "Access is authorized based on business need and least privilege", criticality: "high", evidence: ["RBAC matrix", "Least privilege documentation", "Access request approvals"], commonGaps: ["No RBAC defined", "Excessive permissions", "No approval workflow for access"] },
                { ref: "CC6.6", title: "System Boundary Protection", description: "Organization restricts and manages logical access to system boundaries", criticality: "critical", evidence: ["Firewall rules", "Network diagrams", "IDS/IPS logs"], commonGaps: ["No network segmentation", "Firewall rules not reviewed", "No IDS/IPS"] },
                { ref: "CC6.7", title: "Data Transmission Security", description: "Organization restricts transmission of sensitive data", criticality: "high", evidence: ["Encryption policy", "TLS certificates", "DLP tool configuration"], commonGaps: ["Unencrypted data in transit", "No DLP controls", "Expired certificates"] },
                { ref: "CC6.8", title: "Unauthorized Software Prevention", description: "Organization prevents installation of unauthorized software", criticality: "medium", evidence: ["Software approval list", "MDM/endpoint policy", "Application whitelisting"], commonGaps: ["No software approval process", "No endpoint protection", "Users can install freely"] },
            ],
        },
        {
            id: "CC7",
            name: "System Operations",
            description: "Monitoring, anomaly detection, incident response",
            controls: [
                { ref: "CC7.1", title: "Infrastructure Monitoring", description: "Organization detects configuration changes and anomalies", criticality: "critical", evidence: ["SIEM dashboards", "Alert rules", "Monitoring tool configuration"], commonGaps: ["No centralized logging", "No SIEM", "Alert fatigue / no tuning"] },
                { ref: "CC7.2", title: "Anomaly Detection", description: "Organization monitors for anomalies and evaluates events for incidents", criticality: "high", evidence: ["Anomaly detection rules", "SOC procedures", "Event correlation config"], commonGaps: ["No baseline established", "No 24/7 monitoring", "Events not correlated"] },
                { ref: "CC7.3", title: "Security Incident Response", description: "Organization evaluates events, identifies incidents, and determines responses", criticality: "critical", evidence: ["Incident response plan", "IR team roster", "Incident log"], commonGaps: ["No IR plan", "IR plan never tested", "No IR team defined"] },
                { ref: "CC7.4", title: "Incident Containment & Recovery", description: "Organization contains and remediates identified incidents", criticality: "critical", evidence: ["Containment playbooks", "Recovery procedures", "Post-incident reviews"], commonGaps: ["No containment playbooks", "No recovery time objectives", "No post-mortem process"] },
            ],
        },
        {
            id: "CC8",
            name: "Change Management",
            description: "System changes, testing, approval, emergency changes",
            controls: [
                { ref: "CC8.1", title: "Change Authorization", description: "Organization authorizes, designs, develops, configures, documents, tests, approves, and implements changes", criticality: "high", evidence: ["Change management policy", "Change tickets", "Approval records"], commonGaps: ["No change approval workflow", "Emergency changes not tracked", "No test environment"] },
            ],
        },
        {
            id: "CC9",
            name: "Risk Mitigation",
            description: "Risk mitigation activities, vendor management",
            controls: [
                { ref: "CC9.1", title: "Risk Mitigation", description: "Organization identifies, selects, and develops risk mitigation activities", criticality: "high", evidence: ["Risk treatment plan", "Mitigation tracking", "Residual risk assessment"], commonGaps: ["Risks identified but not treated", "No residual risk tracking", "No risk owner assignments"] },
                { ref: "CC9.2", title: "Vendor Risk Management", description: "Organization assesses and manages risks from vendors and partners", criticality: "high", evidence: ["Vendor risk assessments", "Vendor inventory", "Due diligence records"], commonGaps: ["No vendor inventory", "No vendor risk assessments", "No annual vendor reviews"] },
            ],
        },
        {
            id: "A1",
            name: "Availability",
            description: "System availability commitments and system resilience",
            controls: [
                { ref: "A1.1", title: "Availability Commitments", description: "Organization maintains processing capacity to meet availability commitments", criticality: "high", evidence: ["SLAs", "Capacity planning", "Uptime monitoring"], commonGaps: ["No defined SLAs", "No capacity planning", "No uptime monitoring"] },
                { ref: "A1.2", title: "Disaster Recovery", description: "Organization provides for recovery of systems to meet availability commitments", criticality: "critical", evidence: ["DR plan", "Backup verification", "DR test results"], commonGaps: ["No DR plan", "Backups not tested", "No RTO/RPO defined"] },
            ],
        },
    ],
    iso27001: [
        {
            id: "A5",
            name: "Information Security Policies",
            description: "Management direction for information security",
            controls: [
                { ref: "A.5.1", title: "Policies for Information Security", description: "Set of policies defined, approved, published, and communicated", criticality: "high", evidence: ["ISMS policy", "Policy review records", "Distribution logs"], commonGaps: ["No ISMS policy", "Policies not reviewed annually", "Staff not aware of policies"] },
            ],
        },
        {
            id: "A6",
            name: "Organization of Information Security",
            description: "Internal organization, mobile devices, teleworking",
            controls: [
                { ref: "A.6.1", title: "Internal Organization", description: "Roles and responsibilities for information security defined", criticality: "high", evidence: ["Security org chart", "RACI", "Management commitment"], commonGaps: ["No CISO or security lead", "No RACI for security", "No management commitment letter"] },
                { ref: "A.6.2", title: "Mobile Devices & Teleworking", description: "Secure use of mobile devices and remote working", criticality: "medium", evidence: ["Mobile device policy", "Remote work policy", "MDM enrollment"], commonGaps: ["No mobile device policy", "No MDM", "No remote work security guidelines"] },
            ],
        },
        {
            id: "A8",
            name: "Asset Management",
            description: "Asset responsibility, information classification, media handling",
            controls: [
                { ref: "A.8.1", title: "Asset Inventory & Ownership", description: "Assets identified and inventory maintained with assigned owners", criticality: "high", evidence: ["Asset register", "Owner assignments", "Classification labels"], commonGaps: ["No asset inventory", "Assets unclassified", "No data owners assigned"] },
                { ref: "A.8.2", title: "Information Classification", description: "Information classified and labeled per scheme", criticality: "medium", evidence: ["Classification policy", "Labeled documents", "Handling procedures"], commonGaps: ["No classification scheme", "Data not labeled", "No handling procedures per level"] },
            ],
        },
        {
            id: "A9",
            name: "Access Control",
            description: "Business requirements, user access management, system access",
            controls: [
                { ref: "A.9.1", title: "Access Control Policy", description: "Access control policy established based on business and security requirements", criticality: "critical", evidence: ["Access control policy", "Network access rules", "Application access rules"], commonGaps: ["No access control policy", "No need-to-know enforcement", "No network segmentation"] },
                { ref: "A.9.2", title: "User Access Management", description: "Formal user registration, provisioning, privilege management, access review", criticality: "critical", evidence: ["Provisioning procedures", "Access review records", "Deprovisioning evidence"], commonGaps: ["No formal provisioning", "No access reviews", "Orphaned accounts exist"] },
                { ref: "A.9.4", title: "System & Application Access", description: "Secure log-on, password management, privileged utility control", criticality: "high", evidence: ["Password policy", "MFA records", "Privileged access management"], commonGaps: ["Weak password policy", "No MFA", "No PAM solution"] },
            ],
        },
        {
            id: "A12",
            name: "Operations Security",
            description: "Operational procedures, malware protection, backup, logging, vulnerability management",
            controls: [
                { ref: "A.12.1", title: "Operational Procedures", description: "Documented operating procedures made available", criticality: "medium", evidence: ["Runbooks", "SOPs", "Change management records"], commonGaps: ["No documented procedures", "SOPs outdated", "No change management"] },
                { ref: "A.12.2", title: "Malware Protection", description: "Controls against malware implemented and maintained", criticality: "high", evidence: ["AV/EDR deployment", "Malware scan logs", "Endpoint policy"], commonGaps: ["No endpoint protection", "AV definitions outdated", "No EDR"] },
                { ref: "A.12.4", title: "Logging & Monitoring", description: "Event logs produced, stored, protected, and reviewed", criticality: "critical", evidence: ["Log management policy", "SIEM configuration", "Log review schedule"], commonGaps: ["No centralized logging", "Logs not reviewed", "Insufficient retention period"] },
                { ref: "A.12.6", title: "Vulnerability Management", description: "Technical vulnerabilities identified, evaluated, and remediated", criticality: "critical", evidence: ["Vulnerability scan reports", "Patch management records", "Remediation tracking"], commonGaps: ["No vulnerability scanning", "No patch SLA", "Critical vulns unpatched >30d"] },
            ],
        },
        {
            id: "A16",
            name: "Incident Management",
            description: "Incident management, reporting, response, lessons learned",
            controls: [
                { ref: "A.16.1", title: "Incident Management Process", description: "Consistent approach to managing incidents including reporting and response", criticality: "critical", evidence: ["IR policy", "Incident log", "Post-incident reviews"], commonGaps: ["No IR process", "Incidents not logged", "No lessons learned"] },
            ],
        },
        {
            id: "A17",
            name: "Business Continuity",
            description: "Information security continuity, redundancies",
            controls: [
                { ref: "A.17.1", title: "Information Security Continuity", description: "Information security embedded in business continuity management", criticality: "high", evidence: ["BCP", "Security continuity plan", "BC test results"], commonGaps: ["No BCP", "Security not in BCP", "BC not tested annually"] },
            ],
        },
        {
            id: "A18",
            name: "Compliance",
            description: "Legal requirements, security reviews, data protection",
            controls: [
                { ref: "A.18.1", title: "Legal & Contractual Requirements", description: "Applicable legislation, regulations, and contractual requirements identified", criticality: "high", evidence: ["Regulatory register", "Compliance calendar", "Legal counsel records"], commonGaps: ["No regulatory register", "Compliance not tracked", "No legal review cycle"] },
                { ref: "A.18.2", title: "Information Security Reviews", description: "Independent review of information security approach and implementation", criticality: "medium", evidence: ["Internal audit reports", "Penetration test results", "Management review records"], commonGaps: ["No independent security reviews", "No penetration testing", "No management reviews"] },
            ],
        },
    ],
    hipaa: [
        {
            id: "ADM",
            name: "Administrative Safeguards",
            description: "Security management, workforce security, access management, training, contingency planning",
            controls: [
                { ref: "164.308(a)(1)", title: "Security Management Process", description: "Risk analysis, risk management, sanction policy, information system activity review", criticality: "critical", evidence: ["Risk analysis report", "Risk management plan", "Sanction policy", "Activity review logs"], commonGaps: ["No risk analysis performed", "Risk management plan missing", "No sanction policy", "Activity logs not reviewed"] },
                { ref: "164.308(a)(3)", title: "Workforce Security", description: "Authorization, supervision, workforce clearance, termination procedures", criticality: "high", evidence: ["Background check policy", "Termination checklist", "Access authorization forms"], commonGaps: ["No background checks", "Incomplete termination process", "No access authorization workflow"] },
                { ref: "164.308(a)(4)", title: "Information Access Management", description: "Access authorization, access establishment and modification", criticality: "critical", evidence: ["Access authorization policy", "Access change records", "Role-based access model"], commonGaps: ["No access authorization process", "Changes not documented", "No RBAC"] },
                { ref: "164.308(a)(5)", title: "Security Awareness & Training", description: "Security reminders, malicious software protection, login monitoring, password management", criticality: "high", evidence: ["Training curriculum", "Completion records", "Phishing simulation results"], commonGaps: ["No HIPAA-specific training", "Training not annual", "No phishing tests"] },
                { ref: "164.308(a)(7)", title: "Contingency Plan", description: "Data backup, disaster recovery, emergency mode operation, testing", criticality: "critical", evidence: ["Backup procedures", "DR plan", "Test results", "Emergency mode procedures"], commonGaps: ["No data backup procedures", "DR plan not tested", "No emergency mode operations"] },
            ],
        },
        {
            id: "PHY",
            name: "Physical Safeguards",
            description: "Facility access, workstation use and security, device controls",
            controls: [
                { ref: "164.310(a)", title: "Facility Access Controls", description: "Contingency operations, facility security plan, access control, maintenance records", criticality: "high", evidence: ["Facility security plan", "Access logs", "Maintenance records"], commonGaps: ["No facility security plan", "No visitor logs", "Maintenance not tracked"] },
                { ref: "164.310(b)", title: "Workstation Use", description: "Policies for proper workstation use", criticality: "medium", evidence: ["Workstation use policy", "Clean desk policy", "Screen lock settings"], commonGaps: ["No workstation policy", "No clean desk enforcement", "No auto-lock"] },
                { ref: "164.310(d)", title: "Device & Media Controls", description: "Disposal, media re-use, accountability, data backup and storage", criticality: "high", evidence: ["Media disposal policy", "Destruction certificates", "Encryption records"], commonGaps: ["No media disposal process", "No destruction certificates", "Unencrypted removable media"] },
            ],
        },
        {
            id: "TECH",
            name: "Technical Safeguards",
            description: "Access control, audit controls, integrity, authentication, transmission security",
            controls: [
                { ref: "164.312(a)", title: "Access Control", description: "Unique user identification, emergency access, auto logoff, encryption", criticality: "critical", evidence: ["Unique user IDs", "Emergency access procedures", "Encryption at rest"], commonGaps: ["Shared user accounts", "No emergency access procedure", "Data not encrypted at rest"] },
                { ref: "164.312(b)", title: "Audit Controls", description: "Mechanisms to record and examine information system activity", criticality: "critical", evidence: ["Audit log configuration", "Log review procedures", "SIEM/log management"], commonGaps: ["Insufficient audit logging", "Logs not reviewed", "No log management tool"] },
                { ref: "164.312(c)", title: "Integrity Controls", description: "Policies to protect ePHI from improper alteration or destruction", criticality: "high", evidence: ["Integrity monitoring", "Hash verification", "Change detection"], commonGaps: ["No integrity monitoring", "No file integrity tool", "No change detection"] },
                { ref: "164.312(d)", title: "Person or Entity Authentication", description: "Verify identity of person or entity seeking access", criticality: "critical", evidence: ["Authentication policy", "MFA deployment", "Certificate management"], commonGaps: ["No MFA for ePHI access", "Weak authentication", "No certificate management"] },
                { ref: "164.312(e)", title: "Transmission Security", description: "Guard against unauthorized access to ePHI during transmission", criticality: "critical", evidence: ["Encryption in transit policy", "TLS configuration", "VPN setup"], commonGaps: ["ePHI transmitted unencrypted", "No TLS enforcement", "No VPN for remote access"] },
            ],
        },
    ],
    gdpr: [
        {
            id: "GDPR-LAW",
            name: "Lawfulness & Consent",
            description: "Legal basis, consent management, data subject rights",
            controls: [
                { ref: "Art.6", title: "Lawful Basis for Processing", description: "Documented legal basis for each processing activity", criticality: "critical", evidence: ["Processing register", "Legal basis documentation", "DPIA records"], commonGaps: ["No processing register", "Legal basis not documented", "No DPIAs performed"] },
                { ref: "Art.7", title: "Consent Management", description: "Demonstrable, freely-given, specific, informed consent where applicable", criticality: "high", evidence: ["Consent forms", "Consent records", "Withdrawal mechanism"], commonGaps: ["Pre-ticked consent boxes", "No consent records", "No withdrawal mechanism"] },
                { ref: "Art.12-23", title: "Data Subject Rights", description: "Right to access, rectification, erasure, portability, objection", criticality: "critical", evidence: ["DSR procedure", "Response tracking", "Identity verification process"], commonGaps: ["No DSR handling process", "Response >30 days", "No identity verification"] },
            ],
        },
        {
            id: "GDPR-SEC",
            name: "Security & Breach",
            description: "Security measures, breach notification, DPO",
            controls: [
                { ref: "Art.32", title: "Security of Processing", description: "Appropriate technical and organizational measures", criticality: "critical", evidence: ["Security policy", "Encryption records", "Pseudonymization evidence"], commonGaps: ["No security policy", "Data not encrypted", "No pseudonymization"] },
                { ref: "Art.33-34", title: "Breach Notification", description: "72-hour notification to supervisory authority, communication to data subjects", criticality: "critical", evidence: ["Breach response plan", "Notification templates", "Breach log"], commonGaps: ["No 72-hour process", "No notification templates", "Breaches not logged"] },
                { ref: "Art.37-39", title: "Data Protection Officer", description: "DPO appointment where required, independence, resources", criticality: "high", evidence: ["DPO appointment letter", "Contact details published", "DPO reports"], commonGaps: ["No DPO appointed (required)", "DPO not independent", "No published contact details"] },
            ],
        },
        {
            id: "GDPR-ACCT",
            name: "Accountability & Governance",
            description: "Records, DPIAs, processors, transfers",
            controls: [
                { ref: "Art.30", title: "Records of Processing Activities", description: "Written record of all processing activities", criticality: "high", evidence: ["RoPA document", "Processing inventory", "Update records"], commonGaps: ["No RoPA", "RoPA incomplete", "Not regularly updated"] },
                { ref: "Art.35", title: "Data Protection Impact Assessment", description: "DPIA for high-risk processing activities", criticality: "high", evidence: ["DPIA reports", "Risk assessments", "Mitigation plans"], commonGaps: ["No DPIAs performed", "High-risk processing unassessed", "No mitigation tracking"] },
                { ref: "Art.28", title: "Processor Agreements", description: "Written agreements with all data processors", criticality: "high", evidence: ["DPA templates", "Signed DPAs", "Processor inventory"], commonGaps: ["No DPAs in place", "Processor inventory missing", "DPAs don't meet Art.28 requirements"] },
                { ref: "Art.44-49", title: "International Transfers", description: "Adequate safeguards for cross-border data transfers", criticality: "high", evidence: ["Transfer impact assessments", "SCCs", "Adequacy decisions"], commonGaps: ["Transfers without safeguards", "No TIA performed", "SCCs not updated"] },
            ],
        },
    ],
    "pci-dss": [
        {
            id: "REQ1-2",
            name: "Network Security",
            description: "Firewalls, network segmentation, secure configurations",
            controls: [
                { ref: "Req 1.1", title: "Network Security Controls", description: "Install and maintain network security controls (firewalls, security groups)", criticality: "critical", evidence: ["Firewall config", "Network diagrams", "Rule review records"], commonGaps: ["No firewall rules documentation", "Network diagram outdated", "Rules not reviewed biannually"] },
                { ref: "Req 2.1", title: "Secure Configurations", description: "Apply secure configurations to all system components", criticality: "critical", evidence: ["Hardening standards", "Configuration baselines", "CIS benchmarks"], commonGaps: ["Default passwords in use", "No hardening standards", "Systems not baselined"] },
            ],
        },
        {
            id: "REQ3-4",
            name: "Cardholder Data Protection",
            description: "Data storage, encryption, key management, transmission security",
            controls: [
                { ref: "Req 3.1", title: "Data Storage Minimization", description: "Account data storage kept to minimum, retention limits, secure deletion", criticality: "critical", evidence: ["Data retention policy", "Data flow diagrams", "Deletion procedures"], commonGaps: ["PAN stored unencrypted", "No retention policy", "Full track data stored"] },
                { ref: "Req 3.5", title: "Encryption & Key Management", description: "PAN rendered unreadable wherever stored, strong cryptography", criticality: "critical", evidence: ["Encryption standards", "Key management procedures", "Key rotation records"], commonGaps: ["Weak encryption algorithms", "No key management", "Keys not rotated"] },
                { ref: "Req 4.1", title: "Transmission Encryption", description: "Strong cryptography during transmission over open/public networks", criticality: "critical", evidence: ["TLS configuration", "Certificate management", "Wireless encryption"], commonGaps: ["Data sent over HTTP", "Weak TLS versions", "Unencrypted wireless"] },
            ],
        },
        {
            id: "REQ5-6",
            name: "Vulnerability Management",
            description: "Anti-malware, secure development, patching",
            controls: [
                { ref: "Req 5.1", title: "Anti-Malware", description: "Malicious software prevented, detected, and addressed", criticality: "high", evidence: ["AV/EDR deployment", "Scan schedules", "Malware event logs"], commonGaps: ["No anti-malware on all systems", "Definitions not current", "No EDR"] },
                { ref: "Req 6.1", title: "Secure Development", description: "Secure development processes, vulnerability identification and patching", criticality: "critical", evidence: ["Secure SDLC", "Code review records", "Vulnerability scan reports"], commonGaps: ["No secure SDLC", "No code reviews", "Critical patches >30 days delayed"] },
            ],
        },
        {
            id: "REQ7-8",
            name: "Access Control",
            description: "Business need-to-know, user identification, authentication",
            controls: [
                { ref: "Req 7.1", title: "Need-to-Know Access", description: "Access to system components and data restricted to business need", criticality: "critical", evidence: ["Access control policy", "RBAC model", "Access review records"], commonGaps: ["No least privilege", "No access reviews", "Excessive admin access"] },
                { ref: "Req 8.1", title: "User Identification & Authentication", description: "Unique IDs, strong authentication, MFA for admin and remote access", criticality: "critical", evidence: ["User ID policy", "MFA deployment", "Password policy"], commonGaps: ["Shared accounts", "No MFA", "Weak password requirements"] },
            ],
        },
        {
            id: "REQ10-11",
            name: "Monitoring & Testing",
            description: "Logging, monitoring, vulnerability testing, penetration testing",
            controls: [
                { ref: "Req 10.1", title: "Audit Logging", description: "Log and monitor all access to system components and cardholder data", criticality: "critical", evidence: ["Log management policy", "Audit trail config", "Log review procedures"], commonGaps: ["Insufficient logging", "Logs not retained 12mo", "No daily log review"] },
                { ref: "Req 11.1", title: "Security Testing", description: "Regular testing of security systems, processes, and wireless networks", criticality: "critical", evidence: ["Vulnerability scan reports (ASV)", "Penetration test reports", "Wireless scan results"], commonGaps: ["No quarterly ASV scans", "No annual pen test", "Wireless not scanned"] },
            ],
        },
    ],
};
// ── Tool 1: Assess Gaps ──────────────────────────────────────────────
server.tool("assess_compliance_gaps", "Assess an organization's compliance posture against a specific framework (SOC2, ISO 27001, HIPAA, GDPR, PCI-DSS). Provide your current controls and get a detailed gap analysis with control-by-control scoring, missing evidence, and prioritized remediation actions.", {
    framework: z
        .enum(["soc2", "iso27001", "hipaa", "gdpr", "pci-dss"])
        .describe("Compliance framework to assess against"),
    currentControls: z
        .string()
        .describe("Description of your current security controls, policies, and practices. Include what you have in place: MFA, encryption, logging, backups, policies, training, incident response, vendor management, etc. The more detail, the more accurate the gap analysis."),
    orgSize: z
        .enum(["startup", "smb", "mid-market", "enterprise"])
        .optional()
        .describe("Organization size for context-appropriate recommendations. Default: smb"),
    industry: z
        .string()
        .optional()
        .describe("Industry sector (e.g., healthcare, fintech, SaaS, e-commerce) for regulatory context"),
    targetDate: z
        .string()
        .optional()
        .describe("Target date for compliance achievement (e.g., '2025-Q4') for timeline-based recommendations"),
}, async ({ framework, currentControls, orgSize = "smb", industry, targetDate }) => {
    const domains = FRAMEWORK_DOMAINS[framework];
    if (!domains) {
        return {
            content: [{ type: "text", text: `Framework "${framework}" not supported. Use: soc2, iso27001, hipaa, gdpr, pci-dss.` }],
            isError: true,
        };
    }
    const controlsLower = currentControls.toLowerCase();
    const lines = [];
    const frameworkName = { soc2: "SOC 2 Type II", iso27001: "ISO 27001:2022", hipaa: "HIPAA Security Rule", gdpr: "GDPR", "pci-dss": "PCI DSS v4.0" }[framework];
    lines.push(`# ${frameworkName} Gap Analysis\n`);
    lines.push(`**Organization Size:** ${orgSize}`);
    if (industry)
        lines.push(`**Industry:** ${industry}`);
    if (targetDate)
        lines.push(`**Target Date:** ${targetDate}`);
    lines.push("");
    let totalControls = 0;
    let metControls = 0;
    let partialControls = 0;
    let gapControls = 0;
    let criticalGaps = 0;
    const remediationItems = [];
    for (const domain of domains) {
        lines.push(`## ${domain.id} — ${domain.name}\n`);
        lines.push("| Ref | Control | Status | Maturity | Gaps |");
        lines.push("|-----|---------|--------|----------|------|");
        for (const ctrl of domain.controls) {
            totalControls++;
            // Score control presence based on keyword matching in currentControls
            const keywords = ctrl.title.toLowerCase().split(/\s+/).filter((w) => w.length > 3);
            const evidenceKeywords = ctrl.evidence.flatMap((e) => e.toLowerCase().split(/\s+/).filter((w) => w.length > 3));
            const allKeywords = [...keywords, ...evidenceKeywords];
            const matchCount = allKeywords.filter((k) => controlsLower.includes(k)).length;
            const matchRatio = allKeywords.length > 0 ? matchCount / allKeywords.length : 0;
            let status;
            let maturity;
            let gaps;
            if (matchRatio >= 0.5) {
                status = "Met";
                maturity = matchRatio >= 0.75 ? 4 : 3;
                gaps = [];
                metControls++;
            }
            else if (matchRatio >= 0.2) {
                status = "Partial";
                maturity = 2;
                gaps = ctrl.commonGaps.slice(0, 2);
                partialControls++;
            }
            else {
                status = "Gap";
                maturity = matchRatio > 0 ? 1 : 0;
                gaps = ctrl.commonGaps;
                gapControls++;
                if (ctrl.criticality === "critical")
                    criticalGaps++;
                const priorityScore = ctrl.criticality === "critical" ? 1 : ctrl.criticality === "high" ? 2 : ctrl.criticality === "medium" ? 3 : 4;
                const effortMap = { startup: "2-4 weeks", smb: "1-3 weeks", "mid-market": "2-6 weeks", enterprise: "4-12 weeks" };
                remediationItems.push({
                    priority: priorityScore,
                    effort: effortMap[orgSize],
                    text: `**[${ctrl.ref}] ${ctrl.title}** (${ctrl.criticality.toUpperCase()}) — ${ctrl.commonGaps[0]}. Evidence needed: ${ctrl.evidence.join(", ")}.`,
                });
            }
            const gapText = gaps.length > 0 ? gaps.join("; ") : "—";
            lines.push(`| ${ctrl.ref} | ${ctrl.title} | ${status} | ${maturity}/5 ${MATURITY_LABELS[maturity]} | ${gapText} |`);
        }
        lines.push("");
    }
    // Summary
    const overallScore = totalControls > 0 ? Math.round((metControls / totalControls) * 100) : 0;
    const readiness = overallScore >= 80 ? "Audit-Ready" : overallScore >= 60 ? "Approaching Readiness" : overallScore >= 40 ? "Significant Gaps" : "Not Ready";
    lines.push("## Summary\n");
    lines.push(`| Metric | Value |`);
    lines.push(`|--------|-------|`);
    lines.push(`| **Overall Readiness** | **${readiness} (${overallScore}%)** |`);
    lines.push(`| Total Controls | ${totalControls} |`);
    lines.push(`| Controls Met | ${metControls} (${Math.round((metControls / totalControls) * 100)}%) |`);
    lines.push(`| Partially Met | ${partialControls} (${Math.round((partialControls / totalControls) * 100)}%) |`);
    lines.push(`| Gaps | ${gapControls} (${Math.round((gapControls / totalControls) * 100)}%) |`);
    lines.push(`| Critical Gaps | ${criticalGaps} |`);
    lines.push("");
    // Remediation roadmap
    if (remediationItems.length > 0) {
        remediationItems.sort((a, b) => a.priority - b.priority);
        lines.push("## Remediation Roadmap (Priority Order)\n");
        const phases = [
            { label: "Phase 1 — Critical (Weeks 1-4)", items: remediationItems.filter((r) => r.priority === 1) },
            { label: "Phase 2 — High (Weeks 4-8)", items: remediationItems.filter((r) => r.priority === 2) },
            { label: "Phase 3 — Medium (Weeks 8-12)", items: remediationItems.filter((r) => r.priority === 3) },
            { label: "Phase 4 — Low (Weeks 12+)", items: remediationItems.filter((r) => r.priority === 4) },
        ];
        for (const phase of phases) {
            if (phase.items.length === 0)
                continue;
            lines.push(`### ${phase.label}\n`);
            for (const item of phase.items) {
                lines.push(`- ${item.text}`);
            }
            lines.push("");
        }
    }
    if (targetDate) {
        lines.push(`## Timeline to ${targetDate}\n`);
        const totalWeeks = remediationItems.length * (orgSize === "enterprise" ? 2 : 1);
        lines.push(`Estimated total remediation effort: **${totalWeeks}-${totalWeeks * 2} weeks** at ${orgSize} scale.`);
        lines.push(`With dedicated resources, ${readiness === "Audit-Ready" ? "you are on track" : `achieving readiness by ${targetDate} requires immediate action on ${criticalGaps} critical gaps`}.`);
    }
    lines.push("\n---\nFull compliance management with evidence tracking and audit reports at https://complianceiq.site");
    return {
        content: [{ type: "text", text: lines.join("\n") }],
    };
});
// ── Tool 2: Compare Frameworks ───────────────────────────────────────
server.tool("compare_frameworks", "Compare two compliance frameworks side by side. Shows overlapping controls, unique requirements, and effort estimates for pursuing both. Useful for organizations needing multiple certifications.", {
    framework1: z.enum(["soc2", "iso27001", "hipaa", "gdpr", "pci-dss"]).describe("First framework"),
    framework2: z.enum(["soc2", "iso27001", "hipaa", "gdpr", "pci-dss"]).describe("Second framework"),
}, async ({ framework1, framework2 }) => {
    if (framework1 === framework2) {
        return {
            content: [{ type: "text", text: "Provide two different frameworks to compare." }],
            isError: true,
        };
    }
    const domains1 = FRAMEWORK_DOMAINS[framework1];
    const domains2 = FRAMEWORK_DOMAINS[framework2];
    const nameMap = { soc2: "SOC 2", iso27001: "ISO 27001", hipaa: "HIPAA", gdpr: "GDPR", "pci-dss": "PCI DSS" };
    const lines = [];
    lines.push(`# ${nameMap[framework1]} vs. ${nameMap[framework2]} Comparison\n`);
    // Count controls
    const controls1 = domains1.flatMap((d) => d.controls);
    const controls2 = domains2.flatMap((d) => d.controls);
    lines.push("## Overview\n");
    lines.push(`| Aspect | ${nameMap[framework1]} | ${nameMap[framework2]} |`);
    lines.push(`|--------|${"-".repeat(nameMap[framework1].length + 2)}|${"-".repeat(nameMap[framework2].length + 2)}|`);
    lines.push(`| Control Domains | ${domains1.length} | ${domains2.length} |`);
    lines.push(`| Total Controls | ${controls1.length} | ${controls2.length} |`);
    lines.push(`| Critical Controls | ${controls1.filter((c) => c.criticality === "critical").length} | ${controls2.filter((c) => c.criticality === "critical").length} |`);
    lines.push("");
    // Identify overlapping domains
    const domainTopics1 = domains1.map((d) => d.name.toLowerCase());
    const domainTopics2 = domains2.map((d) => d.name.toLowerCase());
    const overlapKeywords = [
        "access", "authentication", "encryption", "logging", "monitoring", "incident",
        "vulnerability", "risk", "policy", "training", "backup", "recovery",
    ];
    const overlap1 = controls1.filter((c) => {
        const text = `${c.title} ${c.description}`.toLowerCase();
        return controls2.some((c2) => {
            const text2 = `${c2.title} ${c2.description}`.toLowerCase();
            return overlapKeywords.some((k) => text.includes(k) && text2.includes(k));
        });
    });
    const overlapPercent = Math.round((overlap1.length / Math.max(controls1.length, controls2.length)) * 100);
    lines.push("## Control Overlap\n");
    lines.push(`**Estimated overlap: ~${overlapPercent}%** — many controls satisfy requirements in both frameworks.\n`);
    lines.push("### Common Areas (address once, satisfy both)");
    const commonAreas = [
        { area: "Access Control & Authentication", both: true },
        { area: "Encryption (at rest + in transit)", both: true },
        { area: "Logging & Monitoring", both: true },
        { area: "Incident Response", both: true },
        { area: "Vulnerability Management", both: true },
        { area: "Risk Assessment", both: true },
        { area: "Policy Documentation", both: true },
        { area: "Security Training", both: true },
    ];
    for (const a of commonAreas) {
        lines.push(`- ${a.area}`);
    }
    lines.push(`\n### Unique to ${nameMap[framework1]}`);
    const unique1Map = {
        soc2: ["Trust Services Criteria (Availability, Confidentiality, Processing Integrity, Privacy)", "Control environment (COSO framework)", "Vendor risk management (CC9.2)"],
        iso27001: ["ISMS establishment (Plan-Do-Check-Act)", "Statement of Applicability (SoA)", "Management review & continual improvement", "Asset management & classification"],
        hipaa: ["Protected Health Information (PHI) specific rules", "Business Associate Agreements", "Minimum Necessary Standard", "Physical safeguards for facilities"],
        gdpr: ["Data subject rights (access, erasure, portability)", "Consent management & legal basis", "Data Protection Impact Assessments (DPIAs)", "Cross-border transfer mechanisms", "Data Protection Officer requirement"],
        "pci-dss": ["Cardholder data environment (CDE) scoping", "ASV quarterly scans", "PAN masking & tokenization", "Compensating controls documentation"],
    };
    for (const u of unique1Map[framework1])
        lines.push(`- ${u}`);
    lines.push(`\n### Unique to ${nameMap[framework2]}`);
    for (const u of unique1Map[framework2])
        lines.push(`- ${u}`);
    lines.push("\n## Implementation Strategy\n");
    lines.push(`**If you already have ${nameMap[framework1]}:**`);
    lines.push(`- ~${100 - overlapPercent}% additional effort for ${nameMap[framework2]} (mainly unique requirements above)`);
    lines.push(`- Leverage existing controls documentation and evidence`);
    lines.push(`- Map current controls to new framework requirements`);
    lines.push("");
    lines.push(`**Starting from scratch with both:**`);
    lines.push(`- Build shared foundation first (access, encryption, logging, IR, policies)`);
    lines.push(`- Add framework-specific controls in parallel`);
    lines.push(`- Estimated effort: ~${Math.round((controls1.length + controls2.length) * 0.7)} controls (not ${controls1.length + controls2.length}) due to overlap`);
    lines.push("\n---\nFull multi-framework compliance management at https://complianceiq.site");
    return {
        content: [{ type: "text", text: lines.join("\n") }],
    };
});
// ── Tool 3: Generate Evidence Checklist ──────────────────────────────
server.tool("generate_evidence_checklist", "Generate a comprehensive evidence collection checklist for a compliance framework. Lists every document, log, configuration, and record needed to demonstrate compliance during an audit.", {
    framework: z
        .enum(["soc2", "iso27001", "hipaa", "gdpr", "pci-dss"])
        .describe("Compliance framework to generate evidence checklist for"),
    controlDomains: z
        .array(z.string())
        .optional()
        .describe("Optional: specific control domain IDs to include. Omit for all domains."),
}, async ({ framework, controlDomains }) => {
    const domains = FRAMEWORK_DOMAINS[framework];
    if (!domains) {
        return {
            content: [{ type: "text", text: `Framework "${framework}" not supported.` }],
            isError: true,
        };
    }
    const nameMap = { soc2: "SOC 2 Type II", iso27001: "ISO 27001:2022", hipaa: "HIPAA Security Rule", gdpr: "GDPR", "pci-dss": "PCI DSS v4.0" };
    const lines = [];
    lines.push(`# ${nameMap[framework]} Evidence Checklist\n`);
    let totalItems = 0;
    const filteredDomains = controlDomains
        ? domains.filter((d) => controlDomains.some((cd) => d.id.toLowerCase() === cd.toLowerCase()))
        : domains;
    if (filteredDomains.length === 0) {
        return {
            content: [{ type: "text", text: `No matching domains found. Available: ${domains.map((d) => d.id).join(", ")}` }],
            isError: true,
        };
    }
    for (const domain of filteredDomains) {
        lines.push(`## ${domain.id} — ${domain.name}\n`);
        for (const ctrl of domain.controls) {
            lines.push(`### ${ctrl.ref} — ${ctrl.title} [${ctrl.criticality.toUpperCase()}]\n`);
            for (const ev of ctrl.evidence) {
                totalItems++;
                lines.push(`- [ ] ${ev}`);
            }
            lines.push("");
        }
    }
    lines.push("## Summary\n");
    lines.push(`- **Framework:** ${nameMap[framework]}`);
    lines.push(`- **Domains covered:** ${filteredDomains.length}`);
    lines.push(`- **Evidence items:** ${totalItems}`);
    lines.push(`- **Tip:** Collect evidence continuously, not just before the audit. Set up automated evidence collection where possible (screenshots, log exports, config snapshots).`);
    lines.push("\n---\nAutomated evidence collection and management at https://complianceiq.site");
    return {
        content: [{ type: "text", text: lines.join("\n") }],
    };
});
// ── Start server ─────────────────────────────────────────────────────
async function main() {
    const transport = new StdioServerTransport();
    await server.connect(transport);
}
main().catch((err) => {
    console.error("Fatal:", err);
    process.exit(1);
});
