# Risk Acceptance & Justification
Educational Port Scanner Application

---

## Purpose of This Document

This document records the **explicit acceptance and justification of known
security risks** in this application.

The intent is to ensure:
- Transparency
- Correct usage
- Prevention of accidental misuse
- Clear distinction between educational and production security standards

---

## Environment Assumptions (Non-Negotiable)

All risk acceptance decisions below assume **ALL** of the following:

- Closed sandbox environment
- No internet access
- No external network routing
- Only known test machines (e.g., 5 lab VMs)
- Only authorized users (students/instructors)
- No real credentials or production data
- Educational / training use only

If **any** of these assumptions change, this document is invalid.

---

## Critical Risks — Accepted or Documented

---

### Critical Risk 2: Default Administrative Credentials

**Description:**  
The application initializes with a default administrative account.

**Risk:**  
Predictable credentials could allow unauthorized administrative access.

**Justification for Acceptance:**  
- Environment is isolated and non-production  
- Users are known and supervised  
- Credentials are not reused anywhere else  
- Application is reset frequently in lab usage  

**Operational Controls:**  
- Change credentials before classroom use OR  
- Restrict application access to lab users only  

---

### Critical Risk 3: Hardcoded Demonstration Credentials (Probing Logic)

**Description:**  
Certain probe modules include hardcoded demonstration credentials (e.g., PRTG).

**Risk:**  
Hardcoded credentials would be unacceptable in production environments.

**Justification for Acceptance:**  
- Credentials are not real  
- No external or internet-accessible services exist  
- Used purely to demonstrate enumeration techniques  

**Operational Controls:**  
- Do not connect sandbox to external networks  
- Disable probe modules if environment scope changes  

---

### Critical Risk 5: SSRF-Style Internal HTTP Requests

**Description:**  
The scanner performs HTTP requests to scan targets for enumeration purposes.

**Risk:**  
In production, this would be classified as Server-Side Request Forgery (SSRF).

**Justification for Acceptance:**  
- Internal scanning is the primary educational objective  
- Targets are known, authorized lab machines  
- No access to metadata services or sensitive internal APIs  
- No internet or external routing exists  

**Operational Controls:**  
- Restrict scanning to sandbox IP ranges  
- Do not expose application to untrusted users  

---

### Critical Risk 7: Active Service Enumeration (SMB/DNS/Protocol Probing)

**Description:**  
The scanner performs protocol-level probing for service identification.

**Risk:**  
Active enumeration may be intrusive in real-world networks.

**Justification for Acceptance:**  
- Demonstrates real-world reconnaissance techniques  
- Targets are purpose-built test machines  
- No third-party systems are affected  

**Operational Controls:**  
- Scan only lab-authorized hosts  
- Reset test machines as needed  

---

## High Risks — Accepted or Documented

---

### High Risk 1: Limited Per-User Scan Restrictions

**Description:**  
Users may initiate multiple scans without strict quotas.

**Risk:**  
Resource exhaustion could occur in unrestricted environments.

**Justification for Acceptance:**  
- Small number of concurrent users  
- Limited number of target machines  
- Educational experimentation is encouraged  

**Operational Controls:**  
- Instructor supervision  
- Restart application if needed  

---

### High Risk 2: Thread-Based Scan Execution

**Description:**  
Scanning operations are handled using Python threads.

**Risk:**  
Thread exhaustion or performance degradation is possible.

**Justification for Acceptance:**  
- Simple concurrency model aids learning  
- Load is predictable and limited  

**Operational Controls:**  
- Avoid large port ranges during lessons  
- Monitor host resource usage  

---

### High Risk 5: Verbose Logging

**Description:**  
Application logs include detailed scan and user activity information.

**Risk:**  
Sensitive information could be logged in production scenarios.

**Justification for Acceptance:**  
- Logs are used as a teaching aid  
- No sensitive or real data is present  
- Logs are stored locally  

**Operational Controls:**  
- Clear logs after sessions  
- Do not export logs outside sandbox  

---

## Risks Explicitly NOT Accepted

The following are **never acceptable**, even in a sandbox:

- Internet exposure
- Production deployment
- Real credential usage
- Debug mode enabled
- Untrusted user access

---

## Final Statement

All accepted risks are **intentional**, **documented**, and **context-dependent**.

This application prioritizes **educational value and transparency** over
production hardening and must be treated accordingly.