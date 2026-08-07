# SENTRA Threat Model

SENTRA protects against modern, behavior-based API attacks. This document maps SENTRA's detection capabilities against the OWASP API Security Top 10 (2023) and MITRE ATT&CK frameworks.

## OWASP API Top 10 (2023) Coverage

| ID | Threat | Our Detector | Evidence | Mitigation | Status |
|---|---|---|---|---|---|
| API1 | Broken Object Level Authorization | `bola_ownership`, `resource_graph` | Ownership deviation, resource access outside user's object set | Block + quarantine token | ✅ Implemented |
| API2 | Broken Authentication | `token_validator`, `credential_abuse` | `alg=none`, expired, multi-IP replay, brute force | Reject token, rate limit | ✅ Implemented |
| API3 | Broken Object Property Level Authorization | `mass_assignment_check` | Forbidden field injection (role, balance) in PATCH/PUT | Alert + log | ✅ Implemented |
| API4 | Unrestricted Resource Consumption | `rate_analyzer`, `data_volume_check` | Abnormal request rate, pagination abuse, excessive data | Throttle + challenge | ✅ Implemented |
| API5 | Broken Function Level Authorization | `bfla_role_check` | Customer token on admin endpoints, privilege escalation | Block + alert | ✅ Implemented |
| API6 | Unrestricted Access to Sensitive Business Flows | `sequence_model`, `scraping_detector` | Abnormal API traversal patterns, systematic enumeration | Throttle + CAPTCHA | ✅ Implemented |
| API7 | Server Side Request Forgery (SSRF) | N/A | Not applicable for API gateway | N/A | ⚠️ Not in scope |
| API8 | Security Misconfiguration | N/A | Would require config scanning | N/A | ⚠️ Not in scope |
| API9 | Improper Inventory Management | N/A | Would require API catalogue | Planned | 📝 Future |
| API10 | Unsafe Consumption of APIs | N/A | Downstream API trust | N/A | ⚠️ Not in scope |

## MITRE ATT&CK Mapping

SENTRA's detectors map directly to several MITRE ATT&CK tactics and techniques:

- **T1212: Exploitation for Credential Access**
  - Detector: `credential_abuse`
- **T1566: Phishing / T1111: Two-Factor Authentication Interception**
  - Detector: `token_validator` (multi-IP replay detection)
- **T1003: OS Credential Dumping (API context)**
  - Detector: `bola_ownership` (mass data exfiltration)
- **T1589: Gather Victim Identity Information**
  - Detector: `scraping_detector`, `sequence_model` (systematic enumeration)
- **T1068: Exploitation for Privilege Escalation**
  - Detector: `bfla_role_check`, `mass_assignment_check`
- **T1499: Endpoint Denial of Service**
  - Detector: `rate_analyzer`, `data_volume_check`

## What We Do NOT Cover

Naming gaps reads as maturity. SENTRA intentionally does not address the following areas:
- **SSRF (Server-Side Request Forgery):** Best handled at the network level or within the application itself.
- **Supply Chain Attacks:** SENTRA observes runtime traffic; it does not scan dependencies or CI/CD pipelines.
- **Security Misconfiguration (API8):** Configuration management and vulnerability scanning are orthogonal to runtime API protection.
- **Unsafe Consumption of Downstream APIs (API10):** We focus on incoming requests, not how the upstream service trusts third-party integrations.

## Detection Methodology

Traditional WAFs rely on static signature matching (e.g., regex patterns for SQLi/XSS), which fails against logic flaws like BOLA.

SENTRA employs **behavioral identity profiling**:
1. **Identify the Actor:** Tie every request to an authenticated entity (JWT, Session).
2. **Build a Profile:** Monitor the resources accessed, typical sequences, rate, and payload structure over time.
3. **Detect Anomalies:** Flag deviations from established baselines (e.g., user accessing another user's object ID, navigating APIs out of order) rather than matching against static payloads.
