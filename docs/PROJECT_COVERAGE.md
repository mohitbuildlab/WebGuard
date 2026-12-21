# Original brief coverage matrix

| Requirement from project brief | WebGuard implementation / evidence |
|---|---|
| Recon: pages/endpoints | `webguard/scanner.py` bounded same-origin crawler |
| Parameters/forms/API inventory | `webguard/api_inventory.py`; inventory helper for HTML pages |
| Authentication/authorization/session review | Cookie observations; ZAP integration; manual authorization test plan below |
| DAST | Native passive HTTP checks + optional OWASP ZAP Baseline |
| SAST | Optional Semgrep integration via `run_tools.py semgrep` |
| Dependency scanning | Optional OWASP Dependency-Check integration |
| API security | API/form inventory; ZAP; manual API authorization checklist |
| SQLi/XSS/IDOR/CSRF/upload/command injection | Safe lab validation workflow via ZAP and documented manual test cases; not falsely claimed as detected by native passive scanner |
| CVSS | CVSS 3.1 base-vector calculator in `webguard/cvss.py` |
| OWASP risk rating / business impact | Finding fields and prioritization guidance in `docs/TEST_PLAN.md` |
| DFD / trust boundaries / STRIDE | `webguard/threat_model.py` |
| Nginx/Apache/application/auth logs | Upload log analysis in `webguard/log_analysis.py` |
| SIEM / Splunk | Optional Splunk HEC sender in `webguard/integrations.py`; ELK-compatible JSON event export can be added to pipeline |
| Secure headers / cookies | Native passive scanner and hardening assessment |
| Nmap / Nikto | Optional localhost-only wrappers in `run_tools.py` |
| Burp Suite | Capture with Burp and export findings; import through supported ZAP JSON or manually document Burp evidence |
| CI/CD | `webguard/ci_gate.py` and `.github/workflows/security-checks.yml` |
| Report / evidence / retest | SQLite findings, PDF report, `docs/REPORT_TEMPLATE.md`, retest checklist |

## Important scope note
Some items in the original brief are full professional assessment activities, not one-line automated checks. WebGuard includes workflows, tool integrations and report fields for them. A scanner cannot safely or reliably prove all business-logic issues without application-specific test cases and manual authorization-aware testing.
