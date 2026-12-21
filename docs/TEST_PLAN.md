# WebGuard controlled lab test plan

Use only the local OWASP Juice Shop lab or another application you own / are authorized to test.

## A. Reconnaissance
1. Start Juice Shop at `http://127.0.0.1:3000`.
2. In WebGuard, run a scan against that URL.
3. Review discovered same-origin pages, response headers and common-path observations.
4. Record forms, API paths and parameters observed in browser developer tools or ZAP.

## B. DAST / OWASP ZAP
Run `python run_tools.py zap --url http://127.0.0.1:3000`.
Review `reports/zap-report.html` and JSON. ZAP Baseline is primarily passive; do not interpret it as a full active penetration test.
For deeper active scanning, configure ZAP manually against your lab target, review its scope, and use the ZAP UI. Export results and retain evidence.

## C. SAST / dependency checks
- `python run_tools.py semgrep --path .` (requires Semgrep CLI)
- `python run_tools.py dependency-check --path .` (requires OWASP Dependency-Check CLI)
Review output, tool versions and false positives.

## D. API security checklist
For each API route, record:
- HTTP method, path, parameters and content type
- Authentication required?
- Authorization checked server-side for every object?
- Does changing an object ID expose another user's data (IDOR/BOLA)?
- Are input schemas and size limits enforced?
- Are error messages free of secrets and stack traces?
- Are rate limits and pagination limits present?
Use two test accounts in a dedicated lab when checking authorization. Do not use real customer data.

## E. Common risk scenarios
- SQL injection: verify parameterized queries and use ZAP/manual lab tests.
- XSS: check context-aware output encoding and CSP; use harmless marker strings in lab.
- Broken access control / IDOR: compare access to two test users' own records; never access real users' records.
- CSRF: review state-changing endpoints, anti-CSRF controls and SameSite cookie behavior.
- File upload: verify extension/MIME/content validation, size limits, random names and storage outside web root.
- Command injection: review unsafe shell invocation; do not execute destructive commands.
- Weak authentication/session fixation: test session rotation, MFA, lockout/rate limits and cookie flags with test accounts.

## F. Logs and SIEM
Upload `sample_data/sample_access.log` in Log Analysis. These are synthetic examples. Review pattern matches and false positives. For Splunk HEC, set environment variables and send sanitized events only.

## G. Remediation and retest
For every confirmed issue: preserve request/response evidence, document business impact, assign owner and due date, apply fix, repeat the same test, and record Pass/Fail with date and tester.
