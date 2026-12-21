# WebGuard – Web Application Risk Detection & Assessment System

WebGuard is an educational Python/Flask application for authorized web application security assessments. It crawls same-origin pages, reviews selected HTTP security controls, records findings in SQLite, analyzes uploaded web logs for suspicious patterns, and exports PDF reports.

## Features
- Local-lab target scope validation
- Same-origin page discovery (bounded crawl)
- HTTP security-header review
- Server banner observation
- Cookie attribute review (limited by what the HTTP client exposes)
- Common sensitive-path review (HTTP 200 is a manual-review indicator, not proof of exposure)
- SQLite scan history and findings
- Security log pattern analysis
- PDF report export
- Responsive dashboard

## Requirements
- Python 3.10 or later
- Windows, macOS or Linux
- Optional: Docker Desktop for a local training target

## Installation (Windows PowerShell)
```powershell
cd WebGuard
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Run a local target
For OWASP Juice Shop, if Docker is installed:
```powershell
docker run --rm -p 3000:3000 bkimminich/juice-shop
```
Then open WebGuard and scan `http://127.0.0.1:3000`.

## Scope and safety
By default, WebGuard accepts `localhost`, `127.0.0.1`, and `::1` only. The scanner is intended for applications you own or have explicit permission to test. Do not scan public websites without authorization. To add a specifically authorized lab hostname, add it to `ALLOWED_HOSTS` in `config.py`. Private-network IP scans require `WEBGUARD_ALLOW_PRIVATE=1` and should only be used in a controlled lab.

## Important limitations
- This is a starter assessment tool, not a replacement for a professional penetration test.
- The scanner currently performs passive HTTP configuration checks; it does not prove SQL injection, XSS, IDOR, CSRF, RCE, or authentication bypass.
- Sensitive-path HTTP 200 responses need manual inspection and may be soft-404 pages.
- Cookie flags are not always fully observable through the Python Requests cookie jar.
- The score shown is a simple prioritization score, not an official CVSS calculation.
- Log detections are pattern matches and can produce false positives.
- A scan with no findings does not prove the application is secure.

## Project structure
```text
WebGuard/
  app.py
  config.py
  requirements.txt
  webguard/
    db.py
    scope.py
    scanner.py
    risk.py
    log_analysis.py
    reporting.py
  templates/
  static/css/
  instance/
  reports/
  logs/
  tests/
```

## Troubleshooting
- `python` not found: install Python and enable “Add Python to PATH”, or use `py`.
- Port 5000 busy: change the port in `app.py`.
- Target unreachable: verify the lab app is running and accessible from the same machine.
- Scan rejected: check the target hostname against `ALLOWED_HOSTS` in `config.py`.


## Full project brief coverage
See `docs/PROJECT_COVERAGE.md` for a requirement-by-requirement matrix. Additional modules include:
- CVSS 3.1 vector calculator (`webguard/cvss.py`)
- DFD and STRIDE threat register (`webguard/threat_model.py`, `/threat-model`)
- API/form inventory helper (`webguard/api_inventory.py`)
- Optional ZAP, Semgrep, Dependency-Check, Nmap and Nikto wrappers (`webguard/integrations.py`)
- Splunk HEC sender (environment-variable based; secrets are not stored in code)
- CI security gate helper (`webguard/ci_gate.py`) and GitHub Actions workflow
- Controlled lab test plan, report template, and tool setup instructions in `docs/`

## Run automated tests
```powershell
python -m unittest discover -s tests -v
```
