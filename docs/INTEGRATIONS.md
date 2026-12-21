# Optional tool integrations

WebGuard core works with Python packages only. External tools are optional and must be installed separately.

## Docker + OWASP Juice Shop
```powershell
docker compose up -d
docker compose ps
```
Target: `http://127.0.0.1:3000`. Stop: `docker compose down`.

## OWASP ZAP Baseline
Install Docker Desktop and start it. Then:
```powershell
python run_tools.py zap --url http://127.0.0.1:3000
```
The wrapper uses the official ZAP stable container and creates JSON/HTML reports under `reports/`. Docker networking differs by OS; if `--network host` cannot reach the target on Windows Docker Desktop, run ZAP Desktop manually or use a shared Docker network and follow the ZAP documentation.

## Semgrep SAST
Install Semgrep using its official installation guide, confirm `semgrep --version`, then:
```powershell
python run_tools.py semgrep --path .
```

## OWASP Dependency-Check
Install the Dependency-Check CLI and make `dependency-check` available on PATH:
```powershell
python run_tools.py dependency-check --path .
```
First run may take time while vulnerability data is downloaded.

## Nmap / Nikto
Install Nmap and Nikto separately and add their executables to PATH:
```powershell
python run_tools.py nmap
python run_tools.py nikto --url http://127.0.0.1:3000
```
Packaged wrappers are restricted to localhost.

## Burp Suite
Set Burp Proxy listener to a local port (commonly 8080), configure the browser to use it, browse the lab app, and save sanitized request/response evidence. Burp Community does not provide every automated scanner feature. Do not export secrets or real user data.

## Splunk HEC
Set environment variables in the terminal before running a Python integration:
```powershell
$env:SPLUNK_HEC_URL="https://127.0.0.1:8088"
$env:SPLUNK_HEC_TOKEN="YOUR-HEC-TOKEN"
```
Use a dedicated test token and verify TLS. Do not put tokens in source code. ELK/Graylog can ingest JSON events through their own supported HTTP/log input endpoints; configure those separately.

## CI/CD
A sample GitHub Actions workflow runs unit tests and a basic dependency audit. Configure repository secrets and policy thresholds before using it in a real pipeline.
