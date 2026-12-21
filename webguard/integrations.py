"""Optional local security-tool integrations. Each integration reports unavailable tools clearly."""
import json, os, shutil, subprocess, time, sys
from pathlib import Path
import requests


def tool_status():
    names = [
        "docker", "nmap", "nikto", "semgrep",
        "dependency-check", "zap-cli", "zap.sh", "zap.bat"
    ]

    status = {name: shutil.which(name) for name in names}

    # Check Semgrep inside the active Python environment
    semgrep_path = Path(sys.executable).parent / "semgrep"
    if not status["semgrep"] and semgrep_path.exists():
        status["semgrep"] = str(semgrep_path)

    # Check pip-audit inside the active Python environment
    pip_audit_path = Path(sys.executable).parent / "pip-audit"
    status["pip-audit"] = (
        str(pip_audit_path) if pip_audit_path.exists() else None
    )

    return status


def run_command(command, timeout=180, cwd=None):
    exe = shutil.which(command[0])
    if not exe:
        return {"available":False,"command":command[0],"error":"Tool not found on PATH. Install it and follow docs/INTEGRATIONS.md."}
    try:
        p = subprocess.run(command, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return {"available":True,"returncode":p.returncode,"stdout":p.stdout[-12000:],"stderr":p.stderr[-5000:]}
    except subprocess.TimeoutExpired:
        return {"available":True,"error":f"Timed out after {timeout} seconds."}


def run_semgrep(project_path):
    """Run Semgrep SAST scan on the project."""

    semgrep_path = shutil.which("semgrep")

    if not semgrep_path:
        candidate = Path(sys.executable).parent / "semgrep"

        if candidate.exists():
            semgrep_path = str(candidate)

    if not semgrep_path:
        return {
            "available": False,
            "error": "Semgrep executable not found."
        }

    Path("reports").mkdir(parents=True, exist_ok=True)

    report_path = Path("reports/semgrep-results.json")

    command = [
        semgrep_path,
        "scan",
        "--config", "auto",
	"--exclude-rule", "python.django.security.django-no-csrf-token.django-no-csrf-token",
        "--json",
        "--exclude", "reports",
        "--exclude", "templates",
        "--exclude", ".venv",
        "--exclude", "__pycache__",
        "--output", str(report_path),
        project_path
    ]

    return run_command(command, timeout=300)


def run_pip_audit(project_path, output_dir="reports/pip-audit"):
    """Audit Python dependencies listed in requirements.txt."""

    requirements = Path(project_path) / "requirements.txt"

    if not requirements.exists():
        return {
            "available": False,
            "error": "requirements.txt not found."
        }

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    report_path = Path(output_dir) / "pip-audit-report.json"

    cmd = [
        sys.executable,
        "-m", "pip_audit",
        "-r", str(requirements),
        "-f", "json"
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300
        )

        report_path.write_text(
            result.stdout,
            encoding="utf-8"
        )

        return {
            "available": True,
            "returncode": result.returncode,
            "stdout": result.stdout[-12000:],
            "stderr": result.stderr[-5000:],
            "report_json": str(report_path)
        }

    except subprocess.TimeoutExpired:
        return {
            "available": True,
            "error": "pip-audit scan timed out."
        }


def run_dependency_check(project_path, output_dir):
    """Scan Python requirements using OWASP Dependency-Check."""

    exe = (
        shutil.which("dependency-check")
        or shutil.which("dependency-check.sh")
        or shutil.which("dependency-check.bat")
    )

    if not exe:
        return {
            "available": False,
            "error": "OWASP Dependency-Check CLI not found."
        }

    api_key = os.environ.get("NVD_API_KEY")

    if not api_key:
        return {
            "available": False,
            "error": "NVD_API_KEY is missing. Configure your NVD API key first."
        }

    requirements = Path(project_path).resolve() / "requirements.txt"

    if not requirements.is_file():
        return {
            "available": False,
            "error": "requirements.txt not found."
        }

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    cmd = [
        exe,
        "--enableExperimental",
        "--project", "WebGuard",
        "--scan", str(requirements),
        "--format", "JSON",
        "--out", str(Path(output_dir).resolve()),
        "--nvdApiKey", api_key
    ]

    result = run_command(cmd, timeout=900)

    result["report_json"] = str(
        Path(output_dir).resolve() / "dependency-check-report.json"
    )

    return result



def run_nmap_local(host="127.0.0.1"):
    # Deliberately narrow to localhost; user must separately authorize other hosts.
    if host not in ("127.0.0.1","localhost","::1"):
        return {"available":False,"error":"This integration is restricted to localhost in the packaged demo."}
    return run_command(["nmap","-sV","-T3","-oN","-","127.0.0.1"], timeout=180)

def run_nikto_local(url="http://127.0.0.1:3000"):
    if not url.startswith(("http://127.0.0.1","http://localhost","https://127.0.0.1","https://localhost")):
        return {"available":False,"error":"Nikto demo integration is restricted to localhost targets."}
    return run_command(["nikto","-host",url], timeout=300)

def zap_baseline(url, report_path):
    """Run OWASP ZAP baseline scan using the official Docker image against a local target."""
    if not url.startswith(("http://127.0.0.1","http://localhost","https://127.0.0.1","https://localhost")):
        return {"available":False,"error":"ZAP baseline demo is restricted to localhost targets."}
    if not shutil.which("docker"):
        return {"available":False,"error":"Docker is required. Install Docker Desktop and start it first."}
    Path(report_path).parent.mkdir(parents=True, exist_ok=True)
    cmd = ["docker","run","--rm","--network","host","-v",f"{str(Path(report_path).parent.resolve())}:/zap/wrk/:rw",
           "ghcr.io/zaproxy/zaproxy:stable","zap-baseline.py","-t",url,"-J","zap-report.json","-r","zap-report.html"]
    result = run_command(cmd, timeout=900)
    result["report_json"] = str(Path(report_path).parent / "zap-report.json")
    result["report_html"] = str(Path(report_path).parent / "zap-report.html")
    return result

def import_zap_json(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for site in data.get("site",[]):
        for alert in site.get("alerts",[]):
            risk = alert.get("riskdesc","Informational").split()[0].title()
            severity = risk if risk in ("High","Medium","Low") else "Info"
            for instance in alert.get("instances",[])[:20]:
                out.append({
                    "title":alert.get("name","ZAP alert"),
                    "category":alert.get("pluginid","OWASP ZAP"),
                    "severity":severity,
                    "url":instance.get("uri",site.get("@name","")),
                    "description":alert.get("desc","")[:2000],
                    "evidence":instance.get("evidence","")[:1000],
                    "remediation":alert.get("solution","Review the ZAP alert and validate manually.")[:2000],
                    "score":{"Critical":9.5,"High":8.0,"Medium":5.5,"Low":3.0,"Info":0.0}.get(severity,0.0)
                })
    return out

def send_splunk_hec(events, hec_url, token, index=None):
    if not hec_url or not token:
        return {"sent":0,"error":"Set SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN environment variables."}
    headers = {"Authorization":f"Splunk {token}"}
    sent = 0
    for event in events:
        payload = {"event":event}
        if index: payload["index"] = index
        response = requests.post(hec_url.rstrip("/")+"/services/collector/event", headers=headers, json=payload, timeout=10, verify=True)
        response.raise_for_status()
        sent += 1
    return {"sent":sent}
