import os
import json
from webguard.scan_metadata import collect_scan_metadata, load_scan_metadata
from flask_wtf.csrf import CSRFProtect
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, jsonify
from config import SECRET_KEY, REPORT_DIR, LOG_DIR
from webguard.db import init_db, create_scan, finish_scan, save_findings, dashboard_data, get_scan, add_log, recent_logs
from webguard.scope import validate_target
from webguard.scanner import scan_target
from webguard.log_analysis import analyze_lines
from webguard.reporting import build_pdf
from webguard.threat_model import threat_register
from webguard.integrations import tool_status, import_zap_json

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
from config import SESSION_COOKIE_HTTPONLY, SESSION_COOKIE_SAMESITE, SESSION_COOKIE_SECURE

app.config["SESSION_COOKIE_HTTPONLY"] = SESSION_COOKIE_HTTPONLY
app.config["SESSION_COOKIE_SAMESITE"] = SESSION_COOKIE_SAMESITE
app.config["SESSION_COOKIE_SECURE"] = SESSION_COOKIE_SECURE

csrf = CSRFProtect(app)
os.makedirs(REPORT_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)
init_db()

def get_security_tool_summary():
    """Read SAST and dependency audit reports."""

    summary = {
        "semgrep": {
            "status": "Not run",
            "findings": 0,
            "errors": 0
        },
        "pip_audit": {
            "status": "Not run",
            "packages": 0,
            "vulnerabilities": 0
        },
        "pip_audit_environment": {
            "status": "Not run",
            "affected_packages": 0,
            "vulnerabilities": 0
        },
        "dependency_check": {
            "status": "Not run",
            "dependencies": 0,
            "vulnerable_dependencies": 0
        }
    }

    report_files = {
        "semgrep": "semgrep-results.json",
        "pip_audit": os.path.join(
            "pip-audit", "pip-audit-report.json"
        ),
        "pip_audit_environment": "pip-audit-environment.json",
        "dependency_check": os.path.join(
            "dependency-check", "dependency-check-report.json"
        )
    }

    for tool, filename in report_files.items():
        path = os.path.join(REPORT_DIR, filename)

        if not os.path.isfile(path):
            continue

        try:
            with open(path, "r", encoding="utf-8") as file:
                report = json.load(file)

            if tool == "semgrep":
                findings = len(report.get("results", []))
                errors = len(report.get("errors", []))

                summary[tool].update({
                    "status": (
                        "Completed" if errors == 0
                        else "Completed with warnings"
                    ),
                    "findings": findings,
                    "errors": errors
                })

            elif tool in ("pip_audit", "pip_audit_environment"):
                dependencies = report.get("dependencies", [])

                affected = [
                    item for item in dependencies
                    if item.get("vulns")
                ]

                vulnerabilities = sum(
                    len(item.get("vulns", []))
                    for item in dependencies
                )

                if tool == "pip_audit":
                    summary[tool].update({
                        "status": "Completed",
                        "packages": len(dependencies),
                        "vulnerabilities": vulnerabilities
                    })
                else:
                    summary[tool].update({
                        "status": "Completed",
                        "affected_packages": len(affected),
                        "vulnerabilities": vulnerabilities
                    })

            elif tool == "dependency_check":
                dependencies = report.get("dependencies", [])

                vulnerable = sum(
                    1 for item in dependencies
                    if item.get("vulnerabilities")
                )

                summary[tool].update({
                    "status": (
                        "Completed" if dependencies
                        else "No dependency data"
                    ),
                    "dependencies": len(dependencies),
                    "vulnerable_dependencies": vulnerable
                })

        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            summary[tool]["status"] = "Report error"

    return summary


@app.after_request
def add_security_headers(response):
    """Add security headers to every Flask response."""

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "base-uri 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "img-src 'self' data:; "
        "style-src 'self'; "
        "script-src 'self'"
    )

    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"

    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"

    # Prevent sensitive HTML pages from being cached
    if response.mimetype == "text/html":
        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, private"
        )
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"

    return response


@app.route("/")
def index():
    return render_template(
        "dashboard.html",
        data=dashboard_data(),
        security_tools=get_security_tool_summary()
    )

@app.route("/scan", methods=["GET", "POST"])
def scan():
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        try:
            target = validate_target(target)
            scan_id = create_scan(target)
            add_log("scanner", "INFO", f"Scan started for {target}")
            try:
                pages, resources, findings = scan_target(target)

                collect_scan_metadata(pages, scan_id, resources=resources, target=target)

                save_findings(scan_id, findings)
                finish_scan(scan_id, len(pages), len(findings))
                add_log("scanner", "INFO", f"Scan {scan_id} completed; {len(findings)} finding(s)")
                flash(f"Scan completed. {len(findings)} finding(s) recorded.", "success")
            except Exception as exc:
                finish_scan(scan_id, 0, 0, "failed")
                add_log("scanner", "ERROR", str(exc))
                flash(f"Scan failed: {exc}", "error")
            return redirect(url_for("scan_detail", scan_id=scan_id))
        except ValueError as exc:
            flash(str(exc), "error")
    return render_template("scan.html")

@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    scan_record, findings = get_scan(scan_id)

    if not scan_record:
        flash("Scan not found.", "error")
        return redirect(url_for("index"))

    metadata = load_scan_metadata(scan_id)

    return render_template(
        "findings.html",
        scan=scan_record,
        findings=findings,
        metadata=metadata
    )

@app.route("/logs", methods=["GET", "POST"])
def logs():
    summary = []
    if request.method == "POST":
        uploaded = request.files.get("logfile")
        if not uploaded or not uploaded.filename:
            flash("Choose a .log or .txt file first.", "error")
        else:
            try:
                content = uploaded.read(2_000_000).decode("utf-8", errors="replace")
                lines = content.splitlines()
                findings, summary = analyze_lines(lines)
                scan_id = create_scan(f"Log analysis: {uploaded.filename}")
                save_findings(scan_id, findings)
                finish_scan(scan_id, len(lines), len(findings))
                add_log("log-analyzer", "INFO", f"Analyzed {len(lines)} lines from {uploaded.filename}")
                flash(f"Log analysis complete: {len(findings)} indicator(s) found.", "success")
                return redirect(url_for("scan_detail", scan_id=scan_id))
            except Exception as exc:
                flash(f"Could not analyze file: {exc}", "error")
    return render_template("logs.html", logs=recent_logs(), summary=summary)

@app.route("/report/<int:scan_id>.pdf")
def pdf_report(scan_id):
    scan_record, findings = get_scan(scan_id)

    if not scan_record:
        flash("Scan not found.", "error")
        return redirect(url_for("index"))

    metadata = load_scan_metadata(scan_id)

    pdf = build_pdf(
        scan_record,
        findings,
        security_tools=get_security_tool_summary(),
        metadata=metadata
    )

    return send_file(
        pdf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"webguard-scan-{scan_id}.pdf"
    )

@app.route("/threat-model")
def threat_model_view():
    return render_template("threat_model.html", model=threat_register(), tools=tool_status())

@app.route("/api/threat-model")
def api_threat_model():
    return jsonify(threat_register())

@app.route("/api/dashboard")
def api_dashboard():
    return jsonify(dashboard_data())

@app.route("/import-zap", methods=["POST"])
def import_zap():
    report_path = os.path.join(REPORT_DIR, "zap-report.json")

    if not os.path.isfile(report_path):
        flash("ZAP JSON report not found. Run the ZAP scan first.", "error")
        return redirect(url_for("index"))

    try:
        findings = import_zap_json(report_path)

        # Remove duplicate findings from the same report
        unique_findings = {}
        for item in findings:
            key = (item["title"], item["url"], item["evidence"])
            unique_findings[key] = item

        findings = list(unique_findings.values())

        scan_id = create_scan("OWASP ZAP: Local WebGuard")
        save_findings(scan_id, findings)

        pages_checked = len({
            item["url"] for item in findings if item["url"]
        })

        finish_scan(scan_id, pages_checked, len(findings))

        add_log(
            "zap-import",
            "INFO",
            f"Imported {len(findings)} ZAP finding(s)"
        )

        flash(
            f"ZAP report imported successfully: {len(findings)} finding(s).",
            "success"
        )

        return redirect(url_for("scan_detail", scan_id=scan_id))

    except Exception as exc:
        add_log("zap-import", "ERROR", str(exc))
        flash(f"ZAP import failed: {exc}", "error")
        return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
