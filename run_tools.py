"""WebGuard optional tool runner. Examples: python run_tools.py status"""
import argparse, json, os
from webguard.integrations import (
    tool_status,
    run_semgrep,
    run_pip_audit,
    run_dependency_check,
    run_nmap_local,
    run_nikto_local,
    zap_baseline
)

p = argparse.ArgumentParser(description="Run optional WebGuard security integrations.")
p.add_argument(
    "tool",
    choices=[
        "status",
        "semgrep",
        "pip-audit",
        "dependency-check",
        "nmap",
        "nikto",
        "zap"
    ]
)
p.add_argument("--path", default=".")
p.add_argument("--url", default="http://127.0.0.1:3000")
args = p.parse_args()
if args.tool == "status":
    result = tool_status()
elif args.tool == "semgrep":
    result = run_semgrep(args.path)
elif args.tool == "pip-audit":
    result = run_pip_audit(args.path)
elif args.tool == "dependency-check":
    result = run_dependency_check(args.path, "reports/dependency-check")
elif args.tool == "nmap":
    result = run_nmap_local()
elif args.tool == "nikto":
    result = run_nikto_local(args.url)
else:
    result = zap_baseline(args.url, "reports/zap-report.json")
print(json.dumps(result, indent=2))
