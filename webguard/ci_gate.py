
"""CI security gate for WebGuard and Semgrep JSON reports."""

import json
import sys
from pathlib import Path

SEVERITY_ORDER = {
    "INFO": 0,
    "LOW": 1,
    "WARNING": 2,
    "MEDIUM": 2,
    "ERROR": 3,
    "HIGH": 3,
    "CRITICAL": 4,
}

SEMGREP_SEVERITY_MAP = {
    "INFO": "Info",
    "WARNING": "Medium",
    "ERROR": "High",
}


def load_findings(path):
    """Load findings from WebGuard or Semgrep JSON."""
    report_path = Path(path)

    with report_path.open(encoding="utf-8") as file:
        data = json.load(file)

    if isinstance(data, list):
        return data

    if not isinstance(data, dict):
        raise ValueError("Unsupported JSON report format.")

    # WebGuard report format
    if isinstance(data.get("findings"), list):
        return data["findings"]

    # Semgrep report format
    if isinstance(data.get("results"), list):
        findings = []

        for result in data["results"]:
            extra = result.get("extra", {})
            raw_severity = str(
                extra.get("severity", "INFO")
            ).upper()

            findings.append({
                "severity": SEMGREP_SEVERITY_MAP.get(
                    raw_severity, "Info"
                ),
                "title": result.get(
                    "check_id", "Semgrep finding"
                ),
                "message": extra.get("message", ""),
                "path": result.get("path", ""),
                "line": result.get("start", {}).get("line"),
            })

        return findings

    return []


def main(path, threshold="High"):
    threshold = threshold.upper()

    if threshold not in SEVERITY_ORDER:
        print(f"Invalid threshold: {threshold}")
        return 2

    try:
        findings = load_findings(path)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"Unable to read security report: {error}")
        return 2

    minimum = SEVERITY_ORDER[threshold]

    bad = [
        item for item in findings
        if SEVERITY_ORDER.get(
            str(item.get("severity", "INFO")).upper(), 0
        ) >= minimum
    ]

    print(
        f"CI security gate: {len(bad)} finding(s) "
        f"at or above {threshold}"
    )

    for item in bad:
        print(
            f"- {item.get('severity')}: "
            f"{item.get('title')}"
        )

        if item.get("path"):
            print(f"  File: {item['path']}")

        if item.get("line"):
            print(f"  Line: {item['line']}")

    if bad:
        print("RESULT: FAILED")
        return 1

    print("RESULT: PASSED")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(
            "Usage: python webguard/ci_gate.py "
            "REPORT.json [Info|Low|Medium|High|Critical]"
        )
        sys.exit(2)

    sys.exit(
        main(
            sys.argv[1],
            sys.argv[2] if len(sys.argv) > 2 else "High"
        )
    )
