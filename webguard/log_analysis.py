import re
from collections import Counter
from webguard.risk import make_finding

PATTERNS = [
    ("Possible SQL injection probe", re.compile(r"(\bunion\b.{0,30}\bselect\b|'\s*(or|and)\s+['\w]+\s*=\s*['\w]+|sleep\s*\()", re.I), "High"),
    ("Possible XSS probe", re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.I), "Medium"),
    ("Possible path traversal", re.compile(r"(\.\./|%2e%2e%2f|%252e%252e)", re.I), "High"),
    ("Possible command injection probe", re.compile(r"(;\s*(whoami|id|uname)|\|\s*(whoami|id))", re.I), "High"),
]

def analyze_lines(lines, source="uploaded-log"):
    findings = []
    counts = Counter()
    for number, line in enumerate(lines, start=1):
        for title, pattern, severity in PATTERNS:
            if pattern.search(line):
                counts[title] += 1
                findings.append(make_finding(
                    title, "Security Log Monitoring", severity, source,
                    "A log line matched a suspicious activity pattern. Pattern matches are indicators, not proof of exploitation.",
                    f"Line {number}: {line.strip()[:500]}",
                    "Correlate with request path, response status, authenticated user, source IP, and application events. Validate before blocking or declaring an incident."
                ))
    summary = [{"indicator": k, "matches": v} for k, v in counts.items()]
    return findings, summary
