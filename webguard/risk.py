SEVERITY_SCORE = {"Critical": 9.5, "High": 8.0, "Medium": 5.5, "Low": 3.0, "Info": 0.0}

def make_finding(title, category, severity, url, description, evidence, remediation):
    return {
        "title": title,
        "category": category,
        "severity": severity,
        "score": SEVERITY_SCORE.get(severity, 0.0),
        "url": url,
        "description": description,
        "evidence": evidence,
        "remediation": remediation,
    }

def severity_from_context(severity):
    return severity if severity in SEVERITY_SCORE else "Info"
