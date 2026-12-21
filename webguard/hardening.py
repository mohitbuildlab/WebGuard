
"""Read-only local hardening checks for common HTTP response headers."""

from webguard.scanner import SECURITY_HEADERS


def assess_headers(headers, is_https):

    results = []

    for header, (severity, description) in SECURITY_HEADERS.items():

        # HSTS is meaningful only over HTTPS.
        if header == "Strict-Transport-Security" and not is_https:

            results.append({
                "control": header,
                "status": "not-applicable",
                "severity": "N/A",
                "recommendation": (
                    "HSTS is evaluated only on HTTPS responses. "
                    "Enable HTTPS before assessing this control."
                )
            })

            continue

        present = header in headers

        results.append({
            "control": header,
            "status": "present" if present else "missing",
            "severity": severity if not present else "Pass",
            "recommendation": (
                description if not present
                else "Header observed; verify policy value is appropriate."
            )
        })

    results.append({
        "control": "HTTPS",
        "status": "enabled" if is_https else "not-confirmed",
        "severity": "Pass" if is_https else "Review",
        "recommendation": (
            "Use HTTPS for all authenticated and sensitive traffic."
        )
    })

    return results
