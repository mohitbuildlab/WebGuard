
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from reportlab.lib.units import mm


def build_pdf(scan, findings, security_tools=None, metadata=None):
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=16 * mm,
        leftMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm
    )

    styles = getSampleStyleSheet()

    small = ParagraphStyle(
        "Small",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10,
        wordWrap="CJK"
    )

    def safe(value):
        return escape(str(value if value is not None else "N/A"))

    def make_table(rows, widths):
        table = Table(rows, colWidths=widths, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243B53")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 5),
            ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke)
        ]))
        return table

    story = [
        Paragraph(
            "WebGuard – Web Application Risk Assessment",
            styles["Title"]
        ),
        Paragraph(f"<b>Target:</b> {safe(scan.get('target'))}", styles["Normal"]),
        Paragraph(f"<b>Scan started:</b> {safe(scan.get('started_at'))}", styles["Normal"]),
        Paragraph(
            f"<b>Status:</b> {safe(scan.get('status'))} | "
            f"<b>Pages checked:</b> {safe(scan.get('pages_checked'))} | "
            f"<b>Findings:</b> {safe(scan.get('findings_count'))}",
            styles["Normal"]
        ),
        Spacer(1, 8 * mm),
        Paragraph("Automated Security Tool Results", styles["Heading2"])
    ]

    # Automated security tool results
    security_tools = security_tools or {}

    semgrep = security_tools.get("semgrep", {})
    pip_audit = security_tools.get("pip_audit", {})
    pip_audit_environment = security_tools.get(
        "pip_audit_environment", {}
    )
    dependency_check = security_tools.get("dependency_check", {})

    tool_rows = [
        ["Security Tool", "Status", "Results"],
        [
            "Semgrep (SAST)",
            safe(semgrep.get("status", "Not run")),
            Paragraph(
                f"Findings: {safe(semgrep.get('findings', 0))}<br/>"
                f"Errors: {safe(semgrep.get('errors', 0))}",
                small
            )
        ],
        [
            "pip-audit (requirements.txt)",
            safe(pip_audit.get("status", "Not run")),
            Paragraph(
                f"Packages checked: {safe(pip_audit.get('packages', 0))}<br/>"
                f"Vulnerabilities: {safe(pip_audit.get('vulnerabilities', 0))}",
                small
            )
        ],
        [
            "pip-audit (Full Environment)",
            safe(pip_audit_environment.get("status", "Not run")),
            Paragraph(
                f"Affected packages: "
                f"{safe(pip_audit_environment.get('affected_packages', 0))}<br/>"
                f"Advisory entries: "
                f"{safe(pip_audit_environment.get('vulnerabilities', 0))}<br/>"
                f"<i>Environment-level findings; application exposure "
                f"not confirmed.</i>",
                small
            )
        ],
        [
            "OWASP Dependency-Check",
            safe(dependency_check.get("status", "Not run")),
            Paragraph(
                f"Dependencies: "
                f"{safe(dependency_check.get('dependencies', 0))}<br/>"
                f"Vulnerable dependencies: "
                f"{safe(dependency_check.get('vulnerable_dependencies', 0))}",
                small
            )
        ]
    ]

    story.append(make_table(
        tool_rows,
        [48 * mm, 42 * mm, 88 * mm]
    ))
    story.append(Spacer(1, 8 * mm))

    # Security configuration and HTTP security headers
    story.append(Paragraph(
        "Security Configuration / HTTP Security Headers",
        styles["Heading2"]
    ))

    hardening = (metadata or {}).get("hardening", [])
    endpoint_count = len(hardening) if isinstance(hardening, list) else 0

    control_order = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "HTTPS"
    ]

    control_results = {}

    if isinstance(hardening, list):
        for endpoint in hardening:
            if not isinstance(endpoint, dict):
                continue

            checks = endpoint.get("checks", [])
            if not isinstance(checks, list):
                continue

            for check in checks:
                if not isinstance(check, dict):
                    continue

                control = check.get("control")
                if not control:
                    continue

                control_results.setdefault(control, []).append(check)

    if not control_results:
        story.append(Paragraph(
            "No security configuration metadata was recorded for this scan.",
            styles["BodyText"]
        ))
    else:
        header_rows = [[
            "Security Control",
            "Overall Result",
            "Coverage",
            "Recommendation"
        ]]

        severity_priority = {
            "Critical": 0,
            "High": 1,
            "Fail": 2,
            "Review": 3,
            "Warning": 4,
            "Pass": 5,
            "N/A": 6
        }

        for control in control_order:
            checks = control_results.get(control, [])
            if not checks:
                continue

            severity_counts = {}
            status_counts = {}

            for check in checks:
                severity = str(check.get("severity", "Unknown"))
                status = str(check.get("status", "unknown"))

                severity_counts[severity] = severity_counts.get(severity, 0) + 1
                status_counts[status] = status_counts.get(status, 0) + 1

            overall = min(
                severity_counts,
                key=lambda value: severity_priority.get(value, 99)
            )

            status_summary = "; ".join(
                f"{status}: {count}"
                for status, count in sorted(status_counts.items())
            )

            result_text = f"{safe(overall)}<br/>{safe(status_summary)}"

            recommendations = list(dict.fromkeys(
                str(check.get("recommendation", ""))
                for check in checks
                if check.get("recommendation")
            ))

            recommendation = (
                recommendations[0]
                if recommendations
                else "No recommendation recorded."
            )

            coverage_text = f"{len(checks)} / {endpoint_count} endpoints"

            header_rows.append([
                Paragraph(safe(control), small),
                Paragraph(result_text, small),
                Paragraph(safe(coverage_text), small),
                Paragraph(safe(recommendation), small)
            ])

        story.append(make_table(
            header_rows,
            [38 * mm, 36 * mm, 30 * mm, 74 * mm]
        ))

        story.append(Spacer(1, 3 * mm))
        story.append(Paragraph(
            "Results are consolidated across discovered endpoints. "
            "Pass means the header was observed; it does not confirm that "
            "the policy value is fully secure. HSTS is not applicable to "
            "plain HTTP responses.",
            small
        ))

    story.append(Spacer(1, 8 * mm))

    # Assessment findings
    story.append(Paragraph("Assessment Findings", styles["Heading2"]))

    if not findings:
        story.append(Paragraph(
            "No findings were recorded by the enabled checks. "
            "This does not prove the application is secure.",
            styles["Normal"]
        ))

    for item in findings:
        story.append(Paragraph(
            f"{safe(item.get('severity'))} – "
            f"{safe(item.get('title'))} "
            f"(score: {safe(item.get('score'))})",
            styles["Heading3"]
        ))

        story.append(Paragraph(
            f"<b>Category:</b> {safe(item.get('category'))}<br/>"
            f"<b>Location:</b> {safe(item.get('url'))}",
            styles["BodyText"]
        ))

        story.append(Paragraph(
            f"<b>Description:</b> {safe(item.get('description'))}",
            styles["BodyText"]
        ))

        story.append(Paragraph(
            f"<b>Evidence:</b> {safe(item.get('evidence'))}",
            styles["BodyText"]
        ))

        story.append(Paragraph(
            f"<b>Remediation:</b> {safe(item.get('remediation'))}",
            styles["BodyText"]
        ))

        story.append(Spacer(1, 4 * mm))

    story.append(Spacer(1, 5 * mm))

    story.append(Paragraph(
        "Limitations: WebGuard performs a limited set of automated "
        "checks. The inventory records discovered HTML pages, forms, "
        "input fields and linked resources; it is not a complete API "
        "security test. Manual validation and authorized authenticated "
        "testing may be required. HSTS is applicable to HTTPS deployments, "
        "not plain HTTP localhost. A clean scan is not a guarantee of "
        "security. Dependency-Check results must be interpreted according "
        "to the dependencies actually analyzed.",
        styles["Italic"]
    ))

    doc.build(story)

    buffer.seek(0)
    return buffer
