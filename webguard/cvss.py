"""CVSS v3.1 base score calculator for supplied vectors (educational implementation)."""
import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}

def _roundup(value):
    return math.ceil(value * 10 - 1e-10) / 10

def calculate_cvss31(vector):
    """Calculate CVSS 3.1 base score from a complete CVSS:3.1 vector string."""
    parts = vector.split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError("Vector must start with CVSS:3.1")
    metrics = {}
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"Invalid metric: {part}")
        k, v = part.split(":", 1)
        metrics[k] = v
    required = {"AV","AC","PR","UI","S","C","I","A"}
    if set(metrics) != required:
        raise ValueError("Vector must include AV, AC, PR, UI, S, C, I and A exactly once.")
    if metrics["AV"] not in AV or metrics["AC"] not in AC or metrics["UI"] not in UI:
        raise ValueError("Invalid AV, AC or UI value.")
    if metrics["S"] not in ("U","C") or any(metrics[k] not in CIA for k in ("C","I","A")):
        raise ValueError("Invalid scope or impact metric.")
    pr_map = PR_U if metrics["S"] == "U" else PR_C
    if metrics["PR"] not in pr_map:
        raise ValueError("Invalid privileges required value.")
    exploitability = 8.22 * AV[metrics["AV"]] * AC[metrics["AC"]] * pr_map[metrics["PR"]] * UI[metrics["UI"]]
    isc = 1 - ((1-CIA[metrics["C"]]) * (1-CIA[metrics["I"]]) * (1-CIA[metrics["A"]]))
    if metrics["S"] == "U":
        impact = 6.42 * isc
    else:
        impact = 7.52 * (isc - 0.029) - 3.25 * ((isc - 0.02) ** 15)
    if impact <= 0:
        score = 0.0
    elif metrics["S"] == "U":
        score = _roundup(min(impact + exploitability, 10))
    else:
        score = _roundup(min(1.08 * (impact + exploitability), 10))
    severity = ("None" if score == 0 else "Low" if score <= 3.9 else
                "Medium" if score <= 6.9 else "High" if score <= 8.9 else "Critical")
    return {"vector": vector, "base_score": score, "severity": severity,
            "exploitability_subscore": round(exploitability, 2),
            "impact_subscore": round(impact, 2)}
