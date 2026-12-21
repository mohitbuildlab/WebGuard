"""Generate a simple STRIDE threat register and DFD description for the sample architecture."""
DEFAULT_COMPONENTS = [
    {"name":"Browser / User","type":"external_entity","trust_boundary":"Internet / client"},
    {"name":"Web Application","type":"process","trust_boundary":"Application zone"},
    {"name":"REST API","type":"process","trust_boundary":"Application zone"},
    {"name":"SQLite / MySQL Database","type":"data_store","trust_boundary":"Data zone"},
    {"name":"Identity Provider","type":"external_entity","trust_boundary":"Identity zone"},
    {"name":"Log Collector / SIEM","type":"data_store","trust_boundary":"Monitoring zone"},
]
DEFAULT_FLOWS = [
    {"from":"Browser / User","to":"Web Application","data":"HTTPS requests, cookies, forms"},
    {"from":"Web Application","to":"REST API","data":"JSON requests and access tokens"},
    {"from":"REST API","to":"SQLite / MySQL Database","data":"Queries and records"},
    {"from":"Web Application","to":"Identity Provider","data":"Authentication / token validation"},
    {"from":"Web Application","to":"Log Collector / SIEM","data":"Application and authentication events"},
]
STRIDE = [
    ("Spoofing","Impersonation or stolen session","MFA, secure session cookies, identity verification"),
    ("Tampering","Unauthorized modification of requests or records","Server-side validation, integrity checks, parameterized queries"),
    ("Repudiation","Actions cannot be attributed to a user","Centralized timestamped audit logs and protected log storage"),
    ("Information Disclosure","Exposure of PII, tokens or secrets","Least privilege, encryption, redaction and access controls"),
    ("Denial of Service","Resource exhaustion or request flooding","Rate limits, quotas, timeouts and capacity monitoring"),
    ("Elevation of Privilege","User obtains higher privileges","Server-side authorization checks and role tests"),
]
def threat_register():
    rows = []
    for name, threat, control in STRIDE:
        rows.append({"category":name,"threat":threat,"assets":["credentials","session tokens","customer data","application availability"],"mitigation":control})
    return {"components":DEFAULT_COMPONENTS,"flows":DEFAULT_FLOWS,"trust_boundaries":sorted({x["trust_boundary"] for x in DEFAULT_COMPONENTS}),"stride":rows}
