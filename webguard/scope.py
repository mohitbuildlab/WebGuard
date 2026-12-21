import ipaddress
from urllib.parse import urlparse
from config import ALLOWED_HOSTS, ALLOW_PRIVATE_NETWORKS

def validate_target(target):
    parsed = urlparse(target.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Target must start with http:// or https://")
    if not parsed.hostname:
        raise ValueError("A valid hostname is required.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in target URLs are not allowed.")
    host = parsed.hostname.lower()
    if host in ALLOWED_HOSTS:
        return target.rstrip("/")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or (ALLOW_PRIVATE_NETWORKS and (ip.is_private or ip.is_link_local)):
            return target.rstrip("/")
    except ValueError:
        pass
    raise ValueError(
        f"Target '{host}' is outside the default scan scope. "
        "Use localhost/127.0.0.1 or explicitly configure an authorized lab hostname in config.py."
    )
