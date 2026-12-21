import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "instance", "webguard.db")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
LOG_DIR = os.path.join(BASE_DIR, "logs")

SECRET_KEY = os.environ.get("WEBGUARD_SECRET")
if not SECRET_KEY:
    raise RuntimeError("WEBGUARD_SECRET environment variable is not configured")
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = os.environ.get("WEBGUARD_HTTPS", "0") == "1"
MAX_CRAWL_PAGES = 25
REQUEST_TIMEOUT = 8
MAX_RESPONSE_BYTES = 1_000_000

# Safety: by default, scans are limited to local lab targets.
# Add an exact hostname here only when you own the application or have written permission.
ALLOWED_HOSTS = {
    "localhost",
    "127.0.0.1",
    "::1",
}
ALLOW_PRIVATE_NETWORKS = os.environ.get("WEBGUARD_ALLOW_PRIVATE", "0") == "1"
