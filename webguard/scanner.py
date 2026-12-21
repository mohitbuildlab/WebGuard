
import re
import socket
import ssl
from collections import deque
from html.parser import HTMLParser
from urllib.parse import (
    urljoin, urlparse, urldefrag, urlsplit, urlunsplit
)

import requests

from config import MAX_CRAWL_PAGES
from webguard.safe_http import safe_get
from webguard.risk import make_finding


SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "Medium",
        "A Content-Security-Policy header was not observed."
    ),
    "Strict-Transport-Security": (
        "Medium",
        "HTTP Strict Transport Security was not observed."
    ),
    "X-Content-Type-Options": (
        "Low",
        "The browser MIME-sniffing protection header was not observed."
    ),
    "X-Frame-Options": (
        "Low",
        "Clickjacking protection via X-Frame-Options was not observed."
    ),
    "Referrer-Policy": (
        "Low",
        "A Referrer-Policy header was not observed."
    ),
}

SENSITIVE_PATHS = [
    "/.env", "/.git/HEAD", "/debug", "/server-status", "/actuator",
    "/actuator/health", "/swagger", "/openapi.json", "/phpinfo.php"
]


def canonicalize_url(url):
    """Normalize URLs to avoid duplicate entries."""
    url, _ = urldefrag(url)
    parts = urlsplit(url)

    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    path = parts.path or "/"

    return urlunsplit((scheme, netloc, path, parts.query, ""))


class LinkParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        for key in ("href", "src", "action"):
            value = attrs.get(key)

            if value:
                self.links.append(value)


def _same_origin(base, candidate):
    a = urlparse(base)
    b = urlparse(candidate)

    return (
        a.scheme.lower(),
        a.netloc.lower()
    ) == (
        b.scheme.lower(),
        b.netloc.lower()
    )


def _get(session, url, base_url=None):
    """Fetch a URL using WebGuard's bounded, redirect-safe HTTP helper."""
    return safe_get(
        session,
        url,
        base_url=base_url or url
    )


def crawl(session, target, max_pages=MAX_CRAWL_PAGES):

    target = canonicalize_url(target)

    queue = deque([target])
    visited = set()
    html_pages = set()
    resources = set()

    while queue and len(visited) < max_pages:

        url = canonicalize_url(queue.popleft())

        if url in visited:
            continue

        visited.add(url)

        try:
            response = _get(session, url, base_url=target)

            content_type = response.headers.get(
                "Content-Type", ""
            ).lower()

            if "text/html" not in content_type:
                resources.add(url)
                continue

            html_pages.add(url)

            parser = LinkParser()
            parser.feed(response.text)

            for link in parser.links:

                candidate = urljoin(response.url, link)
                candidate = canonicalize_url(candidate)

                if (
                    _same_origin(target, candidate)
                    and candidate not in visited
                    and urlparse(candidate).scheme in ("http", "https")
                ):
                    queue.append(candidate)

        except requests.RequestException:
            continue

    return sorted(html_pages), sorted(resources)


def scan_target(target):

    findings = []

    session = requests.Session()

    session.headers.update({
        "User-Agent": "WebGuard-Security-Assessment/1.0"
    })

    pages, resources = crawl(session, target)

    if not pages:
        raise RuntimeError(
            "No pages could be reached. Check that the lab application is running."
        )

    checked_server_origins = set()

    for url in pages:

        try:
            response = _get(session, url, base_url=target)

            is_https = response.url.lower().startswith("https://")

            for header, (severity, message) in SECURITY_HEADERS.items():

                # HSTS is checked only on HTTPS responses.
                if header == "Strict-Transport-Security" and not is_https:
                    continue

                if header not in response.headers:

                    findings.append(make_finding(
                        f"Missing {header}",
                        "Security Misconfiguration",
                        severity,
                        response.url,
                        message,
                        f"Response did not include '{header}'.",
                        f"Configure {header} at the web server or application layer. "
                        "Choose a policy appropriate to the application and test it before deployment."
                    ))

            server = response.headers.get("Server")

            parsed_url = urlparse(response.url)

            origin = (
                f"{parsed_url.scheme}://{parsed_url.netloc}"
            ).lower()

            # One server-banner finding per website origin.
            if server and origin not in checked_server_origins:

                checked_server_origins.add(origin)

                findings.append(make_finding(
                    "Server banner disclosed",
                    "Information Disclosure",
                    "Info",
                    origin,
                    "The response discloses a server software banner.",
                    f"Server: {server}",
                    "Consider minimizing version details in response headers and keep server software patched."
                ))

            if (
                response.url.startswith("http://")
                and urlparse(target).hostname not in (
                    "localhost", "127.0.0.1", "::1"
                )
            ):

                findings.append(make_finding(
                    "Application served over HTTP",
                    "Transport Security",
                    "High",
                    response.url,
                    "The tested page is served without HTTPS.",
                    f"Final response URL: {response.url}",
                    "Enable HTTPS with a valid certificate and redirect HTTP requests to HTTPS."
                ))

            for cookie in response.cookies:

                cookie_text = str(cookie)
                missing = []

                if not cookie.secure:
                    missing.append("Secure")

                if (
                    not cookie.has_nonstandard_attr("HttpOnly")
                    and "httponly" not in cookie_text.lower()
                ):
                    missing.append("HttpOnly (not observable)")

                if missing:

                    findings.append(make_finding(
                        "Review session cookie attributes",
                        "Session Management",
                        "Low",
                        response.url,
                        "A cookie was observed without all expected security attributes.",
                        f"Cookie name: {cookie.name}; review: {', '.join(missing)}",
                        "Set Secure on HTTPS cookies, HttpOnly for session cookies, and an appropriate SameSite value."
                    ))

        except requests.RequestException as exc:

            findings.append(make_finding(
                "Page request failed",
                "Availability / Configuration",
                "Info",
                url,
                "The crawler could not retrieve this page.",
                str(exc)[:300],
                "Confirm the endpoint is expected to be reachable and review server logs."
            ))

    # Check common sensitive paths.
    # HTTP 200 is only a manual-review signal.
    parsed_target = urlparse(target)

    origin = (
        f"{parsed_target.scheme}://{parsed_target.netloc}"
    )

    for path in SENSITIVE_PATHS:

        test_url = urljoin(origin, path)

        try:
            r = _get(session, test_url, base_url=target)

            if r.status_code == 200:

                findings.append(make_finding(
                    "Review potentially sensitive endpoint",
                    "Exposure / Misconfiguration",
                    "Medium",
                    test_url,
                    "A commonly sensitive path returned HTTP 200. This may be a legitimate page or a soft-404; manual verification is required.",
                    f"HTTP {r.status_code}; Content-Type: {r.headers.get('Content-Type', 'not provided')}",
                    "Verify that the endpoint does not expose secrets, source control metadata, diagnostics, or operational details. Restrict or remove it if unnecessary."
                ))

        except requests.RequestException:
            pass

    # Remove exact duplicate findings.
    unique = {}

    for finding in findings:

        key = (
            finding["title"],
            finding["url"],
            finding["evidence"]
        )

        unique[key] = finding

    return pages, resources, list(unique.values())
