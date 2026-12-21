"""Safety-focused HTTP GET helper for WebGuard."""

from urllib.parse import urljoin, urlsplit

import requests

from config import REQUEST_TIMEOUT, MAX_RESPONSE_BYTES
from webguard.scope import validate_target


USER_AGENT = "WebGuard-Security-Assessment/1.0"
MAX_REDIRECTS = 3


class SafeHTTPError(requests.RequestException):
    """Raised when a request violates WebGuard's HTTP safety rules."""


def _origin(url):
    """Return normalized scheme, hostname and effective port."""
    parsed = urlsplit(url)

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()

    try:
        port = parsed.port
    except ValueError as exc:
        raise SafeHTTPError("Invalid target port.") from exc

    if port is None:
        port = 443 if scheme == "https" else 80

    return scheme, host, port


def _validate_url(url):
    """Validate URL syntax and the currently configured scan scope."""
    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise SafeHTTPError("Only HTTP and HTTPS URLs are allowed.")

        if not parsed.hostname:
            raise SafeHTTPError("A valid hostname is required.")

        if parsed.username or parsed.password:
            raise SafeHTTPError("Credentials in target URLs are not allowed.")

        if parsed.fragment:
            # Fragments are not sent to the server.
            url = url.split("#", 1)[0]

        validate_target(url)
        return url

    except ValueError as exc:
        raise SafeHTTPError(str(exc)) from exc


def _read_limited_response(response):
    """Read at most MAX_RESPONSE_BYTES and retain a normal Response object."""
    body = bytearray()

    try:
        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue

            remaining = MAX_RESPONSE_BYTES - len(body)

            if remaining <= 0:
                break

            body.extend(chunk[:remaining])

            if len(chunk) > remaining or len(body) >= MAX_RESPONSE_BYTES:
                break

        response._content = bytes(body)
        response._content_consumed = True

    finally:
        response.close()

    return response


def safe_get(session, url, base_url=None):
    """
    Perform a bounded GET request.

    Redirects are followed manually and must remain on the original origin.
    The target scope is checked again at every redirect.
    """
    current_url = _validate_url(url)
    original_url = _validate_url(base_url or current_url)
    allowed_origin = _origin(original_url)

    for redirect_count in range(MAX_REDIRECTS + 1):
        current_url = _validate_url(current_url)

        if _origin(current_url) != allowed_origin:
            raise SafeHTTPError(
                "Request blocked: redirect or URL is outside the original origin."
            )

        try:
            response = session.get(
                current_url,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
                headers={"User-Agent": USER_AGENT},
            )
        except requests.RequestException:
            raise

        if response.status_code not in (301, 302, 303, 307, 308):
            response.url = current_url
            return _read_limited_response(response)

        location = response.headers.get("Location")
        response.close()

        if not location:
            raise SafeHTTPError("Redirect response did not provide a Location header.")

        if redirect_count >= MAX_REDIRECTS:
            raise SafeHTTPError("Maximum redirect limit exceeded.")

        next_url = urljoin(current_url, location)
        next_url = _validate_url(next_url)

        if _origin(next_url) != allowed_origin:
            raise SafeHTTPError(
                "Request blocked: redirect points outside the original website origin."
            )

        current_url = next_url

    raise SafeHTTPError("Request could not be completed safely.")
