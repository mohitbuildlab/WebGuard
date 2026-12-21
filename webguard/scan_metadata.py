
"""Collect passive API inventory and HTTP hardening results for a scan."""

import json
from pathlib import Path

import requests

from config import REPORT_DIR
from webguard.safe_http import safe_get
from webguard.api_inventory import summarize_page
from webguard.hardening import assess_headers
from webguard.scanner import canonicalize_url


def collect_scan_metadata(pages, scan_id, resources=None, target=None):

    inventory = []
    hardening = []

    # Normalize and deduplicate discovered URLs.
    unique_pages = sorted({
        canonicalize_url(url)
        for url in pages
    })

    # All discovered pages must remain within the original scan origin.
    scan_base_url = target or (unique_pages[0] if unique_pages else None)

    session = requests.Session()

    session.headers.update({
        "User-Agent": "WebGuard-Security-Assessment/1.0"
    })

    # Avoid duplicate final pages after redirects.
    processed_final_urls = set()

    for url in unique_pages:

        try:
            response = safe_get(
                session,
                url,
                base_url=scan_base_url
            )

            final_url = canonicalize_url(response.url)

            if final_url in processed_final_urls:
                continue

            processed_final_urls.add(final_url)

            content_type = response.headers.get(
                "Content-Type", ""
            ).lower()

            if "text/html" in content_type:

                # safe_get already limits the downloaded response body.
                html = response.content.decode(
                    response.encoding or "utf-8",
                    errors="replace"
                )

                inventory.append(
                    summarize_page(final_url, html)
                )

            hardening.append({
                "url": final_url,
                "checks": assess_headers(
                    response.headers,
                    final_url.startswith("https://")
                )
            })

        except requests.RequestException as exc:

            hardening.append({
                "url": url,
                "error": str(exc)[:250],
                "checks": []
            })

    unique_resources = sorted({
        canonicalize_url(url)
        for url in (resources or [])
    })

    metadata = {
        "scan_id": scan_id,
        "pages_discovered": unique_pages,
        "page_count": len(unique_pages),
        "resources_discovered": unique_resources,
        "resource_count": len(unique_resources),
        "inventory": inventory,
        "hardening": hardening
    }

    output_dir = Path(REPORT_DIR) / "scan-metadata"

    output_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    output_file = output_dir / f"scan-{scan_id}.json"

    output_file.write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8"
    )

    return metadata


def load_scan_metadata(scan_id):

    path = (
        Path(REPORT_DIR)
        / "scan-metadata"
        / f"scan-{scan_id}.json"
    )

    if not path.is_file():
        return None

    try:

        return json.loads(
            path.read_text(encoding="utf-8")
        )

    except (OSError, json.JSONDecodeError):

        return None
