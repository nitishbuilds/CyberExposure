"""Shared helpers for the CERT-In ingestion scripts."""

import json
import logging
import re
import tempfile
from hashlib import file_digest, sha256
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlparse

import requests

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw" / "certin"
LOG_DIR = ROOT / "logs"
BASE_URL = "https://www.cert-in.org.in/"
LIST_URL = urljoin(BASE_URL, "s2cMainServlet")
ADVISORY_PATTERN = re.compile(r"\bCIVN-\d{4}-\d+\b")
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


def configure_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[
            logging.FileHandler(LOG_DIR / "certin.log", encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def run_timestamp() -> str:
    return utc_now().strftime("%Y%m%dT%H%M%S%fZ")


def advisory_url(advisory_id: str, href: str) -> str:
    """Accept only official HTTPS detail links for the expected advisory."""
    if not ADVISORY_PATTERN.fullmatch(advisory_id):
        raise ValueError(f"Invalid advisory ID: {advisory_id}")
    url = urljoin(BASE_URL, href)
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    if (
        parsed.scheme != "https"
        or parsed.netloc != "www.cert-in.org.in"
        or parsed.path != "/s2cMainServlet"
        or query.get("pageid") != ["PUBVLNOTES01"]
        or query.get("VLCODE") != [advisory_id]
    ):
        raise ValueError(f"Unexpected CERT-In advisory link: {url}")
    return url


def fetch_page(url: str, params: dict | None = None) -> requests.Response:
    """Fetch a public page with bounded retries for transient errors only."""
    with requests.Session() as session:
        for attempt in range(1, 4):
            try:
                response = session.get(
                    url, params=params, timeout=(10, 60), allow_redirects=False
                )
            except (requests.ConnectionError, requests.Timeout):
                if attempt == 3:
                    raise
                logging.warning("Network failure; retrying attempt %d", attempt + 1)
                time.sleep(2 ** (attempt - 1))
                continue

            if (
                response.status_code in (500, 502, 503, 504)
                and "Retry-After" not in response.headers
                and attempt < 3
            ):
                logging.warning("HTTP %s; retrying attempt %d",
                                response.status_code, attempt + 1)
                time.sleep(2 ** (attempt - 1))
                continue

            # Stop on rate limits, forbidden access, or a server-requested delay.
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError(f"Unexpected HTTP status: {response.status_code}")
            if not response.content:
                raise ValueError("Empty HTTP response")
            return response

    raise RuntimeError("Request attempts exhausted")


def write_bytes(path: Path, content: bytes) -> None:
    """Write through a temporary file before publishing the final file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".part", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def store_html(content: bytes) -> tuple[Path, str]:
    """Reuse a verified HTML object across independent captures."""
    digest = sha256(content).hexdigest()
    path = RAW_DIR / "objects" / f"{digest}.html"
    if path.is_symlink():
        raise ValueError("CERT-In object path is a symlink")
    if path.exists():
        with path.open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"CERT-In object checksum mismatch: {path.name}")
    else:
        write_bytes(path, content)
    return path, digest


def write_json(path: Path, data: dict | list) -> None:
    content = json.dumps(data, indent=4, ensure_ascii=False) + "\n"
    write_bytes(path, content.encode("utf-8"))
