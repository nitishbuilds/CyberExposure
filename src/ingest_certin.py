
"""Download and parse multiple CERT-In advisories."""

import json
import logging
import re
import time
from hashlib import sha256

from bs4 import BeautifulSoup

from certin_common import (
    CVE_PATTERN,
    RAW_DIR,
    ROOT,
    advisory_url,
    configure_logging,
    fetch_page,
    run_timestamp,
    utc_now,
    write_bytes,
    write_json,
)

BATCH_SIZE = 3
REQUEST_DELAY = 3


def load_advisories() -> tuple[list[dict], str]:
    """Load advisory records from the latest saved index."""

    index_files = sorted(RAW_DIR.glob("index_*.json"))

    if not index_files:
        raise FileNotFoundError("Run verify_certin.py first")

    latest_index = index_files[-1]

    with latest_index.open(encoding="utf-8") as file:
        records = json.load(file)

    if not isinstance(records, list) or not records:
        raise ValueError("Expected a non-empty advisory index list")

    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Invalid advisory record")

        if not record.get("advisory_id") or not record.get("href"):
            raise ValueError("Missing advisory ID or link")

    return records, latest_index.relative_to(ROOT).as_posix()


def parse_advisory(html: bytes, note_id: str) -> dict:
    """Extract severity, issue date and unique CVE IDs."""

    soup = BeautifulSoup(html, "html.parser")
    text = soup.get_text(" ", strip=True)

    if f"CERT-In Vulnerability Note {note_id}" not in " ".join(text.split()):
        raise ValueError(f"Expected advisory {note_id} not found in HTML")

    severity_match = re.search(
        r"Severity Rating\s*:\s*(CRITICAL|HIGH|MEDIUM|LOW)\b",
        text,
        re.IGNORECASE,
    )

    date_match = re.search(
        r"Original Issue Date\s*:\s*([A-Za-z]+\s+\d{1,2},\s*\d{4})",
        text,
        re.IGNORECASE,
    )

    cve_ids = sorted(set(CVE_PATTERN.findall(text)))

    return {
        "severity": severity_match.group(1).upper() if severity_match else None,
        "issue_date": date_match.group(1) if date_match else None,
        "cve_ids": cve_ids,
        "cve_count": len(cve_ids),
    }


def ingest_advisory(record: dict, index_path: str) -> None:
    """Download, parse and store a single advisory."""

    note_id = record["advisory_id"]
    url = advisory_url(note_id, record["href"])

    response = fetch_page(url)

    timestamp = run_timestamp()

    folder = RAW_DIR / "details" / note_id
    html_path = folder / f"{timestamp}.html"
    json_path = folder / f"{timestamp}.json"

    write_bytes(html_path, response.content)

    result = parse_advisory(response.content, note_id)

    result.update({
        "advisory_id": note_id,
        "source_url": response.url,
        "source_index_path": index_path,
        "raw_html_path": html_path.relative_to(ROOT).as_posix(),
        "raw_sha256": sha256(response.content).hexdigest(),
        "ingested_at": utc_now().isoformat(),
    })

    for field in ("severity", "issue_date", "cve_ids"):
        if not result[field]:
            logging.warning(
                "%s: missing or unparsed %s",
                note_id,
                field,
            )

    write_json(json_path, result)

    logging.info(
        "HTTP %s | %s | %d CVEs",
        response.status_code,
        note_id,
        result["cve_count"],
    )

    logging.info("HTML saved: %s", html_path)
    logging.info("JSON saved: %s", json_path)

    print(json.dumps(result, indent=4))


def main() -> None:
    """Execute a bounded batch of advisory ingestion."""

    configure_logging()

    records, index_path = load_advisories()

    selected_records = records[:BATCH_SIZE]

    logging.info(
        "Selected %d advisories out of %d",
        len(selected_records),
        len(records),
    )

    for position, record in enumerate(selected_records, start=1):

        logging.info(
            "Processing advisory %d/%d",
            position,
            len(selected_records),
        )

        ingest_advisory(record, index_path)

        if position < len(selected_records):
            time.sleep(REQUEST_DELAY)

    logging.info("Batch ingestion completed successfully")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        logging.exception("CERT-In detail ingestion failed")
        raise
