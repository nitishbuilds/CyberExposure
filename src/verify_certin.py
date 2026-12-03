"""Download one CERT-In listing page and save its advisory index."""

import argparse
import logging
from hashlib import sha256

from bs4 import BeautifulSoup

from certin_common import (
    ADVISORY_PATTERN,
    LIST_URL,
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


def extract_index(html: bytes) -> list[dict]:
    soup = BeautifulSoup(html, "html.parser")
    records = {}

    for link in soup.find_all("a", href=True):
        title = link.get_text(" ", strip=True)
        match = ADVISORY_PATTERN.search(title)
        if not match:
            continue

        note_id = match.group()
        href = link["href"]
        url = advisory_url(note_id, href)
        if note_id in records and records[note_id]["source_url"] != url:
            raise ValueError(f"Conflicting links for {note_id}")
        records[note_id] = {
            "advisory_id": note_id,
            "title": title,
            "href": href,
            "source_url": url,
        }

    if not records:
        raise ValueError("No CERT-In advisories found; check the saved HTML")
    return list(records.values())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--year", type=int, default=utc_now().year)
    args = parser.parse_args()
    configure_logging()

    response = fetch_page(
        LIST_URL, {"pageid": "VLNLIST02", "year": str(args.year)}
    )
    timestamp = run_timestamp()
    html_path = RAW_DIR / f"listing_{timestamp}.html"
    index_path = RAW_DIR / f"index_{timestamp}.json"
    write_bytes(html_path, response.content)
    records = extract_index(response.content)

    raw_hash = sha256(response.content).hexdigest()
    ingested_at = utc_now().isoformat()
    for record in records:
        record["listing_url"] = response.url
        record["listing_raw_path"] = html_path.relative_to(ROOT).as_posix()
        record["listing_sha256"] = raw_hash
        record["ingested_at"] = ingested_at

    write_json(index_path, records)
    logging.info("HTTP %s | %d unique advisories", response.status_code, len(records))
    logging.info("HTML saved: %s", html_path)
    logging.info("JSON saved: %s", index_path)
    logging.info("First advisory: %s", records[0]["advisory_id"])


if __name__ == "__main__":
    try:
        main()
    except Exception:
        logging.exception("CERT-In listing ingestion failed")
        raise
