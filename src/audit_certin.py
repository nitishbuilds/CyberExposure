
"""Validate locally stored CERT-In advisory records."""

import json
import logging
from hashlib import sha256

from certin_common import (
    CVE_PATTERN,
    RAW_DIR,
    ROOT,
    configure_logging,
)


def validate_record(record: dict) -> list[str]:
    """Return data quality issues found in an advisory."""

    errors = []

    if not record.get("advisory_id"):
        errors.append("Missing advisory ID")

    if record.get("severity") not in {
        "CRITICAL", "HIGH", "MEDIUM", "LOW"
    }:
        errors.append("Missing or invalid severity")

    if not record.get("issue_date"):
        errors.append("Missing issue date")

    cve_ids = record.get("cve_ids")

    if not isinstance(cve_ids, list):
        errors.append("Invalid CVE list")

    elif not all(isinstance(cve, str) for cve in cve_ids):
        errors.append("Invalid CVE data type")

    else:
        if not cve_ids:
            errors.append("No CVE IDs extracted")

        if len(cve_ids) != len(set(cve_ids)):
            errors.append("Duplicate CVE IDs")

        if record.get("cve_count") != len(cve_ids):
            errors.append("CVE count mismatch")

        for cve in cve_ids:
            if not CVE_PATTERN.fullmatch(cve):
                errors.append(f"Invalid CVE ID: {cve}")

    raw_path = record.get("raw_html_path")

    if not raw_path:
        errors.append("Missing raw HTML path")

    else:
        html_path = ROOT / raw_path

        if not html_path.is_file():
            errors.append("Raw HTML file missing")

        else:
            actual_hash = sha256(
                html_path.read_bytes()
            ).hexdigest()

            if actual_hash != record.get("raw_sha256"):
                errors.append("SHA-256 mismatch")

    return errors


def main() -> None:
    """Audit the latest saved record for each advisory."""

    configure_logging()

    details_dir = RAW_DIR / "details"

    passed = 0
    failed = 0

    for folder in sorted(details_dir.glob("CIVN-*")):

        json_files = sorted(folder.glob("*.json"))

        if not json_files:
            logging.warning("No JSON found: %s", folder.name)
            failed += 1
            continue

        latest_file = json_files[-1]

        with latest_file.open(encoding="utf-8") as file:
            record = json.load(file)

        errors = validate_record(record)

        if record.get("advisory_id") != folder.name:
            errors.append("Advisory ID and folder mismatch")

        if errors:
            failed += 1

            logging.warning(
                "REVIEW | %s | %s",
                folder.name,
                "; ".join(errors),
            )

        else:
            passed += 1
            logging.info("PASS | %s", folder.name)

    total = passed + failed

    print("\n--- DATA QUALITY REPORT ---")
    print("Total advisories checked:", total)
    print("Passed:", passed)
    print("Require review:", failed)

    if total == 0:
        raise RuntimeError("No advisory data available")

    print(f"Pass rate: {passed / total * 100:.2f}%")

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
