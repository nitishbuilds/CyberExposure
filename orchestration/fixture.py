"""Create, or advance, a clearly labeled local fixture for offline DAG tests."""

import argparse
from contextlib import closing
import gzip
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "flagship"))
import pipeline as pipeline

MARKER = "SYNTHETIC_CYBEREXPOSURE_FIXTURE"
CVE = "CVE-2026-999999"
DAY = "2026-01-01"


def nvd_fixture(partition: str, db, root: Path, day: str, severity: float):
    article = json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": {
        "id": CVE, "published": f"{DAY}T00:00:00Z", "lastModified": f"{day}T00:00:00Z",
        "vulnStatus": "Analyzed", "metrics": {"cvssMetricV31": [{
            "type": "Primary", "source": "synthetic fixture",
            "cvssData": {"version": "3.1", "baseScore": severity}
        }]}
    }}]}).encode()
    meta = f"size:{len(article)}\nsha256:{pipeline.sha(article)}\n".encode()
    archive = gzip.compress(article, mtime=0)
    pipeline.load_nvd(db, root, partition, lambda url: meta if url.endswith(".meta") else archive)


def create(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=False)
    (root / MARKER).write_text("Synthetic fixtures. Do not use for production ingestion.\n")
    data = root / "data" / "flagship"
    with closing(pipeline.connect(data / "warehouse.sqlite3")) as db:
        nvd_fixture("2026", db, data, DAY, 7.2)
        kev = json.dumps({"count": 1, "vulnerabilities": [{
            "cveID": CVE, "vendorProject": "Synthetic", "product": "Fixture",
            "dateAdded": DAY, "dueDate": "2026-01-15", "knownRansomwareCampaignUse": "Unknown"
        }]}).encode()
        pipeline.load_kev(db, data, lambda _: kev)
        epss = gzip.compress(f"#model_version:fixture,score_date:{DAY}\ncve,epss,percentile\n{CVE},0.25,0.80\n".encode())
        pipeline.load_epss(db, data, DAY, lambda _: epss)


def advance(root: Path) -> None:
    if not (root / MARKER).is_file():
        raise ValueError("Refusing to advance a directory without the synthetic fixture marker")
    data = root / "data" / "flagship"
    with closing(pipeline.connect(data / "warehouse.sqlite3")) as db:
        nvd_fixture("modified", db, data, "2026-01-02", 9.1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "advance"))
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    (create if args.action == "create" else advance)(args.root)
