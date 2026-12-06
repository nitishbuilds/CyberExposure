"""Exercise the raw lake against labeled synthetic files and isolated databases."""
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import lake
from pipeline import SCHEMA


class LakeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.db = self.repo / lake.FLAGSHIP / "warehouse.sqlite3"
        self.db.parent.mkdir(parents=True)
        with sqlite3.connect(self.db) as db:
            db.executescript(SCHEMA)

    def write(self, relative, contents):
        path = self.repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)
        return path

    def committed(self, source, partition, data, *, payload=None):
        digest = hashlib.sha256(data if payload is None else payload).hexdigest()
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO loads VALUES (?,?,?,?,?,?)", (
                source, partition, digest, "https://example.test", "2026-01-01T00:00:00Z", 1
            ))
        return self.write(lake.FLAGSHIP / "raw" / source / (digest + lake.SUFFIXES[source]), data)

    def test_byte_domains_and_duplicates_across_partitions(self):
        payload = b'{"synthetic": true}'
        data = gzip.compress(payload, mtime=123)
        nvd = self.committed("nvd", "2026", data, payload=payload)
        self.committed("nvd", "modified", data, payload=payload)
        scores = gzip.compress(b"#model_version:fixture,score_date:2026-01-01\ncve,epss,percentile\n")
        self.committed("epss", "2026-01-01", scores)
        self.committed("kev", "current", b'{"synthetic": "kev"}')
        initial_db = self.db.read_bytes()
        manifest, issues = lake.inventory(self.repo)
        self.assertEqual(issues, [])
        self.assertEqual(len(manifest["objects"]), 3)
        self.assertEqual(len(manifest["snapshots"]), 4)
        nvd_info = manifest["objects"][nvd.relative_to(self.repo).as_posix()]
        self.assertNotEqual(nvd_info["payload_sha256"], nvd_info["stored_sha256"])
        lake.publish_inventory(self.repo / lake.INVENTORY, manifest)
        nvd.write_bytes(gzip.compress(payload, mtime=456))
        later, issues = lake.inventory(self.repo)
        self.assertEqual([issue["kind"] for issue in issues], ["corrupt"])
        self.assertEqual(len(later["objects"]), 2)
        self.assertEqual(self.db.read_bytes(), initial_db)

    def test_legacy_listing_and_advisory_capture(self):
        listing = lake.CERTIN / "listing_20260101.html"
        self.write(listing, b"Synthetic listing HTML")
        self.write(lake.CERTIN / "index_20260101.json", json.dumps([{"advisory_id": "CIVN-2026-1"}]).encode())
        advisory = "CIVN-2026-1"
        html = b"Synthetic detail HTML"
        digest = hashlib.sha256(html).hexdigest()
        for stamp in ("a", "b"):
            folder = lake.CERTIN / "details" / advisory
            relative = folder / (stamp + ".html")
            self.write(relative, html)
            self.write(folder / (stamp + ".json"), json.dumps({
                "advisory_id": advisory, "raw_html_path": relative.as_posix(), "raw_sha256": digest,
                "source_url": "https://example.test/fixture"
            }).encode())
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO certin VALUES (?,?,?,?,?,?)", (advisory, "CVE-2026-1000", None, None, None, digest))
        manifest, issues = lake.inventory(self.repo)
        self.assertEqual(issues, [])
        self.assertEqual([len(item["paths"]) for item in manifest["duplicates"]], [2])
        self.assertEqual(sum(item["lineage"] == "matches_current_advisory_digest"
                             for item in manifest["snapshots"]), 2)
        listing_record = next(item for item in manifest["snapshots"] if item["path"] == listing.as_posix())
        self.assertEqual(listing_record["provenance"], "legacy_filename")
        self.assertIsNone(listing_record["digest"])

    def test_reports_missing_truncated_unlinked_and_incomplete(self):
        absent = self.committed("kev", "current", b"missing fixture")
        absent.unlink()
        payload = b'{"fixture": 1}'
        bad = self.committed("nvd", "2026", gzip.compress(payload), payload=payload)
        bad.write_bytes(bad.read_bytes()[:-5])
        unlinked = b"unlinked fixture"
        digest = hashlib.sha256(unlinked).hexdigest()
        self.write(lake.FLAGSHIP / "raw/kev" / (digest + ".json"), unlinked)
        self.write(lake.FLAGSHIP / "raw/kev" / "tmp123456.part", b"partial")
        self.write(lake.INVENTORY.parent / "inventory.123.part", b"partial")
        _, issues = lake.inventory(self.repo)
        self.assertCountEqual([issue["kind"] for issue in issues], [
            "missing", "corrupt", "unlinked", "incomplete", "incomplete"
        ])

    def test_rejects_unsafe_capture(self):
        self.write(lake.CERTIN / "details/CIVN-2026-1/a.json", json.dumps({
            "advisory_id": "CIVN-2026-1", "raw_html_path": "data/raw/certin/../../../escape.html",
            "raw_sha256": "a" * 64, "source_url": "https://example.test/fixture"
        }).encode())
        _, issues = lake.inventory(self.repo)
        self.assertIn("invalid_capture", [issue["kind"] for issue in issues])

    def test_atomic_publication_retains_prior_version_on_failure(self):
        path = self.repo / lake.INVENTORY
        old = {"version": 1, "objects": {}}
        lake.publish_inventory(path, old)
        before = path.read_bytes()
        with patch.object(Path, "replace", side_effect=OSError("synthetic interrupted publish")):
            with self.assertRaises(OSError):
                lake.publish_inventory(path, {**old, "fixture": "new"})
        self.assertEqual(path.read_bytes(), before)
        self.assertFalse(list(path.parent.glob("*.part")))

    def test_certin_writer_reuses_identical_html(self):
        from importlib import import_module
        import sys

        sys.path.insert(0, str(lake.REPO / "src"))
        self.addCleanup(sys.path.pop, 0)
        common = import_module("certin_common")
        with patch.object(common, "RAW_DIR", self.repo / lake.CERTIN):
            path, digest = common.store_html(b"Synthetic CERT-In capture")
            self.assertEqual(common.store_html(b"Synthetic CERT-In capture"), (path, digest))
            self.assertEqual(list(path.parent.iterdir()), [path])
            path.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                common.store_html(b"Synthetic CERT-In capture")
            self.assertEqual(path.read_bytes(), b"tampered")
