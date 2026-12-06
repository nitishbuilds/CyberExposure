"""Integration tests using synthetic SQLite rows and a PostgreSQL fixture database."""

from contextlib import closing
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "flagship"))
from lake import read_sqlite
from pipeline import SCHEMA
from warehouse_sync import LOCK, connect_warehouse, reconcile, sync

A = "CVE-2026-1001"
B = "CVE-2026-1002"
C = "CVE-2021-1003"
DAY = "2026-01-01"
SECOND_DAY = "2026-01-02"


@unittest.skipUnless(os.environ.get("CE_WAREHOUSE_DB", "").startswith("cyberexposure_fixture_"),
                     "Use a dedicated cyberexposure_fixture_* PostgreSQL database")
class SyncTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "synthetic.sqlite3"
        self.pg = connect_warehouse()
        self.addCleanup(self.pg.close)
        if self.pg.execute("SELECT EXISTS (SELECT 1 FROM ce_ops.sync_runs)").fetchone()[0]:
            self.fail("Use an empty fixture warehouse dedicated to integration tests")
        self.pg.rollback()
        self.tx = self.pg.transaction(force_rollback=True)
        self.tx.__enter__()
        self.addCleanup(self.tx.__exit__, None, None, None)
        self.write_fixture()

    def nvd(self, db, digest, partition, entries):
        db.executemany("INSERT OR REPLACE INTO nvd VALUES (?,?,?,?,?,?,?,?,?)", (
            (cve, modified, modified, "Analyzed", score, "3.1", "fixture", "Primary", digest)
            for cve, modified, score in entries
        ))
        db.execute("INSERT INTO loads VALUES (?,?,?,?,?,?)",
                   ("nvd", partition, digest, "https://example.test/nvd", "2026-01-02T00:00:00Z", len(entries)))

    def write_fixture(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript(SCHEMA)
            self.nvd(db, "nvd1", "2026", [(A, "2026-01-01T00:00:00Z", 6.0)])
            db.execute("INSERT INTO kev VALUES (?,?,?,?,?,?,?)",
                       (B, "fixture", "fixture", DAY, DAY, "Unknown", "kev1"))
            db.executemany("INSERT INTO epss VALUES (?,?,?,?,?,?)", [
                (A, DAY, .12, .80, "m1", "epss1"), (B, DAY, .02, .70, "m1", "epss1")
            ])
            db.execute("INSERT INTO certin VALUES (?,?,?,?,?,?)",
                       ("CIVN-2026-1", A, "January 1, 2026", "HIGH", "https://example.test", "cert1"))

    def apply(self):
        with read_sqlite(self.path) as db:
            return sync(db, self.pg)

    def test_initial_replay_late_update_and_snapshot_replacement(self):
        self.assertEqual(self.apply()["rows_copied"], 5)
        self.assertEqual(self.apply()["rows_copied"], 0)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.nvd(db, "nvd2", "modified", [
                (A, "2026-01-02T00:00:00Z", 9.8), (C, "2021-02-01T00:00:00Z", 4.0)
            ])
            db.execute("DELETE FROM epss")
            db.execute("INSERT INTO epss VALUES (?,?,?,?,?,?)", (A, DAY, .90, .99, "m1", "epss2"))
            db.execute("UPDATE kev SET cve=?,digest=?", (A, "kev2"))
        self.assertEqual(self.apply()["rows_copied"], 4)
        self.assertEqual(self.pg.execute("SELECT cvss FROM ce_stage.nvd WHERE cve=%s", (A,)).fetchone()[0], 9.8)
        self.assertEqual(list(self.pg.execute("SELECT cve FROM ce_stage.epss")), [(A,)])
        self.assertEqual(list(self.pg.execute("SELECT cve FROM ce_stage.kev")), [(A,)])
        with read_sqlite(self.path) as db:
            self.assertTrue(all(not v["differing_groups"] for v in reconcile(db, self.pg).values()))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM epss")
            db.executemany("INSERT INTO epss VALUES (?,?,?,?,?,?)", [
                (A, DAY, .12, .80, "m1", "epss1"), (B, DAY, .02, .70, "m1", "epss1")
            ])
        self.assertEqual(self.apply()["rows_copied"], 2)
        self.assertEqual(self.apply()["rows_copied"], 0)

    def test_snapshot_replacement_preserves_other_dates_and_advisories(self):
        self.apply()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO epss VALUES (?,?,?,?,?,?)", (B, SECOND_DAY, .35, .80, "m1", "day2"))
            db.execute("INSERT INTO certin VALUES (?,?,?,?,?,?)",
                       ("CIVN-2026-2", B, None, None, None, "cert2"))
        self.assertEqual(self.apply()["rows_copied"], 2)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM epss WHERE score_date=?", (DAY,))
            db.execute("INSERT INTO epss VALUES (?,?,?,?,?,?)", (C, DAY, .90, .99, "m1", "newday1"))
            db.execute("UPDATE certin SET cve=?,digest=? WHERE advisory=?", (C, "newcert1", "CIVN-2026-1"))
        self.assertEqual(self.apply()["rows_copied"], 2)
        self.assertEqual(list(self.pg.execute("SELECT cve FROM ce_stage.epss ORDER BY score_date")), [(C,), (B,)])
        self.assertEqual(list(self.pg.execute("SELECT cve FROM ce_stage.certin ORDER BY advisory")), [(C,), (B,)])
        self.assertEqual(self.apply()["rows_copied"], 0)

    def test_full_reconciliation_detects_drift_with_unchanged_group_counts(self):
        self.apply()
        with read_sqlite(self.path) as db:
            report = reconcile(db, self.pg, full=True)
        for item in report.values():
            self.assertEqual(item["row_comparison"], {
                "missing_keys": 0, "unexpected_keys": 0, "field_mismatch_rows": 0, "examples": [],
            })

        self.pg.execute("UPDATE ce_stage.nvd SET cvss=7 WHERE cve=%s", (A,))
        self.pg.execute("UPDATE ce_stage.epss SET score=.22 WHERE cve=%s", (A,))
        self.pg.execute("UPDATE ce_stage.kev SET cve=%s WHERE cve=%s", (C, B))
        with read_sqlite(self.path) as db:
            report = reconcile(db, self.pg, full=True)
        self.assertTrue(all(not item["differing_groups"] for item in report.values()))
        self.assertEqual(report["nvd"]["row_comparison"]["examples"], [
            {"kind": "field_mismatch_rows", "key": [A], "fields": ["cvss"]},
        ])
        self.assertEqual(report["epss"]["row_comparison"]["examples"], [
            {"kind": "field_mismatch_rows", "key": [A, DAY], "fields": ["score"]},
        ])
        self.assertEqual(report["kev"]["row_comparison"]["missing_keys"], 1)
        self.assertEqual(report["kev"]["row_comparison"]["unexpected_keys"], 1)

    def test_target_error_rolls_back_data_and_watermark(self):
        self.apply()
        with closing(sqlite3.connect(self.path)) as db, db:
            self.nvd(db, "nvd2", "modified", [(A, "2026-01-02T00:00:00Z", 9.8)])
            db.execute("UPDATE kev SET date_added='invalid fixture date',digest='kev2'")
        with self.assertRaises(psycopg.errors.InvalidDatetimeFormat):
            self.apply()
        self.assertEqual(self.pg.execute("SELECT cvss FROM ce_stage.nvd").fetchone()[0], 6.0)
        self.assertEqual(self.pg.execute("SELECT count(*) FROM ce_ops.nvd_loads").fetchone()[0], 1)
        self.assertEqual(self.pg.execute("SELECT count(*) FROM ce_ops.sync_runs").fetchone()[0], 1)
        self.assertEqual(self.pg.execute("SELECT digest FROM ce_stage.kev").fetchone()[0], "kev1")
        self.assertEqual(self.pg.execute(
            "SELECT digest FROM ce_ops.snapshot_state WHERE source='kev'"
        ).fetchone()[0], "kev1")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE kev SET date_added=?", (DAY,))
        self.assertEqual(self.apply()["rows_copied"], 2)

    def test_overlapping_warehouse_writer_is_rejected(self):
        with connect_warehouse() as holder:
            holder.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))
            with self.assertRaisesRegex(RuntimeError, "Another warehouse"):
                self.apply()
