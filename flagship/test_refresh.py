"""Tests for refresh planning; no network or production data is used."""
import sqlite3
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from pipeline import SCHEMA
from refresh import refresh_plan, execute_refresh


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript(SCHEMA)
        self.now = datetime(2026, 12, 4, tzinfo=timezone.utc)
        for year in range(2023, 2027):
            self.db.execute('INSERT INTO loads VALUES(?,?,?,?,?,?)', ('nvd', str(year), 'hash', 'url', '2026-12-01', 1))
        self.db.execute('INSERT INTO epss VALUES(?,?,?,?,?,?)', ('CVE-2026-1234', '2026-12-01', .1, .2, 'model', 'hash'))

    def tearDown(self):
        self.db.close()

    def run_record(self, started, status):
        self.db.execute('INSERT INTO runs(source,partition_id,started_at,status) VALUES(?,?,?,?)', ('nvd', 'modified', started, status))

    def test_recent_skip_is_valid_check(self):
        self.run_record('2026-12-03T12:00:00+00:00', 'SKIPPED')
        annual, days, _, more = refresh_plan(self.db, self.now, date(2026,12,3))
        self.assertEqual(annual, [])
        self.assertEqual(days, ['2026-12-02', '2026-12-03'])
        self.assertFalse(more)

    def test_stale_check_refreshes_scope(self):
        self.run_record('2026-11-26T00:00:00+00:00', 'SUCCESS')
        self.run_record('2026-12-03T00:00:00+00:00', 'FAILED')
        self.assertEqual(refresh_plan(self.db, self.now, date(2026,12,3))[0], ['2023','2024','2025','2026'])

    def test_missing_year(self):
        self.run_record('2026-12-03T00:00:00+00:00', 'SUCCESS')
        self.db.execute("DELETE FROM loads WHERE partition_id='2024'")
        self.assertEqual(refresh_plan(self.db, self.now, date(2026,12,3))[0], ['2024'])

    def test_epss_batch_limit(self):
        self.db.execute("UPDATE epss SET score_date='2026-11-01'")
        _, days, _, more = refresh_plan(self.db, self.now, date(2026,12,3))
        self.assertEqual(len(days), 7)
        self.assertTrue(more)

    def test_future_cutoff_rejected(self):
        with self.assertRaises(ValueError):
            refresh_plan(self.db, self.now, date(2026,12,4))

    @patch('refresh.run_job', side_effect=[False, True, False])
    def test_failed_catchup_and_epss_do_not_advance(self, job):
        self.assertFalse(execute_refresh(self.db, ['2023'], ['2026-12-02','2026-12-03']))
        self.assertEqual([(c.args[1],c.args[2]) for c in job.call_args_list], [('nvd','2023'),('kev','current'),('epss','2026-12-02')])


if __name__ == '__main__':
    unittest.main()
