"""Run the Streamlit UI against the actual local analytical warehouse."""

from pathlib import Path
import unittest

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "flagship/dashboard.py"


class DashboardTests(unittest.TestCase):
    def test_pages_filters_and_real_query_results(self):
        app = AppTest.from_file(str(APP), default_timeout=30).run()
        self.assertFalse(app.exception)
        self.assertFalse(app.error)
        self.assertEqual(app.metric[0].label, "NVD CVEs")
        self.assertEqual(app.metric[3].label, "Latest loaded EPSS date")
        self.assertGreater(int(app.metric[0].value.replace(",", "")), 0)
        self.assertGreater(len(app.dataframe[0].value), 0)

        app.checkbox[0].check().run()
        listed = app.dataframe[0].value
        self.assertGreater(len(listed), 0)
        self.assertTrue(listed["KEV listed"].all())

        for page in ("KEV catalogue", "EPSS history", "CERT-In and coverage", "Pipeline health"):
            app.radio[0].set_value(page).run()
            self.assertFalse(app.exception, page)
            self.assertFalse(app.error, page)
            self.assertGreater(len(app.dataframe[0].value), 0, page)
        self.assertEqual([item.value for item in app.subheader[:2]], [
            "Upstream dates in loaded records", "PostgreSQL synchronization",
        ])


if __name__ == "__main__":
    unittest.main()
