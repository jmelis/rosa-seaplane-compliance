import sys
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool import history


class HistoryTests(unittest.TestCase):
    def test_latest_per_day_and_missing_days(self):
        def record(day, start, **checks):
            return {"covers_date": day, "run_id": start, "checks": {k: {"result": v} for k,v in checks.items()}}
        runs = [record("2026-10-10", "1", a="error", b="fail"), record("2026-10-11", "2", a="pass"),
                record("2026-10-11", "3", a="pass", b="pass"), record("2026-10-15", "4", a="pass", b="incomplete")]
        series = history.metrics({"KSI": ["a", "b"], "empty": []}, runs, datetime(2026,10,18,tzinfo=timezone.utc))
        self.assertEqual(len(series["days"]), 365)
        self.assertEqual(series["ksis"]["KSI"]["last_30"], dict(fail=1, unknown=1, not_run=27, **{"pass":1}))
        self.assertEqual(series["ksis"]["empty"]["last_365"]["not_run"], 365)
        self.assertEqual(history.daily_result(["a","b"], runs[1]), "unknown")
        self.assertEqual(len(history.alarms(runs,date(2026,10,21))), 2)
