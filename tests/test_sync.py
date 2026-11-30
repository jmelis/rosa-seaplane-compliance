import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool.sync import sync


class SyncTests(unittest.TestCase):
    def test_report_and_removed_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            group = {"name": "Family", "indicators": {"KSI-X": {"name": "X", "statement": "First"}}}
            data = {"info": {"version": "1", "last_updated": "today"}, "KSI": {"X": group}, "FRR": {}}

            def download(url):
                return json.dumps({"sha": "abc"} if "commits/HEAD" in url else data).encode()

            with contextlib.redirect_stdout(io.StringIO()) as report:
                self.assertEqual(sync(root, download=download), 0)
                entry = root / "sdr/ksi/KSI-X.yaml"
                entry.parent.mkdir(parents=True)
                entry.write_text("id: KSI-X")
                group["indicators"]["KSI-X"]["statement"] = "Second"
                self.assertEqual(sync(root, True, download), 0)
                self.assertIn("First", (root / "fedramp/rules.json").read_text())
                del group["indicators"]["KSI-X"]
                self.assertEqual(sync(root, False, download), 1)
                self.assertEqual(sync(root, True, download), 1)
            self.assertIn("Impact: KSI-X in sdr/ksi/KSI-X.yaml", report.getvalue())
            self.assertIn("KSI-X statement", report.getvalue())
