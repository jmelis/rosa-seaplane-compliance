import json
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool import checks, fedramp, render, sdr


class ReportBoundaryTests(unittest.TestCase):
    def test_denials_are_private_and_safe_to_embed(self):
        message = "</script><b>private fixture</b>"
        target = {"result":"fail", "denials":[{"rule":"fixture", "kind":"violation", "message":message}]}
        latest = {"run_id":"20261129T021503Z", "environment":"fixture", "covers_date":"2026-11-28",
                  "checks":{"merges-approved":{"kind":"event","result":"fail","targets":{"fixture-target":target}}}}
        doc, metrics = sdr.build(fedramp.ROOT, [latest], datetime(2026,11,29,tzinfo=timezone.utc))
        report = render.report(fedramp.ROOT, doc, metrics, [latest], [])
        self.assertNotIn(message,report)
        payload = re.search(r'<script type="application/json" id="data">(.*?)</script>',report).group(1)
        self.assertEqual(json.loads(payload)["run"],latest)
        shared = render.shared(doc,metrics)
        for private in ("private fixture","fixture-target"):
            self.assertNotIn(private,shared)
