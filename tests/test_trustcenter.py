import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from trustcenter.stub import push, SHARED


class TrustCenterTests(unittest.TestCase):
    def test_provenance_and_append_only_copy(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, TRUSTCENTER_DIR=tmp+"/store"):
            root = Path(tmp)
            key, day = "20260102T020001Z","2026-01-01"
            private = root / "runs" / day / key
            private.mkdir(parents=True)
            (private / "results.json").write_text(json.dumps(dict(run_id=key,covers_date=day,environment="fixture")))
            out = root / "out"
            out.mkdir()
            def write(name, obj):
                (out / name).write_text(json.dumps(obj))
            write("build.json", {"run_id":key})
            write("sdr.json", {"metadata":{"updateSource":"wrong run"}})
            for name in ["metrics.json","sdr.html","report.html"]:
                (out / name).write_text("fixture")
            with self.assertRaisesRegex(ValueError,"does not match"):
                push(private,out)
            write("sdr.json", {"metadata":{"updateSource":f"make sdr (fixture, run {key})"}})
            write("build.json", {"run_id":"different"})
            with self.assertRaisesRegex(ValueError,"does not match"):
                push(private,out)
            write("build.json", {"run_id":key})
            push(private,out)
            shared = root/"store/shared/sdr"
            self.assertEqual(sorted(p.name for p in (shared/key).iterdir()), sorted(SHARED))
            self.assertEqual(json.loads((shared/"latest.json").read_text())["run_id"],key)
            self.assertTrue((root/"store/private/runs"/day/key/"results.json").is_file())
            with self.assertRaisesRegex(ValueError,"already pushed"):
                push(private,out)
