import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool import run


class RunnerTests(unittest.TestCase):
    def test_target_contract_policy_errors_and_continuation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "checks/example"
            folder.mkdir(parents=True)
            collector = folder / "collect"
            collector.write_text("""#!/usr/bin/env python3
import json, os, sys, time
name = sys.argv[1]
assert "RSC_DATE" not in os.environ
if name == "unreadable":
    for i in range(30): print("error line", i, file=sys.stderr)
    sys.exit(1)
if name == "slow": time.sleep(5)
with open(os.environ["RSC_OUT"], "w") as f:
    if name == "invalid": f.write("["); sys.exit(0)
    json.dump(dict(check=os.environ["RSC_CHECK"], target=name, collected_at="2026-01-02T02:00:00Z"), f)
""")
            collector.chmod(0o755)
            (folder / "schema.cue").write_text("check: string\ntarget: string\ncollected_at: string\n")
            (folder / "policy.rego").write_text("""package checks.example
import rego.v1
deny contains "bad [rule: problem]" if input.target == "bad"
deny contains "unknown [rule: missing]" if input.target == "unknown"
deny contains "bad [rule: new]" if input.target == "undeclared"
""")
            check = dict(id="example", kind="state", targets="repos", rules={
                "problem": {"kind": "violation"}, "missing": {"kind": "incomplete"}},
                **{"timeout-minutes": 0.025})
            selected = {"example": check, "empty": {**check, "id": "empty", "targets": "clusters"}}
            names = ["unreadable", "invalid", "slow", "bad", "unknown", "undeclared", "org/example"]
            with patch.dict(os.environ, RSC_DATE="inherited"), contextlib.redirect_stdout(io.StringIO()):
                dest = run.run(root, {"name": "fixture", "repos": names}, selected, "2026-01-01")
            record = json.loads((dest / "results.json").read_text())
            example = record["checks"]["example"]
            self.assertEqual(example["result"], "fail")
            self.assertEqual(record["checks"]["empty"]["result"], "error")
            self.assertEqual([example["targets"][t]["result"] for t in names],
                             ["error", "error", "error", "fail", "incomplete", "fail", "pass"])
            self.assertEqual(len((dest / "logs/example/unreadable.log").read_text().splitlines()), 20)
            self.assertIn("timed out", example["targets"]["slow"]["error"])
            self.assertTrue((dest / "evidence/example/org%2Fexample.json").exists())
            self.assertFalse(list((root / "runs").glob(".tmp-*")))
            self.assertIn("bad [rule: problem]", (dest / "findings.md").read_text())
