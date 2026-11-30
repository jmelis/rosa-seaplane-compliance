import json
import sys
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tool.evaluate import evaluate


class BrokenEvaluatorTests(unittest.TestCase):
    def test_missing_or_contradictory_evaluation_is_an_error(self):
        for rc, output in [(0,"[]"), (0,"[{}]"), (1,"broken"),
                           (2,'[{"successes":1}]'), (1,'[{"successes":1}]')]:
            with self.subTest(rc=rc, output=output), patch("tool.evaluate.subprocess.run",
                    return_value=CompletedProcess([],rc,output,"")):
                with self.assertRaises(ValueError):
                    evaluate(Path("fixture"),Path("example.json"),{"id":"fixture","rules":{}})
