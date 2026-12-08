import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path


FOLDER = Path(__file__).resolve().parent
ROOT = FOLDER.parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from cluster_activity_fakes import install_register

sys.path.insert(0, str(ROOT))
from collectors.aws.cluster_activity import binding_matches

TOTALS = json.loads((FOLDER / "fixtures" / "pass.json").read_text())["regions"][0]["clusters"][0]["audit"]["totals"]
ACTIVITY = {"legacy_tokens_used": 1, "network_policy_deletions": 1}
SENTINEL = "synthetic-unexpected-record-body"
AWS = r'''
import json
import os
import sys
from datetime import datetime, timedelta, timezone

args = sys.argv[1:]
assert args[:4] == ["--profile", "test-reader", "--output", "json"]
assert args[args.index("--region") + 1] == "us-east-1"
operation = tuple(args[4:6])
mode = os.environ["FIXTURE_MODE"]
if operation == ("eks", "list-clusters"):
    result = {"clusters": ["regional"]}
elif operation == ("eks", "describe-cluster"):
    result = {"cluster": {"name": "regional", "logging": {"clusterLogging": [{"types": ["audit"], "enabled": True}]}}}
elif operation == ("logs", "start-query"):
    assert args[args.index("--log-group-name") + 1] == "/aws/eks/regional/cluster"
    ql = args[args.index("--query-string") + 1]
    assert "kube-apiserver-audit-" in ql
    assert "display @message" not in ql and "requestObject" not in ql
    if mode == "access-denied":
        sys.exit("AccessDeniedException")
    if "display audit_id" in ql:
        assert mode == "binding-detail" and "e.responseObject.roleRef" in ql
        result = {"queryId": "binding-query"}
    else:
        assert "stats " in ql and "bin(1h)" in ql
        result = {"queryId": "test-query"}
elif operation == ("logs", "get-query-results") and "binding-query" in args:
    timestamp = datetime.fromisoformat(os.environ["RSC_DATE"]).replace(tzinfo=timezone.utc)
    row = {"audit_id": "sample-audit-id", "timestamp_ms": str(int(timestamp.timestamp()) * 1000),
           "actor_id": "kubernetes:system:serviceaccount:example:controller", "verb": "patch",
           "resource": "rolebindings", "object_namespace": "example", "object_name": "example-binding",
           "role_name": "example-role", "role_kind": "Role", "role_group": "rbac.authorization.k8s.io",
           "subjects": '[{"kind":"ServiceAccount","name":"example","namespace":"example"}]'}
    result = {"status": "Complete", "statistics": {"recordsMatched": 1},
              "results": [[{"field": key, "value": value} for key, value in row.items()]]}
elif operation == ("logs", "get-query-results"):
    assert args[args.index("--query-id") + 1] == "test-query"
    counters = json.loads(os.environ["FIXTURE_TOTALS"])
    day = datetime.fromisoformat(os.environ["RSC_DATE"]).replace(tzinfo=timezone.utc)
    hours = range(1, 24) if mode == "missing-hour" else range(24)
    rows = []
    for hour in hours:
        start = (day + timedelta(hours=hour)).strftime("%Y-%m-%d %H:%M:%S.000")
        row = dict(counters, hour=start, records=2, audit_events=2)
        if hour == 1:
            row.update(json.loads(os.environ["FIXTURE_ACTIVITY"]))
        if mode == "raw-field":
            row["@message"] = os.environ["FIXTURE_SENTINEL"]
        rows.append([{"field": key, "value": str(value)} for key, value in row.items()])
    result = {"status": "Complete", "statistics": {"recordsMatched": len(rows) * 2}, "results": rows}
else:
    raise SystemExit(f"unexpected operation: {operation}")
print(json.dumps(result))
'''


class AuditCollector(unittest.TestCase):
    def collect(self, mode):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            install_register(directory)
            aws = directory / "aws"
            aws.write_text(f"#!{sys.executable}\n" + AWS)
            aws.chmod(0o700)
            output = directory / "evidence.json"
            day = (datetime.now(timezone.utc).date() - timedelta(days=2)).isoformat()
            env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}", FIXTURE_MODE=mode, RSC_CHECK=FOLDER.name,
                       FIXTURE_TOTALS=json.dumps(TOTALS), FIXTURE_ACTIVITY=json.dumps(
                           {**ACTIVITY, "rbac_binding_changes": 1} if mode == "binding-detail" else ACTIVITY),
                       FIXTURE_SENTINEL=SENTINEL,
                       RSC_OUT=str(output), RSC_ENV="integration", RSC_DATE=day, AWS_PROFILE="test-reader",
                       RSC_LOOKUP_INTERVAL="0")
            result = subprocess.run([sys.executable, FOLDER / "collect", "regional"], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = output.read_text()
            self.assertNotIn(SENTINEL, evidence)
            doc = json.loads(evidence)
            self.assertEqual((doc["check"], doc["target"], doc["covers_date"]), (FOLDER.name, "regional", day))
            return doc["regions"][0]["clusters"][0]

    def test_reads_all_positive_hours_and_interpretable_counters(self):
        cluster = self.collect("complete")
        self.assertEqual(cluster["problems"], [])
        audit = cluster["audit"]
        self.assertEqual(len(audit["positive_hours"]), 24)
        self.assertEqual(audit["missing_hours"], [])
        self.assertEqual(audit["totals"], {**TOTALS, **ACTIVITY})

    def test_missing_hour_is_recorded_separately_from_observed_activity(self):
        audit = self.collect("missing-hour")["audit"]
        self.assertEqual(len(audit["positive_hours"]), 23)
        self.assertEqual(len(audit["missing_hours"]), 1)
        self.assertTrue(audit["missing_hours"][0].endswith("T00:00:00Z"))
        self.assertEqual(audit["totals"], {**TOTALS, **ACTIVITY})

    def test_retains_binding_result_for_review(self):
        cluster = self.collect("binding-detail")
        self.assertEqual(cluster["problems"], [])
        change, = cluster["audit"]["binding_changes"]
        self.assertEqual(change["audit_id"], "sample-audit-id")
        self.assertEqual(change["role_ref"]["name"], "example-role")
        self.assertEqual(change["subjects"][0]["name"], "example")
        self.assertIsNone(change["approved_by"])
        approval = {
            "actor": change["actor"], "starts": change["time"], "expires": "9999-12-31T23:59:59Z",
            "verbs": ["patch"], "target": {key: change[key] for key in ("resource", "namespace", "name")},
            "role-ref": change["role_ref"], "subjects": list(reversed(change["subjects"])),
        }
        self.assertTrue(binding_matches(approval, change))
        self.assertFalse(binding_matches({**approval, "expires": change["time"]}, change))
        self.assertFalse(binding_matches({**approval, "subjects": []}, change))
        self.assertFalse(binding_matches(approval, {**change, "impersonated_user": "example-operator"}))

    def test_denied_query_keeps_coverage_unknown(self):
        cluster = self.collect("access-denied")
        self.assertIsNone(cluster["audit"])
        self.assertEqual(cluster["problems"], ["audit log query access denied"])

    def test_unexpected_columns_are_discarded(self):
        cluster = self.collect("raw-field")
        self.assertIsNone(cluster["audit"])
        self.assertEqual(cluster["problems"], ["unexpected audit summary fields"])
