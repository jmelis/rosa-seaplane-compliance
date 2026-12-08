import runpy
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
collector = runpy.run_path(str(HERE / "collect"))
observe = collector["observe_region"]

from collectors.aws.client import AwsError

ACCOUNT = "1" * 12
GROUP_ARN = f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:example"
TRAIL = {"TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/example",
         "HomeRegion": "us-east-1", "Name": "example", "IsMultiRegionTrail": True,
         "S3BucketName": "example-audit-bucket", "LogFileValidationEnabled": True,
         "KmsKeyId": "example-key", "CloudWatchLogsLogGroupArn": GROUP_ARN + ":*"}


class FakeAws:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def call(self, service, action, *options, region):
        self.calls.append((service, action))
        assert region == "us-east-1" and "--region" in options
        result = self.responses[(service, action)]
        if isinstance(result, Exception):
            raise result
        return result


class AuditLogEvidence(unittest.TestCase):
    def setUp(self):
        self.sources = {
            ("cloudtrail", "describe-trails"): {"trailList": [dict(TRAIL)]},
            ("cloudtrail", "get-trail-status"): {"IsLogging": True},
            ("logs", "describe-log-groups"): {"logGroups": [
                {"logGroupName": "example", "arn": GROUP_ARN + ":*", "kmsKeyId": "example-key", "retentionInDays": 365},
            ]},
            ("s3api", "get-public-access-block"): {"PublicAccessBlockConfiguration": {
                key: True for key in collector["BLOCK_SETTINGS"]}},
            ("s3api", "get-bucket-policy-status"): {"PolicyStatus": {"IsPublic": False}},
        }

    def test_exact_log_group_and_bucket_protections_are_observed(self):
        aws = FakeAws(self.sources)
        region = observe(aws, "us-east-1")
        trail, = region["trails"]
        self.assertTrue(trail["customer_key"])
        self.assertTrue(trail["cloudwatch"]["customer_key"])
        self.assertEqual(trail["cloudwatch"]["retention_days"], 365)
        self.assertTrue(trail["bucket"]["blocks_public"])
        self.assertNotIn(("s3api", "get-bucket-acl"), aws.calls)
        self.assertEqual(region["problems"], [])

    def test_absent_trail_key_remains_known_when_bucket_reads_are_denied(self):
        del self.sources[("cloudtrail", "describe-trails")]["trailList"][0]["KmsKeyId"]
        denied = AwsError("AccessDenied")
        for action in ("get-public-access-block", "get-bucket-policy-status", "get-bucket-acl"):
            self.sources[("s3api", action)] = denied
        region = observe(FakeAws(self.sources), "us-east-1")
        trail, = region["trails"]
        self.assertFalse(trail["customer_key"])
        self.assertIsNone(trail["bucket"]["policy_public"])
        self.assertEqual(len(region["problems"]), 3)

    def test_prefix_match_alone_does_not_establish_log_group_encryption(self):
        self.sources[("logs", "describe-log-groups")]["logGroups"][0]["arn"] = GROUP_ARN + "-other:*"
        region = observe(FakeAws(self.sources), "us-east-1")
        trail, = region["trails"]
        self.assertIsNone(trail["cloudwatch"])
        self.assertTrue(region["problems"])
