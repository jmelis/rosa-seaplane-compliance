import json
import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

CHECK = Path(__file__).resolve().parent
ADMIN = {"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": "*"}}
AWS_ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def policy_response():
    return {
        "Policies": [{
            "Arn": AWS_ADMIN,
            "PolicyVersionList": [
                {"IsDefaultVersion": False, "Document": {"Statement": "old"}},
                {"IsDefaultVersion": True, "Document": quote(json.dumps(ADMIN))},
            ],
        }],
        "UserDetailList": [{"UserName": "example-user", "UserPolicyList": [], "AttachedManagedPolicies": []}],
        "GroupDetailList": [{"GroupName": "example-group", "AttachedManagedPolicies": [],
                             "GroupPolicyList": [{"PolicyName": "inline-admin", "PolicyDocument": ADMIN}]}],
        "RoleDetailList": [
            {"RoleName": "example-role", "RoleId": "example-id", "RolePolicyList": [],
             "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": AWS_ADMIN}]},
            {"RoleName": "service-linked", "Path": "/aws-service-role/example.amazonaws.com/",
             "RolePolicyList": [], "AttachedManagedPolicies": []},
        ],
    }


class FakeAws:
    def __init__(self, value):
        self.value = value

    def call(self, service, op, *args):
        assert (service, op) == ("iam", "get-account-authorization-details")
        assert args == ("--filter", "User", "Group", "Role", "LocalManagedPolicy", "AWSManagedPolicy")
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class AdminCollector(unittest.TestCase):
    def collect(self, value):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        with patch.dict(collector.__globals__, {"Aws": lambda _: FakeAws(value)}):
            with patch.dict(os.environ, {"AWS_PROFILE": "rsc-example-ro", "RSC_CHECK": "iam-admin-policies"}):
                return collector("example")

    def test_reads_default_managed_policy_version_and_inline_group_grant(self):
        evidence = self.collect(policy_response())
        user, group, role = evidence["principals"]
        self.assertEqual(evidence["problems"], [])
        self.assertEqual(user["grants"], [])
        self.assertEqual(group["grants"], [{"name": "inline-admin", "type": "inline", "conditional": False}])
        self.assertEqual(role["grants"], [{"name": "AdministratorAccess", "type": "managed", "conditional": False}])
        self.assertNotIn("arn:", json.dumps(evidence))

    def test_retains_other_principals_when_a_managed_policy_is_unreadable(self):
        value = policy_response()
        value["Policies"] = []
        _, group, role = self.collect(value)["principals"]
        self.assertEqual(len(group["grants"]), 1)
        self.assertEqual(role["grants"], [])
        self.assertIn("could not be assessed", role["problems"][0])

    def test_truncated_or_denied_inventory_is_incomplete(self):
        for value in ({"NextToken": "next"}, OSError("unavailable")):
            with self.subTest(value=value):
                evidence = self.collect(value)
                self.assertEqual(evidence["principals"], [])
                self.assertEqual(evidence["problems"], ["IAM authorization inventory could not be read completely"])
