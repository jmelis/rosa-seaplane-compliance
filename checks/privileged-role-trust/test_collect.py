import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).resolve().parent
ADMIN = {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
BROAD_TRUST = {"Effect": "Allow", "Action": "sts:Assume*", "Principal": {"AWS": ["*"]}}


class FakeAws:
    def __init__(self, role_settings, policy=ADMIN):
        self.role_settings = role_settings
        self.policy = policy
        self.calls = []

    def call(self, service, op, *args):
        assert service == "iam"
        self.calls.append(op)
        if op == "get-account-authorization-details":
            assert args == ("--filter", "Role", "LocalManagedPolicy", "AWSManagedPolicy")
            return {
                "Policies": [],
                "RoleDetailList": [
                    {"RoleName": "example-role", "RoleId": "example-id", "AttachedManagedPolicies": [],
                     "RolePolicyList": [{"PolicyName": "example-policy", "PolicyDocument": self.policy}]},
                    {"RoleName": "ordinary-role", "RoleId": "ordinary-id", "AttachedManagedPolicies": [],
                     "RolePolicyList": []},
                ],
            }
        assert op == "get-role" and args == ("--role-name", "example-role")
        if isinstance(self.role_settings, Exception):
            raise self.role_settings
        return {"Role": {"RoleName": "example-role", "RoleId": "example-id", **self.role_settings}}


class TrustCollector(unittest.TestCase):
    def collect(self, aws):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        with patch.dict(collector.__globals__, {"Aws": lambda _: aws}):
            with patch.dict(os.environ, {"AWS_PROFILE": "rsc-example-ro", "RSC_CHECK": "privileged-role-trust"}):
                return collector("example")

    def test_collects_only_known_privileged_role_settings(self):
        aws = FakeAws({"MaxSessionDuration": 7200, "AssumeRolePolicyDocument": {"Statement": BROAD_TRUST}})
        evidence = self.collect(aws)
        self.assertEqual(evidence["roles"], [{"name": "example-role", "max_session_duration": 7200,
                                              "wildcard_trust": "unconditional", "problems": []}])
        self.assertEqual(evidence["problems"], [])
        self.assertEqual(aws.calls, ["get-account-authorization-details", "get-role"])

    def test_conditions_qualify_a_wildcard_trust_grant(self):
        trust = {**BROAD_TRUST, "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-fixture"}}}
        aws = FakeAws({"MaxSessionDuration": 3600, "AssumeRolePolicyDocument": {"Statement": trust}})
        role, = self.collect(aws)["roles"]
        self.assertEqual(role["wildcard_trust"], "unresolved")

    def test_lost_or_replaced_role_is_incomplete(self):
        for settings in (OSError("unavailable"), {"RoleId": "different-id"}):
            with self.subTest(settings=settings):
                role, = self.collect(FakeAws(settings))["roles"]
                self.assertIsNone(role["max_session_duration"])
                self.assertIsNone(role["wildcard_trust"])
                self.assertIn("role settings could not be read completely", role["problems"])

    def test_unavailable_duration_preserves_trust_observation(self):
        role, = self.collect(FakeAws({"AssumeRolePolicyDocument": {"Statement": BROAD_TRUST}}))["roles"]
        self.assertIsNone(role["max_session_duration"])
        self.assertEqual(role["wildcard_trust"], "unconditional")
