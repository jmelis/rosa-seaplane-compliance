import base64
import json
import sys
import unittest
from datetime import date
from pathlib import Path
from urllib.parse import urlencode

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors.github.commits import GhError
from collectors.github.registers import RegisterError, RegisterReader, validate
from tool import environment


REPO = "sample/baselines"
RECORDS = {"repository": REPO, "registers": "compliance/registers"}
PATH = "compliance/registers/entry-points.yaml"
OWNERS = "compliance/registers/OWNERS"
HEAD, MERGE, PREVIOUS, CHANGE, BLOB = [letter * 40 for letter in "abcde"]
MERGED_AT = "2026-03-03T00:00:00Z"
APPROVED_AT = "2026-03-02T00:00:00Z"
REFERENCE = f"https://github.com/sample/design/blob/{HEAD}/network.md"
SCOPE = {"environment": "integration", "account": "regional", "region": "us-east-1"}


def entry_points(**fields):
    entry = {"id": "platform-api", "resource": {"type": "apigateway-rest", "name": "fixture-api"},
             "protections": {"transport": "tls", "authentication": "aws-iam", "required-controls": []},
             "dns": {"custom-hostnames": ["api.example.com"], "allow-default-endpoint": True},
             "source-reference": REFERENCE}
    entry.update(fields)
    return {"version": 1, "scopes": [{**SCOPE, "resource-types": ["apigateway-rest"], "entries": [entry]}]}


def network_paths(**fields):
    entry = {"id": "https-ingress", "source": {"cidr": "192.0.2.0/24"},
             "destination": {"type": "apigateway-rest", "name": "fixture-api"},
             "protocol": "tcp", "ports": {"from": 443, "to": 443}, "action": "allow",
             "protection": {"transport": "tls", "authentication": "aws-iam"}, "source-reference": REFERENCE}
    entry.update(fields)
    return {"version": 1, "scopes": [{**SCOPE, "entries": [entry]}]}


def contents(path, text, sha=BLOB):
    return {"type": "file", "path": path, "encoding": "base64", "sha": sha,
            "content": base64.b64encode(text.encode()).decode()}


def actor(login, kind="User"):
    return {"login": login, "type": kind}


class GitHub:
    def __init__(self, path=PATH, data=None):
        self.repo = f"repos/{REPO}"
        self.query = urlencode({"sha": HEAD, "path": path, "per_page": 1})
        base = {"ref": "main", "sha": PREVIOUS, "repo": {"full_name": REPO}}
        file_body = yaml.safe_dump(entry_points(expires=date(2026, 4, 1)) if data is None else data)
        self.responses = {
            "": {"default_branch": "main", "visibility": "internal"},
            "commits/main": {"sha": HEAD, "commit": {"committer": {"date": MERGED_AT}}},
            f"contents/{path}?ref={HEAD}": contents(path, file_body),
            f"contents/{path}?ref={MERGE}": contents(path, file_body),
            f"contents/{OWNERS}?ref={PREVIOUS}": contents(OWNERS, "approvers: [reviewer, author, contributor]"),
            f"commits?{self.query}": [{"sha": CHANGE, "author": actor("contributor")}],
            f"commits/{CHANGE}/pulls?per_page=100": [[{"number": 7, "base": base, "merged_at": MERGED_AT}]],
            "pulls/7": {"number": 7, "merged": True, "merged_at": MERGED_AT, "user": actor("author"),
                        "base": base, "head": {"sha": CHANGE}, "merge_commit_sha": MERGE, "changed_files": 1},
            "pulls/7/files?per_page=100": [[{"filename": path, "sha": BLOB, "status": "modified"}]],
            f"compare/{MERGE}...{HEAD}": {"status": "ahead"},
            f"commits/{MERGE}": {"parents": [{"sha": PREVIOUS}, {"sha": CHANGE}]},
            "pulls/7/reviews?per_page=100": [[], [self.review("reviewer")]],
        }
        self.calls = []

    @staticmethod
    def review(login, revision=CHANGE, at=APPROVED_AT, state="APPROVED"):
        return {"user": actor(login), "state": state, "commit_id": revision, "submitted_at": at}

    def with_prow(self, reviewer="reviewer"):
        self.responses["pulls/7"]["merged_by"] = actor("openshift-merge-bot[bot]", "Bot")
        self.responses["pulls/7/reviews?per_page=100"] = [[]]
        self.responses["issues/7/timeline?per_page=100"] = [[
            {"event": "labeled", "label": {"name": label}, "actor": actor("openshift-ci[bot]", "Bot"),
             "created_at": APPROVED_AT} for label in ("approved", "lgtm")]]
        self.responses["issues/7/comments?per_page=100"] = [[
            {"user": actor(reviewer), "created_at": APPROVED_AT, "updated_at": APPROVED_AT, "body": "/approve"}]]

    def api(self, endpoint, *args):
        self.calls.append(endpoint)
        key = endpoint.removeprefix(self.repo).lstrip("/")
        if key not in self.responses:
            raise GhError("gh: Not Found (HTTP 404)")
        if "per_page=100" in key:
            assert args == ("--paginate", "--slurp")
        return self.responses[key]


class RegisterValidation(unittest.TestCase):
    def test_schemas_accept_valid_private_proposals(self):
        self.assertEqual(validate("entry-points", yaml.safe_dump(entry_points())), entry_points())
        self.assertEqual(validate("network-paths", yaml.safe_dump(network_paths())), network_paths())

    def test_duplicate_keys_and_ids_are_incomplete(self):
        with self.assertRaisesRegex(RegisterError, "duplicate keys"):
            validate("entry-points", "version: 1\nversion: 1\n")
        record = entry_points()
        record["scopes"][0]["entries"] *= 2
        with self.assertRaisesRegex(RegisterError, "duplicate ID"):
            validate("entry-points", yaml.safe_dump(record))

    def test_scope_and_path_fields(self):
        for data, reason in [(network_paths(source={"cidr": "192.0.2.1/24"}), "invalid network CIDR"),
                             (network_paths(ports={"from": 443, "to": 80}), "reversed port range"),
                             (network_paths(environment="stage"), "schema violation"),
                             (network_paths(protocol="all"), "schema violation")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(RegisterError, reason):
                validate("network-paths", yaml.safe_dump(data))
        with self.assertRaisesRegex(RegisterError, "violates|violation at"):
            validate("entry-points", yaml.safe_dump(entry_points(expires="2026-02-31")))
        record = entry_points()
        record["scopes"][0]["resource-types"] = ["load-balancer"]
        with self.assertRaisesRegex(RegisterError, "outside the declared scope"):
            validate("entry-points", yaml.safe_dump(record))

    def test_gateway_dns_uses_hostnames_and_an_explicit_default_endpoint_choice(self):
        for dns in ({"custom-hostnames": ["https://api.example.com/v1"], "allow-default-endpoint": True},
                    {"custom-hostnames": ["*"], "allow-default-endpoint": True},
                    {"custom-hostnames": [], "allow-default-endpoint": False},
                    {"custom-hostnames": ["api.example.com"]}):
            with self.subTest(dns=dns), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate("entry-points", yaml.safe_dump(entry_points(dns=dns)))
        for dns in ({"custom-hostnames": [], "allow-default-endpoint": True},
                    {"custom-hostnames": ["api.example.com"], "allow-default-endpoint": False}):
            record = entry_points(dns=dns)
            self.assertEqual(validate("entry-points", yaml.safe_dump(record)), record)

    def test_duplicate_scopes_and_equivalent_named_path_selectors_are_rejected(self):
        record = network_paths()
        scope, = record["scopes"]
        record["scopes"].append({**scope, "entries": []})
        with self.assertRaisesRegex(RegisterError, "duplicate environment, account and region scope"):
            validate("network-paths", yaml.safe_dump(record))
        record["scopes"].pop()
        entry, = scope["entries"]
        scope["entries"].append({**entry, "id": "another-path", "destination": {"account": "regional", **entry["destination"]}})
        with self.assertRaisesRegex(RegisterError, "duplicate resource or path selectors"):
            validate("network-paths", yaml.safe_dump(record))

    def test_shipped_environments_use_the_same_private_records_source(self):
        for name in ("integration", "stage"):
            self.assertEqual(environment.load(name)["records"],
                             {"repository": "openshift-online/rosa-seaplane-internal", "registers": "compliance/registers"})


class ReviewProvenance(unittest.TestCase):
    def setUp(self):
        self.gh = GitHub()

    def read(self, today=date(2026, 3, 10)):
        return RegisterReader(self.gh, RECORDS).read("entry-points", environment="integration", today=today)

    def test_environment_scope_must_be_declared(self):
        with self.assertRaisesRegex(RegisterError, "does not declare scope"):
            RegisterReader(self.gh, RECORDS).read("entry-points", environment="stage")

    def test_scoped_network_paths_inherit_the_scope_and_keep_explicit_cross_account_selectors(self):
        record = network_paths(source={"type": "vpc", "name": "fixture-vpc", "account": "management-mc01"})
        record["scopes"].append({**SCOPE, "environment": "stage", "entries": []})
        gh = GitHub("compliance/registers/network-paths.yaml", record)
        reader = RegisterReader(gh, RECORDS)
        result = reader.read("network-paths", environment="integration")
        entry, = result["entries"]
        self.assertEqual({key: entry[key] for key in SCOPE}, SCOPE)
        self.assertEqual(entry["source"]["account"], "management-mc01")
        self.assertEqual(entry["destination"]["account"], "regional")
        self.assertEqual(result["scope"], [SCOPE])
        self.assertEqual(reader.read("network-paths", environment="stage")["entries"], [])

    def test_native_review_pins_the_file_and_expires_entries_at_utc_boundary(self):
        result = self.read()
        self.assertEqual(result["entries"][0]["id"], "platform-api")
        self.assertEqual(result["entries"][0]["environment"], "integration")
        self.assertEqual(result["entries"][0]["resource"], {"type": "apigateway-rest", "name": "fixture-api",
                                                          "account": "regional", "region": "us-east-1"})
        self.assertEqual(result["entries"][0]["dns"]["custom-hostnames"], ["api.example.com"])
        self.assertEqual(result["provenance"], {"repository": REPO, "branch": "main", "path": PATH,
                                               "revision": HEAD, "blob": BLOB, "pull_request": 7,
                                               "reviewed_revision": CHANGE, "merged_revision": MERGE,
                                               "approver": "reviewer", "approval_source": "github-review"})
        expired = self.read(date(2026, 4, 1))
        self.assertEqual(expired["entries"], [])
        self.assertEqual(expired["expired_ids"], ["platform-api"])

    def test_rejects_an_earlier_revision_self_approval_and_revision_authors(self):
        for review in (GitHub.review("reviewer", PREVIOUS), GitHub.review("author"),
                       GitHub.review("contributor"), GitHub.review("outsider"),
                       GitHub.review("reviewer", at="2026-03-04T00:00:00Z")):
            self.gh.responses["pulls/7/reviews?per_page=100"] = [[review]]
            with self.subTest(review=review), self.assertRaisesRegex(RegisterError, "no independent OWNER review"):
                self.read()

    def test_a_changes_requested_review_revokes_prior_approval(self):
        self.gh.responses["pulls/7/reviews?per_page=100"] = [[GitHub.review("reviewer"),
            GitHub.review("reviewer", at="2026-03-02T01:00:00Z", state="CHANGES_REQUESTED")]]
        with self.assertRaisesRegex(RegisterError, "no independent OWNER review"):
            self.read()

    def test_pinned_file_must_match_the_reviewed_change_and_default_branch(self):
        self.gh.responses["pulls/7/files?per_page=100"][0][0]["sha"] = CHANGE
        with self.assertRaisesRegex(RegisterError, "does not match the pinned register contents"):
            self.read()
        self.gh = GitHub()
        self.gh.responses[f"compare/{MERGE}...{HEAD}"] = {"status": "diverged"}
        with self.assertRaisesRegex(RegisterError, "outside the pinned default-branch history"):
            self.read()

    def test_direct_push_and_public_repository_are_incomplete(self):
        self.gh.responses[f"commits/{CHANGE}/pulls?per_page=100"] = [[]]
        with self.assertRaisesRegex(RegisterError, "no unambiguous default-branch pull request"):
            self.read()
        self.gh.responses[""]["visibility"] = "public"
        with self.assertRaisesRegex(RegisterError, "must be non-public"):
            self.read()

    def test_bootstrap_uses_root_owners_before_the_merge(self):
        self.gh.responses.pop(f"contents/{OWNERS}?ref={PREVIOUS}")
        self.gh.responses["pulls/7"]["changed_files"] = 2
        self.gh.responses["pulls/7/files?per_page=100"][0].append({"filename": OWNERS, "status": "added"})
        self.gh.responses[f"contents/OWNERS?ref={PREVIOUS}"] = contents("OWNERS", "approvers: [reviewer]")
        self.assertEqual(self.read()["provenance"]["approver"], "reviewer")
        self.gh.responses[f"contents/OWNERS?ref={PREVIOUS}"] = contents("OWNERS", "approvers: [someone-else]")
        with self.assertRaisesRegex(RegisterError, "no independent OWNER review"):
            self.read()

    def test_prow_requires_independent_approval_and_bot_review_labels_at_merge(self):
        self.gh.with_prow()
        self.assertEqual(self.read()["provenance"]["approval_source"], "prow")
        self.gh.responses["issues/7/timeline?per_page=100"][0].append(
            {"event": "unlabeled", "label": {"name": "lgtm"}, "actor": actor("openshift-ci[bot]", "Bot"),
             "created_at": "2026-03-02T01:00:00Z"})
        with self.assertRaisesRegex(RegisterError, "Prow did not mark"):
            self.read()
        self.gh.with_prow("author")
        with self.assertRaisesRegex(RegisterError, "no independent OWNER approval"):
            self.read()


if __name__ == "__main__":
    unittest.main()
