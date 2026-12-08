"""Read reviewed baseline files at a pinned private default-branch revision."""

import base64
import binascii
import ipaddress
import json
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

import yaml
from jsonschema import Draft202012Validator

from collectors.github.commits import Containment, GhError, SHA_RE, read_head
from collectors.runtime import CollectionError
from lib.day_window import parse_time

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "registers/schema"
REGISTERS = ("entry-points", "network-paths")
PROW_LABEL_ACTOR = "openshift-ci[bot]"
PROW_MERGER = "openshift-merge-bot[bot]"


class RegisterError(CollectionError):
    """The collector cannot establish usable reviewed register evidence."""


class _UniqueKeys(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise RegisterError("register YAML has duplicate keys")
        return result


# Keep YAML dates as strings so the JSON Schema validates the original value.
_UniqueKeys.add_constructor("tag:yaml.org,2002:timestamp", _UniqueKeys.construct_scalar)


def _yaml(text):
    try:
        return yaml.load(text, Loader=_UniqueKeys)
    except yaml.YAMLError:
        raise RegisterError("register YAML could not be parsed") from None


def _endpoint(endpoint, account):
    if "cidr" in endpoint:
        try:
            return {"cidr": str(ipaddress.ip_network(endpoint["cidr"], strict=True))}
        except ValueError:
            raise RegisterError("network path has an invalid network CIDR") from None
    return {"account": account, **endpoint}


def validate(name, text):
    """Validate the schema and cross-field constraints without exposing entry values."""
    if name not in REGISTERS:
        raise RegisterError("unknown baseline register")
    record = _yaml(text)
    schema = json.loads((SCHEMA_DIR / f"{name}.json").read_text())
    error = next(Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
                 .iter_errors(record), None)
    if error is not None:
        raise RegisterError(f"{name} schema violation at {error.json_path} ({error.validator})")
    ids = set()
    scopes = set()
    for row in record["scopes"]:
        scope_key = (row["environment"], row["account"], row["region"])
        if scope_key in scopes:
            raise RegisterError(f"{name} has a duplicate environment, account and region scope")
        scopes.add(scope_key)
        selectors = set()
        for entry in row["entries"]:
            if entry["id"] in ids:
                raise RegisterError(f"{name} entries have a duplicate ID")
            ids.add(entry["id"])
            if name == "entry-points":
                resource = entry["resource"]
                if resource["type"] not in row["resource-types"]:
                    raise RegisterError(f"{name} entry has a resource type outside the declared scope")
                selector = (resource["type"], resource["name"])
            else:
                source = _endpoint(entry["source"], row["account"])
                destination = _endpoint(entry["destination"], row["account"])
                ports = entry.get("ports")
                if ports and ports["from"] > ports["to"]:
                    raise RegisterError(f"{name} entry has a reversed port range")
                selector = (tuple(sorted(source.items())), tuple(sorted(destination.items())),
                            entry["protocol"], tuple(sorted((ports or {}).items())))
            if selector in selectors:
                raise RegisterError(f"{name} has duplicate resource or path selectors")
            selectors.add(selector)
    return record


def _sha(value):
    return isinstance(value, str) and SHA_RE.fullmatch(value) is not None


def _login(actor):
    login = (actor or {}).get("login")
    return login.lower() if isinstance(login, str) else None


def _before(value, merge_time):
    try:
        return isinstance(value, str) and parse_time(value) <= merge_time
    except ValueError:
        return False


class RegisterReader:
    """Pin one default-branch SHA for every register read by this consumer."""

    def __init__(self, gh, records):
        if records is None:
            raise RegisterError("this environment has no baseline register source")
        self.gh = gh
        self.repository = records["repository"]
        self.directory = records["registers"]
        self.repo = f"repos/{self.repository}"
        self.contains = Containment(gh, self.repository)
        try:
            meta = gh.api(self.repo)
            branch = meta.get("default_branch")
            if meta.get("visibility") not in {"internal", "private"} or not branch:
                raise RegisterError("the register repository must be non-public and have a default branch")
            self.branch = branch
            self.revision = read_head(gh, self.repository, quote(branch, safe=""))["sha"]
        except RegisterError:
            raise
        except (GhError, CollectionError, ValueError, AttributeError):
            raise RegisterError("could not pin the register repository default branch") from None

    def _file(self, path, revision, absent_ok=False):
        try:
            blob = self.gh.api(f"{self.repo}/contents/{quote(path)}?ref={revision}")
        except GhError as error:
            if absent_ok and "HTTP 404" in str(error):
                return None
            raise RegisterError(f"could not read {Path(path).name} at the recorded revision") from None
        if (not isinstance(blob, dict) or blob.get("type") != "file" or blob.get("path") != path
                or not _sha(blob.get("sha")) or blob.get("encoding") != "base64"):
            raise RegisterError(f"invalid GitHub file response for {Path(path).name}")
        try:
            return blob["sha"], base64.b64decode(blob["content"].replace("\n", ""), validate=True).decode("utf-8")
        except (AttributeError, KeyError, TypeError, binascii.Error, UnicodeError):
            raise RegisterError(f"could not decode {Path(path).name}") from None

    def _pages(self, path):
        pages = self.gh.api(f"{self.repo}/{path}?per_page=100", "--paginate", "--slurp")
        if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
            raise RegisterError("invalid paginated GitHub evidence")
        rows = [row for page in pages for row in page]
        if any(not isinstance(row, dict) for row in rows):
            raise RegisterError("invalid GitHub evidence row")
        return rows

    def _change(self, path, blob):
        query = urlencode({"sha": self.revision, "path": path, "per_page": 1})
        history = self.gh.api(f"{self.repo}/commits?{query}")
        if not isinstance(history, list) or not history or not _sha(history[0].get("sha")):
            raise RegisterError("could not find the register's last change at the pinned revision")
        last_change = history[0]
        associated = self._pages(f"commits/{last_change['sha']}/pulls")
        merged = [pr for pr in associated if pr.get("merged_at") and (pr.get("base") or {}).get("ref") == self.branch]
        if len(merged) != 1 or type(merged[0].get("number")) is not int:
            raise RegisterError("the last register change has no unambiguous default-branch pull request")
        pr = self.gh.api(f"{self.repo}/pulls/{merged[0]['number']}")
        base = pr.get("base") or {}
        head = (pr.get("head") or {}).get("sha")
        merge = pr.get("merge_commit_sha")
        if (not pr.get("merged") or base.get("ref") != self.branch
                or (base.get("repo") or {}).get("full_name", "").lower() != self.repository.lower()
                or not _sha(head) or not _sha(merge) or not isinstance(pr.get("merged_at"), str)):
            raise RegisterError("could not tie the register to a merged default-branch pull request")
        files = self._pages(f"pulls/{pr['number']}/files")
        if len(files) != pr.get("changed_files") or not any(
                row.get("filename") == path and row.get("sha") == blob for row in files):
            raise RegisterError("the reviewed pull request does not match the pinned register contents")
        if self._file(path, merge)[0] != blob:
            raise RegisterError("the reviewed merge does not match the pinned register contents")
        if not self.contains(merge, self.revision):
            raise RegisterError("the reviewed merge is outside the pinned default-branch history")
        parents = [parent.get("sha") for parent in self.gh.api(f"{self.repo}/commits/{merge}").get("parents", [])]
        if not parents or not _sha(parents[0]) or not (
                parents[1:] == [head] or len(parents) == 1 and parents[0] == base.get("sha")):
            raise RegisterError("could not establish the default-branch revision before the merge")
        owners_path = f"{self.directory}/OWNERS"
        previous = self._file(owners_path, parents[0], absent_ok=True)
        if previous is None:
            if not any(row.get("filename") == owners_path and row.get("status") == "added" for row in files):
                raise RegisterError("the register has no pre-existing OWNERS approval policy")
            previous = self._file("OWNERS", parents[0])
        return pr, previous[1], {_login(pr.get("user")), _login(last_change.get("author"))}

    def _approval(self, pr, owners, authors):
        config = _yaml(owners)
        allowed = config.get("approvers") if isinstance(config, dict) else None
        if not isinstance(allowed, list) or not allowed or any(not isinstance(login, str) or not login for login in allowed):
            raise RegisterError("the preceding OWNERS file has no usable approvers")
        if _login(pr.get("user")) is None:
            raise RegisterError("the register pull request author could not be identified")
        eligible = {login.lower() for login in allowed} - authors
        merge_time = parse_time(pr["merged_at"])
        number = pr["number"]
        reviews = self._pages(f"pulls/{number}/reviews")
        decisions = {}
        for review in sorted(reviews, key=lambda row: row.get("submitted_at") or ""):
            actor = review.get("user") or {}
            login = _login(actor)
            if (login in eligible and actor.get("type") == "User" and _before(review.get("submitted_at"), merge_time)
                    and review.get("state") in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}):
                decisions[login] = review
        for login, review in decisions.items():
            if review["state"] == "APPROVED" and review.get("commit_id") == pr["head"]["sha"]:
                return {"approver": login, "approval_source": "github-review"}
        if _login(pr.get("merged_by")) != PROW_MERGER:
            raise RegisterError("the final register revision has no independent OWNER review")
        labels = {}
        for event in self._pages(f"issues/{number}/timeline"):
            label = (event.get("label") or {}).get("name")
            if (label in {"approved", "lgtm"} and event.get("event") in {"labeled", "unlabeled"}
                    and _before(event.get("created_at"), merge_time)):
                labels[label] = event["event"] == "labeled" and _login(event.get("actor")) == PROW_LABEL_ACTOR
        if labels != {"approved": True, "lgtm": True}:
            raise RegisterError("Prow did not mark the register pull request approved and reviewed at merge")
        commands = {}
        comments = self._pages(f"issues/{number}/comments")
        for comment in sorted(comments, key=lambda row: row.get("created_at") or ""):
            actor = comment.get("user") or {}
            login = _login(actor)
            created = comment.get("created_at")
            if login in eligible and actor.get("type") == "User" and _before(created, merge_time):
                if comment.get("updated_at") != created:
                    commands[login] = False  # The original command cannot be reconstructed.
                    continue
                for line in (comment.get("body") or "").splitlines():
                    command = line.rstrip()
                    if command in {"/approve", "/approve cancel"}:
                        commands[login] = command == "/approve"
        for login, approved in commands.items():
            if approved:
                return {"approver": login, "approval_source": "prow"}
        raise RegisterError("Prow history has no independent OWNER approval")

    def read(self, name, *, environment, today=None):
        """Return active entries in this environment and their provenance."""
        if name not in REGISTERS:
            raise RegisterError("unknown baseline register")
        path = f"{self.directory}/{name}.yaml"
        try:
            blob, text = self._file(path, self.revision)
            record = validate(name, text)
            rows = [item for item in record["scopes"] if item["environment"] == environment]
            if not rows:
                raise RegisterError(f"{name} does not declare scope for the selected environment")
            pr, owners, authors = self._change(path, blob)
            approval = self._approval(pr, owners, authors)
        except (GhError, ValueError, KeyError, TypeError, AttributeError):
            raise RegisterError(f"could not establish reviewed evidence for {name}") from None
        today = today or datetime.now(timezone.utc).date()
        active, expired, scope = [], [], []
        for row in rows:
            scope.append({key: value for key, value in row.items() if key != "entries"})
            account, region = row["account"], row["region"]
            for entry in row["entries"]:
                cutoff = entry.get("expires")
                if cutoff and today >= date.fromisoformat(cutoff):
                    expired.append(entry["id"])
                    continue
                scoped = {**entry, "environment": environment}
                if name == "entry-points":
                    scoped["resource"] = {**entry["resource"], "account": account, "region": region}
                else:
                    scoped.update(account=account, region=region, source=_endpoint(entry["source"], account),
                                  destination=_endpoint(entry["destination"], account))
                active.append(scoped)
        return {"entries": active, "expired_ids": expired, "scope": scope,
                "provenance": {"repository": self.repository, "path": path, "branch": self.branch,
                               "revision": self.revision, "blob": blob, "pull_request": pr["number"],
                               "reviewed_revision": pr["head"]["sha"], "merged_revision": pr["merge_commit_sha"],
                               **approval}}
