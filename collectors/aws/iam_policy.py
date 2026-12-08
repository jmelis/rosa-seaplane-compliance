"""Normalize directly assigned IAM policies and configured role trust."""

import json
from fnmatch import fnmatchcase
from urllib.parse import unquote

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError

ENTITIES = (
    ("User", "UserDetailList"),
    ("Group", "GroupDetailList"),
    ("Role", "RoleDetailList"),
)
READ_ERRORS = (AwsError, CollectionError, OSError, TypeError, ValueError)


def records(obj, key):
    value = obj.get(key)
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise CollectionError(f"invalid or missing IAM {key}")
    return value


def statements(value):
    """AWS may return a JSON document or its URL-encoded string representation."""
    if isinstance(value, str):
        value = json.loads(unquote(value))
    if not isinstance(value, dict):
        raise CollectionError("invalid IAM policy document")
    entries = value.get("Statement")
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list) or not entries or not all(
        isinstance(row, dict) and row.get("Effect") in ("Allow", "Deny") for row in entries
    ):
        raise CollectionError("invalid IAM policy statements")
    return entries


def strings(value):
    if isinstance(value, str) and value:
        return [value]
    if isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
        return value
    raise CollectionError("invalid IAM policy field")


def managed_documents(policies):
    documents = {}
    for policy in policies:
        arn = policy.get("Arn")
        if not isinstance(arn, str):
            continue
        try:
            defaults = [version for version in records(policy, "PolicyVersionList")
                        if version.get("IsDefaultVersion") is True]
            if len(defaults) == 1 and arn not in documents:
                documents[arn] = defaults[0].get("Document")
            else:
                documents[arn] = None
        except CollectionError:
            documents[arn] = None
    return documents


def summarize_principal(kind, principal, managed):
    name = principal.get(kind + "Name")
    if not isinstance(name, str) or not name:
        raise CollectionError("IAM principal has no name")
    item = {"type": kind.lower(), "name": name, "grants": [], "problems": [],
            "permissions_boundary": bool(principal.get("PermissionsBoundary")), "explicit_deny": False}
    for key in (kind + "PolicyList", "AttachedManagedPolicies"):
        try:
            policies = records(principal, key)
        except CollectionError:
            item["problems"].append(f"{key} was unavailable")
            continue
        for policy in policies:
            source = policy.get("PolicyName")
            if not isinstance(source, str) or not source:
                item["problems"].append("an associated policy name was unavailable")
                continue
            if key == "AttachedManagedPolicies":
                arn = policy.get("PolicyArn")
                document = managed.get(arn) if isinstance(arn, str) else None
                source_kind = "managed"
            else:
                document = policy.get("PolicyDocument")
                source_kind = "inline"
            try:
                summarize_grant(item, source, source_kind, statements(document))
            except READ_ERRORS:
                item["problems"].append(f"{source_kind} policy {source} could not be assessed")
    item["grants"] = sorted(item["grants"], key=lambda grant: (grant["type"], grant["name"], grant["conditional"]))
    return item


def summarize_grant(item, name, kind, entries):
    for entry in entries:
        if entry["Effect"] == "Deny":
            item["explicit_deny"] = True
            continue
        action = strings(entry.get("Action", entry.get("NotAction")))
        resource = strings(entry.get("Resource", entry.get("NotResource")))
        if "NotAction" in entry or "NotResource" in entry:
            broad_action = "NotAction" in entry and "*" not in action and "*" in resource
            broad_resource = "NotResource" in entry and "*" in action and "*" not in resource
            if broad_action or broad_resource:
                item["problems"].append(f"{kind} policy {name} has a broad exclusion requiring review")
            continue
        if "*" in action and "*" in resource:
            condition = entry.get("Condition", {})
            if not isinstance(condition, dict):
                raise CollectionError("invalid IAM policy condition")
            grant = {"name": name, "type": kind, "conditional": bool(condition)}
            if grant not in item["grants"]:
                item["grants"].append(grant)


def inventory(aws, *, roles_only=False):
    """Collect examined principals and inventory gaps without retaining raw policies."""
    evidence = {"principals": [], "problems": []}
    entities = ENTITIES[-1:] if roles_only else ENTITIES
    filters = [kind for kind, _ in entities] + ["LocalManagedPolicy", "AWSManagedPolicy"]
    try:
        data = aws.call("iam", "get-account-authorization-details", "--filter", *filters)
        if not isinstance(data, dict) or data.get("IsTruncated") or data.get("Marker") or data.get("NextToken"):
            raise CollectionError("invalid or truncated IAM inventory")
    except READ_ERRORS:
        evidence["problems"].append("IAM authorization inventory could not be read completely")
        return evidence, {}
    try:
        managed = managed_documents(records(data, "Policies"))
    except CollectionError:
        managed = {}
        evidence["problems"].append("IAM managed policies could not be inventoried")
    role_ids = {}
    for kind, key in entities:
        try:
            principals = records(data, key)
        except CollectionError:
            evidence["problems"].append(f"IAM {kind.lower()} inventory could not be read")
            continue
        for principal in principals:
            if kind == "Role" and str(principal.get("Path", "")).startswith("/aws-service-role/"):
                continue
            try:
                item = summarize_principal(kind, principal, managed)
            except READ_ERRORS:
                evidence["problems"].append(f"an IAM {kind.lower()} could not be assessed")
                continue
            evidence["principals"].append(item)
            if kind == "Role":
                role_ids[item["name"]] = principal.get("RoleId")
    return evidence, role_ids


def role_settings(aws, name, role_id):
    response = aws.call("iam", "get-role", "--role-name", name)
    role = response.get("Role") if isinstance(response, dict) else None
    if (not isinstance(role, dict) or role.get("RoleName") != name
            or not isinstance(role_id, str) or role.get("RoleId") != role_id):
        raise CollectionError("IAM role details do not match the inventory")
    return role


def wildcard_trust(value):
    """Classify plain wildcard AWS principals while leaving conditioned grants unresolved."""
    entries = statements(value)
    wildcard = False
    conditioned = False
    for entry in entries:
        if entry["Effect"] != "Allow":
            continue
        principal = entry.get("Principal")
        aws_principal = principal.get("AWS") if isinstance(principal, dict) else principal
        if aws_principal is None or "*" not in strings(aws_principal):
            continue
        actions = strings(entry.get("Action", entry.get("NotAction")))
        if "NotAction" not in entry and not any(fnmatchcase("sts:assumerole", action.lower()) for action in actions):
            continue
        condition = entry.get("Condition", {})
        if not isinstance(condition, dict):
            raise CollectionError("invalid IAM trust policy condition")
        if condition or "NotAction" in entry:
            conditioned = True
        else:
            wildcard = True
    if wildcard and not any(entry["Effect"] == "Deny" for entry in entries):
        return "unconditional"
    if wildcard or conditioned:
        return "unresolved"
    return "absent"
