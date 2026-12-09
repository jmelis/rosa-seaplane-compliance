"""Match Kubernetes audit events to reviewed activity in the private register."""

import json
from collections import defaultdict
from itertools import pairwise

from collectors.aws import logs_insights
from collectors.runtime import CollectionError
from lib.day_window import fmt, parse_time

IDENTITY = r'''
| fields coalesce(e.user.extra.arn[0], "") as provider_arn,
         coalesce(e.user.extra.canonicalArn[0], "") as canonical_arn,
         coalesce(e.impersonatedUser.username, "") as impersonated_user,
         coalesce(e.objectRef.namespace, "") as object_namespace,
         coalesce(e.responseObject.metadata.name, e.objectRef.name, "") as object_name
| fields if(provider_arn like /^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:[^ ]+$/,
           if(canonical_arn like /^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)\/.+$/, canonical_arn, provider_arn),
           "") as iam_principal
| fields if(iam_principal != "", concat("iam:", iam_principal),
           if(username != "", concat("kubernetes:", username), "")) as actor_id'''

BINDING_CHANGE = r'''successful = 1 and dry_run = 0 and verb like /^(create|update|patch)$/
    and api_group = "rbac.authorization.k8s.io" and resource like /^(rolebindings|clusterrolebindings)$/
    and subresource = ""'''

_WRITE_TARGET = {"api-group": "api_group", "resource": "resource", "subresource": "subresource",
                 "namespace": "object_namespace", "name": "object_name"}
_WRITE_FIELDS = ("actor_id", "impersonated_user", "verb", "interactive", "node_authenticated", *_WRITE_TARGET.values())
_AUTHENTICATED_WRITES = "\n| filter write = 1 and actor != \"anonymous\""


def _write_matches(entry, row, at):
    return (entry["starts"] <= at < entry["expires"]
            and entry["actor"] == row["actor_id"]
            and entry.get("impersonated-user", "") == row["impersonated_user"]
            and row["verb"] in entry["verbs"]
            and all(row[_WRITE_TARGET[key]] == value for key, value in entry["target"].items())
            and (not entry.get("node-authenticated") or row["node_authenticated"] == "1"))


def _controller_matches(controllers, row, at):
    return (row["interactive"] == "0"
            and any(_write_matches(entry, row, at) for entry in controllers.get(row["actor_id"], ())))


def _grouped_writes(expression, entries):
    named_types = sorted({f"{target['api-group']}/{target['resource']}"
                          for entry in entries if "name" in (target := entry["target"])})
    group = expression + _AUTHENTICATED_WRITES
    fields = (*_WRITE_FIELDS[:-1], "reviewed_name")
    names = f'if(concat(api_group, "/", resource) in {json.dumps(named_types)}, object_name, "")'
    if not named_types:
        names = '""'
    if len(group) + len(names) > 9500:
        names = "object_name"
    return group + f"\n| fields {names} as reviewed_name\n| stats count(*) as count by " + ", ".join(fields)


def _count_controller_writes(read, expression, window, controllers, total):
    entries = [entry for scopes in controllers.values() for entry in scopes]
    start, end = window["start"], window["end"]
    # A group can count against a scope only while that scope is active.
    boundaries = {value for entry in entries for key in ("starts", "expires")
                  if start < (value := entry[key]) < end}
    query = _grouped_writes(expression, entries)
    observed = matched = 0
    for first, last in pairwise(sorted({start, end, *boundaries})):
        result = read(query, first, last, aggregate=True)
        seen = set()
        window_count = 0
        for row in result["rows"]:
            row["object_name"] = row.pop("reviewed_name", None)
            try:
                count = int(row["count"])
                key = tuple(row[field] for field in _WRITE_FIELDS)
            except (KeyError, ValueError):
                raise CollectionError("grouped write evidence lacks a usable count or target") from None
            if count <= 0 or None in key or key in seen:
                raise CollectionError("grouped write evidence contains an invalid or repeated group")
            seen.add(key)
            window_count += count
            if _controller_matches(controllers, row, first):
                matched += count
        if window_count != result["statistics"]["recordsMatched"]:
            raise CollectionError("grouped write counts disagree with the query result")
        observed += window_count
    if observed != total:
        raise CollectionError("grouped write counts disagree with the authenticated write total")
    return matched


def approved_writes(aws, region, group, window, expression, total, entries, *, verified=()):
    """Count registered and independently verified writes once per audit event."""
    controllers, operators = defaultdict(list), defaultdict(list)
    for entry in entries:
        if entry["kind"] == "controller-write":
            controllers[entry["actor"]].append(entry)
        if entry["kind"] == "operator-write":
            operators[entry["audit-id"]].append(entry)

    def read(query, start, end, *, aggregate=False):
        return logs_insights.query(aws, region=region, log_group=group, start=start, end=end,
                                   expression=query, aggregate=aggregate, timeout_seconds=240)

    matched = _count_controller_writes(read, expression, window, controllers, total) if controllers else 0
    verified_ids = set()
    for row in verified:
        audit_id = row["audit_id"]
        if audit_id in verified_ids:
            raise CollectionError("verified writes have a duplicate audit ID")
        verified_ids.add(audit_id)
        try:
            at = fmt(parse_time(int(row["timestamp_ms"]) // 1000))
            if not _controller_matches(controllers, row, at):
                matched += 1
        except (KeyError, ValueError, OverflowError, OSError):
            raise CollectionError("verified writes lack a usable timestamp or target") from None
    operator_ids = list(operators)
    for offset in range(0, len(operator_ids), 200):
        audit_ids = operator_ids[offset:offset + 200]
        query = (expression + _AUTHENTICATED_WRITES + f"\n| filter e.auditID in {json.dumps(audit_ids)}"
                 + "\n| fields e.auditID as audit_id, toMillis(@timestamp) as timestamp_ms"
                 + "\n| display audit_id, timestamp_ms, " + ", ".join(_WRITE_FIELDS))
        rows = read(query, window["start"], window["end"])["rows"]
        seen = set()
        for row in rows:
            audit_id = row.get("audit_id")
            if audit_id not in audit_ids or audit_id in seen:
                raise CollectionError("operator write evidence contains an unexpected or repeated audit ID")
            seen.add(audit_id)
            try:
                at = fmt(parse_time(int(row["timestamp_ms"]) // 1000))
                if (audit_id not in verified_ids
                        and any(_write_matches(entry, row, at) for entry in operators[audit_id])
                        and not _controller_matches(controllers, row, at)):
                    matched += 1
            except (KeyError, ValueError, OverflowError, OSError):
                raise CollectionError("operator write evidence lacks a usable timestamp or target") from None
    if matched > total:
        raise CollectionError("reviewed write count exceeds the authenticated write total")
    return matched


def binding_changes(aws, region, group, window, events, count, entries, *, selection=None):
    if count == 0:
        return []
    query = events + IDENTITY + "\n| filter " + BINDING_CHANGE
    if selection:
        query += "\n| filter " + selection
    query += r'''
| fields e.auditID as audit_id, toMillis(@timestamp) as timestamp_ms,
         e.requestReceivedTimestamp as received_at,
         e.responseObject.roleRef.apiGroup as role_group, e.responseObject.roleRef.kind as role_kind,
         e.responseObject.roleRef.name as role_name, jsonStringify(e.responseObject.subjects) as subjects
| display audit_id, timestamp_ms, received_at, actor_id, impersonated_user, verb, resource, object_namespace, object_name,
          role_group, role_kind, role_name, subjects'''
    rows = logs_insights.query(aws, region=region, log_group=group, start=window["start"], end=window["end"],
                               expression=query, timeout_seconds=240)["rows"]
    if count is not None and len(rows) != count:
        raise CollectionError("binding details disagree with the binding count")
    changes = []
    seen = set()
    approvals = [entry for entry in entries if entry["kind"] == "binding"]
    for row in rows:
        change = binding_change(row)
        if change["audit_id"] in seen:
            raise CollectionError("binding details contain a duplicate audit ID")
        seen.add(change["audit_id"])
        change["approved_by"] = next((entry["id"] for entry in approvals if binding_matches(entry, change)), None)
        changes.append(change)
    return changes


def _subjects(subjects):
    """Keep Kubernetes Subject fields and compare lists independently of order."""
    if not isinstance(subjects, list):
        raise ValueError("invalid subjects")
    selected = []
    for subject in subjects:
        if (not isinstance(subject, dict) or set(subject) - {"kind", "name", "apiGroup", "namespace"}
                or not all(isinstance(value, str) for value in subject.values())
                or subject.get("kind") not in {"User", "Group", "ServiceAccount"} or not subject.get("name")):
            raise ValueError("invalid subject")
        selected.append({**subject, "apiGroup": subject.get("apiGroup", ""), "namespace": subject.get("namespace", "")})
    return sorted(selected, key=lambda subject: (subject["kind"], subject["name"], subject["apiGroup"], subject["namespace"]))


def binding_change(row):
    try:
        timestamp = int(row["timestamp_ms"])
        audit_id = row["audit_id"]
        if not audit_id:
            raise ValueError("empty audit ID")
        time = fmt(parse_time(timestamp // 1000))
    except (KeyError, ValueError, OverflowError, OSError):
        raise CollectionError("binding detail lacks a usable audit ID or timestamp") from None
    try:
        subjects = _subjects(json.loads(row["subjects"]))
    except (KeyError, ValueError):
        subjects = None
    role_ref = {"apiGroup": row.get("role_group", ""), "kind": row.get("role_kind", ""),
                "name": row.get("role_name", "")}
    return {"audit_id": audit_id, "time": time, "received_at": row.get("received_at") or None, "actor": row.get("actor_id", ""),
            "impersonated_user": row.get("impersonated_user", ""), "verb": row.get("verb", ""),
            "resource": row.get("resource", ""), "namespace": row.get("object_namespace", ""),
            "name": row.get("object_name", ""), "role_ref": role_ref if all(role_ref.values()) else None,
            "subjects": subjects}


def binding_matches(entry, change):
    target = entry["target"]
    return (entry["starts"] <= change["time"] < entry["expires"]
            and entry.get("audit-id", change["audit_id"]) == change["audit_id"]
            and entry["actor"] == change["actor"]
            and entry.get("impersonated-user", "") == change["impersonated_user"]
            and change["verb"] in entry["verbs"]
            and all(target[key] == change[key] for key in ("resource", "namespace", "name"))
            and entry["role-ref"] == change["role_ref"]
            and _subjects(entry["subjects"]) == change["subjects"])
