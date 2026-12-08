"""Match Kubernetes audit events to reviewed activity in the private register."""

import json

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

_QL_TARGET = {"api-group": "api_group", "resource": "resource", "subresource": "subresource",
              "namespace": "object_namespace", "name": "object_name"}


def _any_scope(scopes):
    """Share identical conditions without changing which sets of conditions can match."""
    common = [term for term in scopes[0] if all(term in scope for scope in scopes[1:])]
    branches = [" and ".join(term for term in scope if term not in common) for scope in scopes]
    if all(branches):
        common.append("(" + " or ".join(f"({branch})" for branch in branches) + ")")
    return "(" + " and ".join(common) + ")"


def write_approval(entries):
    scopes_by_identity = {}
    for entry in entries:
        if entry["kind"] not in {"controller-write", "operator-write"}:
            continue
        start, end = (int(parse_time(entry[key]).timestamp()) * 1000 for key in ("starts", "expires"))
        identity = [f"actor_id = {json.dumps(entry['actor'])}",
                    f"toMillis(@timestamp) >= {start}", f"toMillis(@timestamp) < {end}",
                    f"impersonated_user = {json.dumps(entry.get('impersonated-user', ''))}"]
        if entry["kind"] == "controller-write":
            identity.append("interactive = 0")
            if entry.get("node-authenticated"):
                identity.append("node_authenticated = 1")
        else:
            identity.append(f"e.auditID = {json.dumps(entry['audit-id'])}")
        verbs = " or ".join(f"verb = {json.dumps(verb)}" for verb in entry["verbs"])
        target = [f"({verbs})", *(f"{_QL_TARGET[key]} = {json.dumps(value)}"
                                for key, value in entry["target"].items())]
        scopes_by_identity.setdefault(tuple(identity), []).append(target)
    # Keep each verb paired with its exact target when sharing a principal and validity interval.
    scopes = [[*identity, _any_scope(targets)] for identity, targets in scopes_by_identity.items()]
    return _any_scope(scopes) if scopes else "0 = 1"


def binding_changes(aws, region, group, window, events, count, entries):
    if not count:
        return []
    query = events + IDENTITY + "\n| filter " + BINDING_CHANGE + r'''
| fields e.auditID as audit_id, toMillis(@timestamp) as timestamp_ms,
         e.responseObject.roleRef.apiGroup as role_group, e.responseObject.roleRef.kind as role_kind,
         e.responseObject.roleRef.name as role_name, jsonStringify(e.responseObject.subjects) as subjects
| display audit_id, timestamp_ms, actor_id, impersonated_user, verb, resource, object_namespace, object_name,
          role_group, role_kind, role_name, subjects'''
    rows = logs_insights.query(aws, region=region, log_group=group, start=window["start"], end=window["end"],
                               expression=query, timeout_seconds=240)["rows"]
    if len(rows) != count:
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
    return {"audit_id": audit_id, "time": time, "actor": row.get("actor_id", ""),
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
