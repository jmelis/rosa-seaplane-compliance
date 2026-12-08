"""Read the execution metadata used to correlate ZOA and Kubernetes audit events."""

import json
import re

from collectors.aws import logs_insights
from collectors.runtime import CollectionError
from lib.day_window import parse_time

EXECUTION_FIELDS = (
    "executionId", "targetCluster", "action", "scope", "executionMode", "operator", "approvedBy",
    "status", "dispatchedAt", "completedAt", "revision",
)
EXECUTION_USERNAME = r"^system:serviceaccount:zoa-jobs:zoa-exec-([0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$"
WRITE_IDENTITY = f"(username like /{EXECUTION_USERNAME}/ or impersonated_user like /{EXECUTION_USERNAME}/)"


def read_execution(aws, region, table, execution_id):
    aliases = {f"#a{index}": field for index, field in enumerate(EXECUTION_FIELDS)}
    response = aws.call(
        "dynamodb", "get-item", "--region", region, "--table-name", table,
        "--key", json.dumps({"executionId": {"S": execution_id}}), "--consistent-read",
        "--projection-expression", ", ".join(aliases), "--expression-attribute-names", json.dumps(aliases),
        region=region,
    )
    if not isinstance(response, dict):
        raise CollectionError("ZOA GetItem returned an invalid response")
    if "Item" not in response:
        return None
    item = response["Item"]
    if not isinstance(item, dict) or set(item) - set(EXECUTION_FIELDS):
        raise CollectionError("ZOA GetItem returned unexpected attributes")
    execution = {}
    for field, attr in item.items():
        if not isinstance(attr, dict) or set(attr) != {"S"} or not isinstance(attr["S"], str):
            raise CollectionError("ZOA execution metadata has an invalid attribute type")
        execution[field] = attr["S"]
    if execution.get("executionId") != execution_id:
        raise CollectionError("ZOA execution ID does not match the requested ID")
    return execution


def correlate_writes(aws, reader, region, cluster, table, window, expression, count):
    """Resolve execution IDs for writes made with ZOA's per-execution identities."""
    group = f"/aws/eks/{cluster}/cluster"
    result = logs_insights.query(
        aws, region=region, log_group=group, start=window["start"], end=window["end"],
        expression=expression + f"\n| filter write = 1 and {WRITE_IDENTITY}" + r'''
| fields e.auditID as audit_id, e.requestReceivedTimestamp as received_at,
         coalesce(e.user.extra.`authentication.kubernetes.io/pod-name`[0], "") as pod_name
| display audit_id, received_at, actor_id, username, impersonated_user, pod_name,
          verb, api_group, resource, subresource, object_namespace, object_name''',
        timeout_seconds=240,
    )
    rows = result["rows"]
    audit_ids = {row.get("audit_id") for row in rows}
    if len(rows) != count or len(audit_ids) != count or None in audit_ids or "" in audit_ids:
        raise CollectionError("ZOA write details disagree with the count or have unusable audit IDs")
    identity = aws.call("sts", "get-caller-identity")
    account = identity.get("Account") if isinstance(identity, dict) else None
    if not isinstance(account, str) or not re.fullmatch(r"[0-9]{12}", account):
        raise CollectionError("could not identify the EKS account for the ZOA write review")
    lambda_actor = f"iam:arn:aws:iam::{account}:role/{cluster}-zoa-lambda"
    executions = {}
    writes = []
    for row in rows:
        event = {
            "audit_id": row["audit_id"], "received_at": row.get("received_at", ""),
            "actor": row.get("actor_id", ""), "impersonated_user": row.get("impersonated_user", ""),
            "pod_name": row.get("pod_name", ""), "verb": row.get("verb", ""),
            "api_group": row.get("api_group", ""), "resource": row.get("resource", ""),
            "subresource": row.get("subresource", ""), "namespace": row.get("object_namespace", ""),
            "name": row.get("object_name", ""), "execution_id": None, "execution": None, "problem": None,
        }
        writes.append(event)
        execution_id, mode = _execution_identity(row, lambda_actor)
        if execution_id is None:
            event["problem"] = "audit identity does not establish a ZOA execution"
            continue
        event["execution_id"] = execution_id
        if execution_id not in executions:
            executions[execution_id] = read_execution(reader, region, table, execution_id)
        record = executions[execution_id]
        if record is None:
            event["problem"] = "execution ID was not found"
        elif not _execution_matches(record, cluster, mode, event["received_at"]):
            event["problem"] = "execution target, mode, operator or time did not match the audit event"
        else:
            event["execution"] = {
                "action": record["action"], "mode": record["executionMode"], "status": record["status"],
                "dispatched_at": record["dispatchedAt"], "completed_at": record["completedAt"],
                "approver_recorded": bool(record.get("approvedBy")),
                "revision": record.get("revision") or None,
            }
    return writes


def _execution_identity(row, lambda_actor):
    impersonated = row.get("impersonated_user", "")
    username = row.get("username", "")
    match = re.fullmatch(EXECUTION_USERNAME, impersonated or username)
    if not match:
        return None, None
    execution_id = match[1]
    actor = row.get("actor_id")
    if impersonated and actor == lambda_actor:
        return execution_id, "sync"
    if (not impersonated and actor == f"kubernetes:{username}"
            and row.get("pod_name", "").startswith(f"zoa-{execution_id}-")):
        return execution_id, "async"
    return None, None


def _execution_matches(record, cluster, mode, received_at):
    if (record.get("targetCluster") != cluster or record.get("executionMode") != mode
            or record.get("scope") not in {"kube", "kube-api"} or not record.get("operator")
            or not record.get("action") or not record.get("status")):
        return False
    try:
        return parse_time(record["dispatchedAt"]) <= parse_time(received_at) <= parse_time(record["completedAt"])
    except (KeyError, ValueError):
        return False
