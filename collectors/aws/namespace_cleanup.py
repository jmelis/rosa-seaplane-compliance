"""Verify NetworkPolicy deletion as part of a completed Kubernetes namespace teardown."""

from collections import defaultdict

from collectors.aws import cluster_activity, logs_insights
from collectors.runtime import CollectionError
from lib.day_window import parse_time

POLICY_DELETE = r'''successful = 1 and dry_run = 0 and api_group = "networking.k8s.io"
    and resource = "networkpolicies" and verb like /^(delete|deletecollection)$/'''
NAMESPACE_CONTROLLER = "kubernetes:system:serviceaccount:kube-system:namespace-controller"

DETAILS = r'''
| filter (POLICY_DELETE) or (successful = 1 and dry_run = 0 and api_group = "" and resource = "namespaces"
    and (verb = "create" or verb = "delete" or subresource = "finalize"))
| fields e.auditID as audit_id, e.requestReceivedTimestamp as received_at, e.stageTimestamp as completed_at,
         e.responseObject.metadata.uid as uid, e.responseObject.metadata.deletionTimestamp as deletion_at,
         e.responseObject.status.phase as phase,
         if(ispresent(e.responseObject.spec), if(ispresent(e.responseObject.spec.finalizers[0]), 1, 0), -1) as has_finalizers
| display audit_id, received_at, completed_at, uid, deletion_at, phase, has_finalizers,
          actor_id, impersonated_user, resource, subresource, verb, object_name, object_namespace
'''.replace("POLICY_DELETE", POLICY_DELETE)


def collect(aws, region, group, window, events, count):
    rows = logs_insights.query(aws, region=region, log_group=group, start=window["start"], end=window["end"],
                               expression=events + cluster_activity.IDENTITY + DETAILS,
                               timeout_seconds=240)["rows"]
    ids = {row.get("audit_id") for row in rows}
    if (None in ids or "" in ids or len(ids) != len(rows)
            or sum(row.get("resource") == "networkpolicies" for row in rows) != count):
        raise CollectionError("namespace cleanup details disagree with the policy deletion count or audit IDs")
    return matched_deletions(rows)


def matched_deletions(rows):
    by_namespace = defaultdict(list)
    for row in rows:
        namespace = row.get("object_namespace") if row["resource"] == "networkpolicies" else row.get("object_name")
        if not namespace:
            raise CollectionError("namespace cleanup evidence could not identify the namespace")
        try:
            start, end = (parse_time(row[key]) for key in ("received_at", "completed_at"))
        except (KeyError, ValueError):
            raise CollectionError("namespace cleanup evidence has an invalid timestamp") from None
        if end < start:
            raise CollectionError("namespace cleanup evidence has reversed request timestamps")
        by_namespace[namespace].append((start, end, row))

    matches = []
    for namespace, timeline in by_namespace.items():
        deletion = None
        policies = []
        for start, end, row in sorted(timeline, key=lambda event: event[0]):
            trustworthy_controller = row.get("actor_id") == NAMESPACE_CONTROLLER and not row.get("impersonated_user")
            if row["resource"] == "networkpolicies":
                if trustworthy_controller and row["verb"] == "deletecollection":
                    policies.append((start, end, row["audit_id"]))
                continue
            fingerprint = (row.get("uid"), row.get("deletion_at"))
            if row["verb"] == "delete":
                deletion = (end, fingerprint, row["audit_id"]) if all(fingerprint) and row.get("phase") == "Terminating" else None
                policies = []
                continue
            if (deletion is not None and row["verb"] == "update" and row.get("subresource") == "finalize" and trustworthy_controller
                    and row.get("has_finalizers") == "0" and row.get("phase") == "Terminating"
                    and fingerprint == deletion[1]):
                matches.extend({"namespace": namespace, "audit_id": audit_id, "namespace_delete_id": deletion[2],
                                "namespace_finalize_id": row["audit_id"]}
                               for policy_start, policy_end, audit_id in policies
                               if deletion[0] <= policy_start <= policy_end <= start)
            # A create or finalize ends the previous lifecycle, even if it cannot prove cleanup.
            deletion = None
            policies = []
    return matches
