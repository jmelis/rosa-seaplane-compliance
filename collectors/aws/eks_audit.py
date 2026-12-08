"""Collect UTC-hour counts from EKS audit streams without returning audit records."""

import os
from datetime import datetime, timedelta, timezone

from collectors.aws import eks, logs_insights
from collectors.aws.client import Aws
from collectors.runtime import CollectionError
from lib.day_window import configured_window, fmt, parse_time
from tool import environment

# Parse at the source. Callers append a stats query that returns numeric counts only.
EVENTS = r'''filter @logStream like /^kube-apiserver-audit-/
| fields jsonParse(@message) as e
| fields if(e.kind = "Event" and e.apiVersion = "audit.k8s.io/v1" and ispresent(e.auditID), 1, 0) as recognized,
         coalesce(e.verb, "") as verb, coalesce(e.requestURI, "") as uri,
         coalesce(e.objectRef.resource, "") as resource, coalesce(e.objectRef.subresource, "") as subresource,
         coalesce(e.objectRef.apiGroup, "") as api_group, coalesce(e.responseStatus.code, 0) as code,
         coalesce(e.user.username, "") as username
| fields if(recognized = 1 and e.stage = "ResponseComplete", 1, 0) as completed,
         if(uri like /[?&]dryRun=All(&|$)/, 1, 0) as dry_run
| fields if(completed = 1 and code >= 200 and code < 300, 1, 0) as successful'''


def audit_enabled(cluster):
    logging = cluster.get("logging", {})
    settings = logging.get("clusterLogging", []) if isinstance(logging, dict) else None
    if not isinstance(settings, list):
        raise CollectionError("invalid cluster logging configuration")
    values = set()
    for item in settings:
        if (not isinstance(item, dict) or type(item.get("enabled")) is not bool
                or not isinstance(item.get("types"), list)
                or any(not isinstance(kind, str) or not kind for kind in item["types"])):
            raise CollectionError("invalid cluster log type configuration")
        if "audit" in item["types"]:
            values.add(item["enabled"])
    if len(values) > 1:
        raise CollectionError("conflicting audit logging settings")
    return True in values


def query_counts(aws, region, group, window, expression, counters):
    result = logs_insights.query(aws, region=region, log_group=group, start=window["start"], end=window["end"],
                                 expression=EVENTS + "\n" + expression, aggregate=True, timeout_seconds=240)
    start = parse_time(window["start"])
    expected = [fmt(start + timedelta(hours=hour)) for hour in range(24)]
    seen, totals = {}, dict.fromkeys(counters, 0)
    raw_records = 0
    invalid_records = 0
    for row in result["rows"]:
        expected_columns = {"hour", "records", "audit_events", *counters}
        if set(row) - expected_columns:
            raise CollectionError("unexpected audit summary fields")
        missing = expected_columns - set(row)
        if missing:
            raise CollectionError("missing audit summary fields: " + ", ".join(sorted(missing)))
        try:
            hour = fmt(parse_time(row["hour"]))
            counts = {key: int(row[key]) for key in ("records", "audit_events", *counters)}
        except (TypeError, ValueError, OverflowError):
            raise CollectionError("invalid audit hour or counter") from None
        if (hour not in expected or hour in seen or counts["records"] <= 0
                or not 0 <= counts["audit_events"] <= counts["records"]
                or any(not 0 <= counts[counter] <= counts["audit_events"] for counter in counters)):
            raise CollectionError("invalid or duplicate audit hour or counter")
        raw_records += counts["records"]
        invalid_records += counts["records"] - counts["audit_events"]
        seen[hour] = counts["audit_events"]
        for counter in counters:
            totals[counter] += counts[counter]
    if raw_records != result["statistics"]["recordsMatched"]:
        raise CollectionError("audit counts disagree with the query result")
    return {"positive_hours": [{"start": hour, "events": seen[hour]} for hour in expected if seen.get(hour, 0) > 0],
            "missing_hours": [hour for hour in expected if not seen.get(hour, 0)],
            "invalid_records": invalid_records, "totals": totals}


def read_cluster(aws, region, name, discovered, declared, window, expression, counters):
    result = {"name": name, "problems": [], "audit": None}
    problems = result["problems"]
    if discovered is not None and name not in discovered:
        problems.append("declared cluster is absent from the live inventory")
    else:
        enabled = eks.observe(problems, "control-plane audit logging configuration",
                              lambda: audit_enabled(eks.describe_cluster(aws, region, name)), None)
        if enabled is False:
            problems.append("control-plane audit logging is disabled")
    if name not in declared:
        problems.append("cluster has no audit log group in the configured query scope")
        return result
    try:
        result["audit"] = query_counts(aws, region, f"/aws/eks/{name}/cluster", window, expression, counters)
    except logs_insights.LogsInsightsError as error:
        message = str(error).lower()
        if "denied" in message or "not authorized" in message:
            problems.append("audit log query access denied")
        else:
            problems.append("audit log query did not complete successfully")
    except CollectionError as error:
        problems.append(str(error))
    return result


def collect(target, expression, counters):
    env = environment.load()
    account = next((candidate for candidate in env["accounts"] if candidate["name"] == target), None)
    if account is None:
        raise CollectionError("target account is not configured")
    window = configured_window(os.getenv("RSC_DATE"))
    aws = Aws(os.environ["AWS_PROFILE"])
    regions = []
    for region in env["regions"]:
        problems = []
        declared = eks.declared_clusters(account, region)
        names = eks.observe(problems, "cluster inventory", lambda: eks.list_clusters(aws, region), None)
        clusters = [read_cluster(aws, region, name, names, declared, window, expression, counters)
                    for name in sorted(set(names or []) | set(declared))]
        regions.append({"region": region, "problems": problems, "clusters": clusters})
    return {"check": os.environ["RSC_CHECK"], "target": target, "collected_at": fmt(datetime.now(timezone.utc)),
            "covers_date": window["covers_date"], "window": {"start": window["start"], "end": window["end"]},
            "regions": regions}
