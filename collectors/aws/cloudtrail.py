"""Look up credential activity in a regional CloudTrail event history."""
import json
from datetime import datetime

from collectors.aws.client import Aws
from lib.day_window import utc_iso

SAMPLE_PER_KEY = 20
ROOT_PAGE_CAP = 40


def principal_of(identity: dict, fallback: str) -> str:
    kind = identity.get("type")
    if kind == "IAMUser":
        return identity.get("userName") or fallback or "unknown"
    if kind == "Root":
        return "root"
    # Never a session name: it can be a person. The role that issued it, if any.
    issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    return issuer.get("userName") or (kind or "unknown").lower()


def credential_type(identity: dict, key_id: str) -> str:
    kind = identity.get("type")
    if kind == "IAMUser" or key_id.startswith("AKIA"):
        # An IAM user's call is long-term even when the key is a session key: a session
        # derived from a long-term key still starts from one.
        return "long-term"
    if key_id.startswith("ASIA"):
        return "temporary"
    return "none"


def normalize_event(event: dict, region: str) -> dict:
    detail = json.loads(event.get("CloudTrailEvent") or "{}")
    identity = detail.get("userIdentity") or {}
    key_id = identity.get("accessKeyId") or event.get("AccessKeyId") or ""
    kind = identity.get("type") or "unknown"
    return {
        "time": utc_iso(event["EventTime"]),
        "event_name": event.get("EventName") or detail.get("eventName") or "unknown",
        "event_source": event.get("EventSource") or detail.get("eventSource") or "unknown",
        "principal_type": {"IAMUser": "iam-user", "Root": "root", "AssumedRole": "assumed-role"}.get(kind, kind.lower()),
        "principal": principal_of(identity, event.get("Username")),
        "credential_type": credential_type(identity, key_id),
        "region": region,
    }


def lookup_args(attribute: str, value: str, region: str, start: datetime, end: datetime, token: str = None) -> list:
    args = ["cloudtrail", "lookup-events", "--region", region,
            "--lookup-attributes", f"AttributeKey={attribute},AttributeValue={value}",
            "--start-time", utc_iso(start.timestamp()), "--end-time", utc_iso(end.timestamp()),
            "--max-results", "50"]
    return args + (["--next-token", token] if token else [])


def in_day(event: dict, start: datetime, end: datetime) -> bool:
    """CloudTrail's end time is inclusive: keep only events in the half-open [start, end)."""
    return start <= datetime.fromisoformat(utc_iso(event["EventTime"]).replace("Z", "+00:00")) < end


def lookup_key(aws: Aws, key_id: str, region: str, start: datetime, end: datetime):
    """(sample, events_seen, truncated) for one key in one region. Stops at the first events."""
    sample, seen, token = [], 0, None
    while True:
        page = aws.call(*lookup_args("AccessKeyId", key_id, region, start, end, token), region=region)
        batch = [e for e in page.get("Events") or [] if in_day(e, start, end)]
        seen += len(batch)
        for e in batch:
            if len(sample) < SAMPLE_PER_KEY:
                sample.append(normalize_event(e, region))
        token = page.get("NextToken")
        if seen:  # any event made with a long-term key proves it authenticated in the window
            return sample, seen, bool(token) or seen > len(sample)
        if not token:
            return sample, 0, False


def lookup_root(aws: Aws, region: str, start: datetime, end: datetime):
    """(sample, long_term_seen, resolved): root events carry no key, so only calls made
    with a long-term key count. Unresolved if the page cap is hit without finding any."""
    sample, found, token, pages = [], 0, None, 0
    while pages < ROOT_PAGE_CAP:
        page = aws.call(*lookup_args("Username", "root", region, start, end, token), region=region)
        pages += 1
        for e in page.get("Events") or []:
            if not in_day(e, start, end):
                continue
            n = normalize_event(e, region)
            if n["credential_type"] == "long-term":
                found += 1
                if len(sample) < SAMPLE_PER_KEY:
                    sample.append(n)
        token = page.get("NextToken")
        if found:
            return sample, found, True
        if not token:
            return sample, 0, True
    return sample, 0, False
