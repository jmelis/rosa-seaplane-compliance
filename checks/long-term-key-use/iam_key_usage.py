"""Combine the IAM inventory and regional CloudTrail observations."""
from datetime import datetime, timezone

from collectors.aws import cloudtrail, iam
from collectors.aws.client import Aws, AwsError
from lib.day_window import utc_iso
from collectors.runtime import check_limits

LIMITATIONS = check_limits(__file__)
HOME_REGION = "us-east-1"
SOURCE = "cloudtrail-event-history+iam-last-used"


def collect(aws: Aws, check_id: str, target: str, day: dict, regions: list, now: datetime = None) -> dict:
    now = now or datetime.now(timezone.utc)
    start = datetime.fromisoformat(day["start"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(day["end"].replace("Z", "+00:00"))
    regions = [HOME_REGION] + [r for r in regions if r != HOME_REGION]
    inventory = iam.list_keys(aws)
    root = iam.root_has_keys(aws)
    errors, keys, events = 0, [], []

    for k in inventory:
        rec = {"principal_type": "iam-user", "principal": k["principal"], "key_suffix": k["key_id"][-4:],
               "active": k["active"], "last_used": None, "last_used_in_window": False, "last_used_region": None,
               "last_used_region_checked": True, "cross_checked": False, "events_found": 0, "events_truncated": False}
        try:
            used = iam.last_used(aws, k["key_id"])
            rec["cross_checked"] = True
            if used.get("LastUsedDate"):
                rec["last_used"] = utc_iso(used["LastUsedDate"])
                rec["last_used_in_window"] = start <= datetime.fromisoformat(rec["last_used"].replace("Z", "+00:00")) < end
                region = used.get("Region")
                rec["last_used_region"] = region if region and region != "N/A" else None
                rec["last_used_region_checked"] = rec["last_used_region"] is None or rec["last_used_region"] in regions
        except AwsError:
            errors += 1
        for region in regions:
            try:
                sample, seen, truncated = cloudtrail.lookup_key(aws, k["key_id"], region, start, end)
            except AwsError:
                errors += 1
                continue
            rec["events_found"] += seen
            rec["events_truncated"] = rec["events_truncated"] or truncated
            events.extend(sample)
            if seen:
                break  # proven; no need to search the other regions
        keys.append(rec)

    if root:
        rec = {"principal_type": "root", "principal": "root", "key_suffix": None, "active": True, "last_used": None,
               "last_used_in_window": False, "last_used_region": None, "last_used_region_checked": True,
               "cross_checked": False, "events_found": 0, "events_truncated": False}
        for region in regions:
            try:
                sample, found, resolved = cloudtrail.lookup_root(aws, region, start, end)
            except AwsError:
                errors += 1
                continue
            if not resolved:
                errors += 1  # could not rule out use of a root key
            rec["events_found"] += found
            events.extend(sample)
            if found:
                break
        keys.append(rec)

    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "check": check_id,
        "collected_at": stamp,
        "target": target,
        "target_type": "aws-account",
        "covers_date": day["covers_date"],
        "window": {"start": day["start"], "end": day["end"]},
        "collection": {
            "complete": errors == 0, "source": SOURCE, "regions": regions,
            "keys_checked": len(keys), "lookup_errors": errors, "limitations": LIMITATIONS, "generated_at": stamp,
        },
        "keys": keys,
        "events": sorted(events, key=lambda e: e["time"], reverse=True),
    }
