"""Summarize Argo CD application samples for the health policy."""
import math
import os
import re
from datetime import datetime, timezone

from collectors.aws.client import Aws
from lib.day_window import utc_iso
from collectors.aws.gateway import discover_base_url, read_credentials
from collectors.prometheus import Metrics, MetricsError
from collectors.runtime import CollectionError, check_limits

LIMITATIONS = check_limits(__file__)
METRIC = "argocd_app_info"
SOURCE = "deployment-metrics"
TARGET_TYPE = "deployment-cluster"
OBSERVED_MIN = 0.9
WINDOW_COVERAGE_MIN = 0.9
CLUSTER_RE = re.compile(r"[A-Za-z0-9_-]{1,63}")
BAD_HEALTH = {"degraded", "missing", "unknown"}
BAD_SYNC = {"out-of-sync", "unknown"}


def norm_sync(raw) -> str:
    return {"synced": "synced", "outofsync": "out-of-sync"}.get(str(raw or "").lower(), "unknown")


def norm_health(raw) -> str:
    value = str(raw or "").lower()
    return value if value in {"healthy", "progressing", "degraded", "missing", "suspended"} else "unknown"


def step_class(states: set) -> str:
    """Classify one step from the (sync, health) states shown at it."""
    if any(sync in BAD_SYNC or health in BAD_HEALTH for sync, health in states):
        return "bad"
    if all(sync == "synced" and health in {"healthy", "suspended"} for sync, health in states):
        return "ok"
    return "progressing"


def app_key(labels: dict) -> tuple:
    return (labels.get("name") or "", labels.get("project") or "")


def parse_age(result: list):
    """Seconds since the newest sample, or None when the query returned nothing."""
    if not result:
        return None
    try:
        age = float(result[0]["value"][1])
    except (KeyError, IndexError, ValueError, TypeError):
        return None
    return None if math.isnan(age) else age


def current_apps(result: list) -> dict:
    """{(name, project): [(sync, health), ...]} from an instant query."""
    apps = {}
    for series in result:
        labels = series.get("metric") or {}
        if not labels.get("name"):
            continue
        apps.setdefault(app_key(labels), []).append((norm_sync(labels.get("sync_status")), norm_health(labels.get("health_status"))))
    return apps


def timeline(result: list, start: float, step: int, steps: int) -> dict:
    """{(name, project): {step index: set of (sync, health)}} from a range query."""
    out = {}
    for series in result:
        labels = series.get("metric") or {}
        if not labels.get("name"):
            continue
        state = (norm_sync(labels.get("sync_status")), norm_health(labels.get("health_status")))
        per_app = out.setdefault(app_key(labels), {})
        for ts, _value in series.get("values") or []:
            idx = round((float(ts) - start) / step)
            if 0 <= idx < steps:
                per_app.setdefault(idx, set()).add(state)
    return out


def judge(per_step: dict, steps: int) -> dict:
    """The whole-window judgement for one application."""
    observed = len(per_step) / steps if steps else 0.0
    base = {"observed_fraction": round(observed, 3), "partially_observed": observed < OBSERVED_MIN,
            "unhealthy_for_window": False, "stuck_progressing_for_window": False}
    if observed < OBSERVED_MIN:
        return base
    classes = [step_class(states) for states in per_step.values()]
    if "ok" in classes:
        return base
    if "bad" in classes:
        base["unhealthy_for_window"] = True
    else:
        base["stuck_progressing_for_window"] = True
    return base


def state_of(states: list) -> tuple:
    """The (sync, health) to show for an application: the worst of the states it currently shows."""
    for sync, health in sorted(states, key=lambda s: (step_class({s}) != "bad", step_class({s}) != "progressing")):
        return sync, health
    return "unknown", "unknown"


def build_evidence(check_id: str, target: str, now: datetime, lookback_minutes: int, freshness_seconds: int, step_seconds: int,
                   age, current: dict, windowed: dict, steps: int, problems: list) -> dict:
    start_covered = {i for per_app in windowed.values() for i in per_app}
    window_coverage = len(start_covered) / steps if steps else 0.0
    if windowed and window_coverage < WINDOW_COVERAGE_MIN:
        problems.append(f"the metrics have gaps in the lookback window (samples at {window_coverage:.0%} of the steps)")
    if age is not None and age > freshness_seconds:
        problems.append(f"the newest sample is {age:.0f} seconds old, older than the {freshness_seconds} second freshness limit")
    if age is None and not problems:
        problems.append("the cluster reports no samples")
    if not current and not any("could not" in p or "answered" in p for p in problems):
        problems.append("the cluster reports no applications")

    applications = []
    for key in sorted(current):
        sync, health = state_of(current[key])
        verdict = judge(windowed.get(key, {}), steps)
        applications.append({"name": key[0], "project": key[1], "sync_state": sync, "health_state": health, **verdict})
    gone = len([k for k in windowed if k not in current])
    return {
        "check": check_id,
        "collected_at": utc_iso(now.timestamp()),
        "target": target,
        "target_type": TARGET_TYPE,
        "collection": {
            "complete": not problems,
            "source": SOURCE,
            "window_minutes": lookback_minutes,
            "step_seconds": step_seconds,
            "steps": steps,
            "freshness_seconds": freshness_seconds,
            "newest_sample_age_seconds": None if age is None else round(age, 1),
            "window_coverage": round(window_coverage, 3),
            "applications_gone_in_window": gone,
            "problems": problems,
            "limitations": LIMITATIONS,
            "generated_at": utc_iso(now.timestamp()),
        },
        "applications": applications,
    }


def collect(metrics: Metrics, check_id: str, target: str, now: datetime, lookback_minutes: int, freshness_seconds: int,
            step_seconds: int) -> dict:
    if not CLUSTER_RE.fullmatch(target):
        raise CollectionError("the cluster name is not a plain identifier")
    selector = f'{METRIC}{{cluster="{target}"}}'
    end = math.floor(now.timestamp())
    start = end - lookback_minutes * 60
    steps = (end - start) // step_seconds + 1
    problems, age, current, windowed = [], None, {}, {}
    try:
        age = parse_age(metrics.instant(f"time() - max(timestamp({selector}))", end))
        current = current_apps(metrics.instant(selector, end))
        windowed = timeline(metrics.range(selector, start, end, step_seconds), start, step_seconds, steps)
    except MetricsError as e:
        problems.append(f"could not read the metrics: {e}")
    return build_evidence(check_id, target, now, lookback_minutes, freshness_seconds, step_seconds, age, current, windowed, steps, problems)


def read_cluster(check_id, target, profile, region, lookback_minutes, freshness_seconds, step_seconds):
    if not re.fullmatch(r"rsc-[a-z0-9-]+-ro", profile):
        raise CollectionError(f"refusing profile {profile!r}: expected a read-only account profile")
    aws = Aws(profile)
    metrics = Metrics(discover_base_url(aws, region), read_credentials(aws), region,
                      timeout=float(os.getenv("RSC_METRICS_TIMEOUT", "30")))
    return collect(metrics, check_id, target, datetime.now(timezone.utc), lookback_minutes,
                   freshness_seconds, step_seconds)
