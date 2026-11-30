"""Match merged commits to successful deployments and describe the coverage."""
from datetime import datetime, timezone

from collectors.aws.client import Aws, AwsError
from collectors.aws.codepipeline import applied_record, normalize_execution, read_executions
from collectors.github.commits import Containment, Gh, GhError, read_head, read_merged_changes
from collectors.runtime import CollectionError, check_limits
from lib.day_window import parse_time

LIMITATIONS = check_limits(__file__)
MAX_CANDIDATES = 3
MAX_ACTION_LOOKUPS = 300
MAX_EXECUTIONS_KEPT = 200
SOURCE = "codepipeline-executions+github"
TARGET_TYPE = "deployment-pipeline"


def applied_commit(e: dict):
    """A successful legacy run without an Apply record uses its source commit."""
    if e["status"] != "succeeded":
        return None
    if e["applied"] is True and e["applied_sha"]:
        return e["applied_sha"]
    if e["applied"] is None:
        return e["commit"]
    return None


def assess(commit_sha: str, since: datetime, executions: list, contains) -> dict:
    """Find the run that applied this commit or the first run that attempted it."""
    succeeded = [(e, applied_commit(e)) for e in executions]
    succeeded = [(e, sha) for e, sha in succeeded if sha]
    for e, sha in succeeded:
        if sha == commit_sha:
            return {"deployed": True, "by": "applied-itself", "status": "succeeded"}
    later = sorted(((e, sha) for e, sha in succeeded if parse_time(e["started"]) >= since), key=lambda x: x[0]["started"])
    for e, sha in later[:MAX_CANDIDATES]:
        if contains(commit_sha, sha):
            return {"deployed": True, "by": "contained-in-later", "status": "succeeded"}
    attempts = sorted((e for e in executions if parse_time(e["started"]) >= since and e["status"] != "superseded"),
                      key=lambda e: e["started"])
    return {"deployed": False, "by": "none", "status": attempts[0]["status"] if attempts else "none"}


def first_candidates(executions: list, items: list, containment) -> None:
    """Warm the comparison cache with the one pair most commits need: the commit and the
    first successful run after it. Anything else is asked for lazily."""
    prefetch = getattr(containment, "prefetch", None)
    if prefetch is None:
        return
    pairs = []
    for sha, since in items:
        succeeded = [(e, applied_commit(e)) for e in executions]
        succeeded = [(e, a) for e, a in succeeded if a]
        if any(a == sha for _, a in succeeded):
            continue
        later = sorted(((e, a) for e, a in succeeded if parse_time(e["started"]) >= since), key=lambda x: x[0]["started"])
        if later:
            pairs.append((sha, later[0][1]))
    prefetch(pairs)


def mark_recovered(executions: list, contains) -> None:
    """A failed or stopped execution is `recovered` when a successful run deployed its commit
    (or a later commit that contains it); null when that could not be established."""
    for e in executions:
        if e["status"] not in ("failed", "stopped") or not e["commit"]:
            continue
        try:
            e["recovered"] = assess(e["commit"], parse_time(e["started"]), executions, contains)["deployed"]
        except GhError:
            e["recovered"] = None


def build_evidence(check_id: str, target: str, repo: str, branch: str, lag_minutes: int, day: dict,
                   now: datetime, regions: list, executions: list, head: dict, changes: list,
                   problems: list, containment) -> dict:
    problems = list(problems)
    merged = []

    def settle(sha, since):
        try:
            return assess(sha, since, executions, containment)
        except GhError:
            problems.append("a merged change could not be compared with a deployed commit")
            return {"deployed": False, "by": "unknown", "status": "none"}

    first_candidates(executions, [(c["sha"], parse_time(c["merged_at"])) for c in changes]
                     + [(head["sha"], parse_time(head["committed_at"]))]
                     + [(e["commit"], parse_time(e["started"])) for e in executions if e["status"] in ("failed", "stopped") and e["commit"]],
                     containment)
    for c in changes:
        res = settle(c["sha"], parse_time(c["merged_at"]))
        merged.append({"sha": c["sha"], "merged_at": c["merged_at"], "deployed": res["deployed"],
                       "deployed_by": res["by"], "deployed_by_execution_status": res["status"]})
    head_res = settle(head["sha"], parse_time(head["committed_at"]))
    mark_recovered(executions, containment)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    kept = executions[:MAX_EXECUTIONS_KEPT]
    return {
        "check": check_id,
        "collected_at": stamp,
        "target": target,
        "target_type": TARGET_TYPE,
        "repository": repo,
        "branch": branch,
        "covers_date": day["covers_date"],
        "window": {"start": day["start"], "end": day["end"]},
        "collection": {
            "complete": not problems,
            "source": SOURCE,
            "allowed_lag_minutes": lag_minutes,
            "regions": regions,
            "executions_read": len(executions),
            "changes_checked": len(changes),
            "comparisons": getattr(containment, "calls", 0),
            "problems": sorted(set(problems)),
            "limitations": LIMITATIONS,
            "generated_at": stamp,
        },
        "head": {"sha": head["sha"], "committed_at": head["committed_at"], "deployed": head_res["deployed"],
                 "deployed_by": head_res["by"], "deployed_by_execution_status": head_res["status"]},
        "latest_execution": kept[0] if kept else None,
        "executions": kept,
        "merged_commits": merged,
    }


def collect(aws: Aws, gh: Gh, check_id: str, target: str, repo: str, branch: str, lag_minutes: int,
            day: dict, regions: list, now: datetime = None) -> dict:
    now = now or datetime.now(timezone.utc)
    window_start, window_end = parse_time(day["start"]), parse_time(day["end"])
    region = regions[0]
    summaries, problems = read_executions(aws, target, region, window_start)
    executions = [normalize_execution(s) for s in summaries if parse_time(s["startTime"]) >= window_start]
    lookups = 0
    for e in executions:
        if e["status"] in ("succeeded", "failed", "stopped") and e["_id"]:
            if lookups >= MAX_ACTION_LOOKUPS:
                problems.append("too many executions to read every applied record")
                break
            lookups += 1
            try:
                e["applied"], e["applied_sha"] = applied_record(aws, target, e["_id"], region)
            except AwsError:
                problems.append("the applied record of an execution could not be read")
    for e in executions:
        e.pop("_id", None)
    executions.sort(key=lambda e: e["started"], reverse=True)
    try:
        head = read_head(gh, repo, branch)
        changes, pr_problems = read_merged_changes(gh, repo, branch, window_start, window_end)
    except GhError as e:
        raise CollectionError(f"cannot read {repo}: {e}")
    return build_evidence(check_id, target, repo, branch, lag_minutes, day, now, [region], executions,
                          head, changes, problems + pr_problems, Containment(gh, repo))
