"""Read CodePipeline executions and the applied revision exported by the Apply action."""
import re
from datetime import datetime

from collectors.aws.client import Aws, AwsError
from collectors.runtime import CollectionError
from lib.day_window import parse_time, utc_iso

EXECUTIONS_PER_PAGE = 100
MAX_EXECUTION_PAGES = 30
STATUS = {
    "Succeeded": "succeeded", "Failed": "failed", "InProgress": "in-progress",
    "Stopped": "stopped", "Stopping": "stopped", "Cancelled": "stopped", "Superseded": "superseded",
}
TRIGGER = {"WebhookV2": "webhook", "Webhook": "webhook", "StartPipelineExecution": "manual",
           "CreatePipeline": "other", "CloudWatchEvent": "other", "PutActionRevision": "other"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def normalize_status(raw) -> str:
    return STATUS.get(raw, "unknown")


def normalize_trigger(raw) -> str:
    return TRIGGER.get(raw, "other")


def read_executions(aws: Aws, pipeline: str, region: str, window_start: datetime) -> tuple:
    """(execution summaries newest first, problems). Pages until history reaches the start of the day."""
    out, problems, token, pages = [], [], None, 0
    while True:
        args = ["codepipeline", "list-pipeline-executions", "--pipeline-name", pipeline, "--region", region,
                "--max-results", str(EXECUTIONS_PER_PAGE)]
        if token:
            args += ["--next-token", token]
        try:
            page = aws.call(*args, region=region)
        except AwsError as e:
            if pages == 0:
                raise CollectionError(f"cannot read the executions of {pipeline}: {e}")
            problems.append("part of the execution history could not be read")
            return out, problems
        pages += 1
        out += page.get("pipelineExecutionSummaries", [])
        token = page.get("nextToken")
        oldest = min((parse_time(e["startTime"]) for e in page.get("pipelineExecutionSummaries", [])), default=None)
        if not token or (oldest is not None and oldest < window_start):
            return out, problems
        if pages >= MAX_EXECUTION_PAGES:
            problems.append(f"the execution history is longer than {MAX_EXECUTION_PAGES} pages, so the start of the window was not reached")
            return out, problems


def applied_record(aws: Aws, pipeline: str, execution_id: str, region: str) -> tuple:
    """(applied, applied_sha) exported by the pipeline's Apply step, or (None, None) when absent."""
    page = aws.call("codepipeline", "list-action-executions", "--pipeline-name", pipeline,
                    "--filter", f"pipelineExecutionId={execution_id}", "--region", region, region=region)
    applied, sha = None, None
    for detail in page.get("actionExecutionDetails", []):
        variables = (detail.get("output") or {}).get("outputVariables") or {}
        if "APPLIED" in variables or "APPLIED_SHA" in variables:
            if "APPLIED" in variables:
                applied = str(variables["APPLIED"]).lower() == "true"
            value = (variables.get("APPLIED_SHA") or "").lower()
            sha = value if SHA_RE.match(value) else None
            break
    return applied, sha


def normalize_execution(summary: dict) -> dict:
    sources = summary.get("sourceRevisions") or [{}]
    commit = (sources[0].get("revisionId") or "").lower()
    status = normalize_status(summary.get("status"))
    terminal = status in ("succeeded", "failed", "stopped", "superseded")
    return {
        "commit": commit if SHA_RE.match(commit) else None,
        "status": status,
        "trigger": normalize_trigger((summary.get("trigger") or {}).get("triggerType")),
        "started": utc_iso(summary["startTime"]),
        "finished": utc_iso(summary["lastUpdateTime"]) if terminal and summary.get("lastUpdateTime") else None,
        "applied": None,
        "applied_sha": None,
        "_id": summary.get("pipelineExecutionId"),
    }
