"""Validate a completed run and stage one complyctl input directory per target."""
import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import quote

from . import checks
from .fedramp import ROOT
from .run import validate_evidence


def stage(run, output, root=ROOT):
    run, output = run.resolve(), output.resolve()
    if output.is_relative_to(run):
        raise ValueError("output must be outside the source run")
    if output.exists():
        raise ValueError(f"output already exists: {output}")

    record = json.loads((run / "results.json").read_text())
    if (not isinstance(record, dict) or not record.get("finished_at")
            or record.get("run_id") != run.name or record.get("covers_date") != run.parent.name):
        raise ValueError("expected a completed run directory matching results.json")
    catalog = checks.load(root)
    results = record.get("checks")
    if not isinstance(results, dict) or results.keys() != catalog.keys():
        raise ValueError("expected a full-catalog run matching the current checks. Run make run without CHECK.")

    evidence = run / "evidence"
    files = {}
    targets_by_type = {}
    for key, check in catalog.items():
        entry = results[key]
        targets = entry.get("targets") if isinstance(entry, dict) else None
        if not isinstance(targets, dict) or not targets:
            raise ValueError(f"{key}: no recorded targets")
        kind = check["targets"]
        if targets_by_type.setdefault(kind, targets.keys()) != targets.keys():
            raise ValueError(f"{key}: target set differs from other {kind} checks in this run")
        for target, result in targets.items():
            if not target or target in {".", ".."}:
                raise ValueError(f"{key}: invalid target name {target!r}")
            status = result.get("result") if isinstance(result, dict) else None
            if status == "error":
                raise ValueError(f"{key}/{target}: collection or evaluation error in results.json")
            if status not in ("pass", "fail", "incomplete"):
                raise ValueError(f"{key}/{target}: invalid target result in results.json")
            slug = quote(target, safe="")
            files[Path(key) / f"{slug}.json"] = (check, target, Path(kind) / slug / f"{key}.json")

    if evidence.is_symlink() or not evidence.is_dir():
        raise ValueError("expected a run evidence directory")
    actual = set()
    for path in evidence.rglob("*"):
        relative = path.relative_to(evidence)
        if path.is_symlink():
            raise ValueError(f"unexpected symbolic link in evidence: {relative}")
        if not path.is_dir():
            if not path.is_file():
                raise ValueError(f"expected a regular evidence file: {relative}")
            actual.add(relative)
    missing = files.keys() - actual
    extra = actual - files.keys()
    if missing or extra:
        problems = [f"missing evidence: {path}" for path in sorted(missing)]
        problems += [f"unexpected evidence: {path}" for path in sorted(extra)]
        raise ValueError("\n".join(problems))

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".stage-evidence-", dir=output.parent) as temp:
        staged = Path(temp) / "evidence"
        staged.mkdir(mode=0o700)
        for source, (check, target, relative) in files.items():
            dest = staged / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            with (evidence / source).open("rb") as src, dest.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            schema = root / "checks" / check["id"] / "schema.cue"
            try:
                validate_evidence(schema, dest, check, target, record["covers_date"])
            except (ValueError, subprocess.SubprocessError) as error:
                raise ValueError(f"{source}: {error}") from error
        staged.rename(output)
    return len(files), sum(map(len, targets_by_type.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="completed run directory")
    parser.add_argument("output", type=Path, help="new directory for staged evidence")
    args = parser.parse_args()
    files, targets = stage(args.run, args.output)
    print(f"Staged {files} evidence files for {targets} targets in {args.output}")
