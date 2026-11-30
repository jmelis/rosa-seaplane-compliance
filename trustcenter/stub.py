"""Trust center interface: push(run_dir, out_dir) returns private and shared URIs.

A service implementation must store each private run and shared SDR once, reject
mismatched builds, and update the latest pointer only after both copies succeed.
Only the three named public artifacts cross the private/shared boundary.
"""
import json
import os
import shutil
import tempfile
from tool.files import directory_lock
from datetime import datetime, timezone
from pathlib import Path

from tool import history
from tool.fedramp import ROOT
from tool.leaks import guard

SHARED = ("sdr.json", "sdr.html", "metrics.json")


def push(run_dir, out_dir):
    storage = Path(os.getenv("TRUSTCENTER_DIR", ".trustcenter")).resolve()
    run = json.loads((run_dir / "results.json").read_text())
    key, day = run_dir.name, run_dir.parent.name
    if run["run_id"] != key or run["covers_date"] != day:
        raise ValueError("run identity differs from its folder")
    private = storage / "private/runs" / day / key
    shared = storage / "shared/sdr" / key
    storage.mkdir(parents=True, exist_ok=True)
    with directory_lock(storage, exclusive=True), directory_lock(out_dir):
        if private.exists() or shared.exists():
            raise ValueError(f"run already pushed: {key}")
        marker = json.loads((out_dir / "build.json").read_text())
        docs = {name: (out_dir / name).read_text() for name in SHARED}
        source = json.loads(docs["sdr.json"])["metadata"]["updateSource"]
        if marker.get("run_id") != key or source != f"make sdr ({run['environment']}, run {key})":
            raise ValueError("SDR build does not match the latest run. Run make sdr first.")
        for doc in docs.values():
            guard(doc)
        with tempfile.TemporaryDirectory(dir=storage) as tmp:
            stage = Path(tmp)
            shutil.copytree(run_dir, stage / "private")
            (stage / "shared").mkdir()
            for name, doc in docs.items():
                (stage / "shared" / name).write_text(doc)
            pointer = shared.parent / "latest.json"
            (stage / "latest.json").write_text(json.dumps(
                {"run_id": key, "pushed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}) + "\n")
            private.parent.mkdir(parents=True, exist_ok=True)
            shared.parent.mkdir(parents=True, exist_ok=True)
            published = []
            try:
                for name, dest in [("private", private), ("shared", shared)]:
                    (stage / name).rename(dest)
                    published.append((name, dest))
                if not pointer.exists() or json.loads(pointer.read_text())["run_id"] < key:
                    (stage / "latest.json").replace(pointer)
            except BaseException:
                for name, dest in reversed(published):
                    dest.rename(stage / name)
                raise
    return {"private": private.as_uri(), "shared": shared.as_uri()}


def main():
    run = history.records(ROOT)[-1]
    print(json.dumps(push(ROOT / "runs" / run["covers_date"] / run["run_id"], ROOT / "out"), indent=2))
