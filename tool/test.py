"""Exercise every check's policy, fixtures, evidence schema and collector tests."""
import json
import os
import subprocess
import sys

from .checks import ROOT, load, sources


def run(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, **kwargs)


def main():
    checks = load()
    sources()
    folders = [ROOT / "checks" / key for key in checks]
    policies = [arg for folder in folders for arg in ("-p", folder / "policy.rego")]
    for folder in folders:
        print(f"Testing {folder.name}", flush=True)
        pkg = "checks." + folder.name.replace("-", "_")
        run("conftest", "verify", "--policy", folder)
        for fixture in ("pass", "fail"):
            path = folder / "fixtures" / f"{fixture}.json"
            args = ["conftest", "test", path, "-p", folder / "policy.rego", "--namespace", pkg, "--output", "json"]
            proc = subprocess.run(args, capture_output=True, text=True)
            expected = int(fixture == "fail")
            if proc.returncode != expected or not json.loads(proc.stdout) or (
                    expected and not any(row.get("failures") for row in json.loads(proc.stdout))):
                raise ValueError(f"{path}: unexpected policy result: {proc.stdout} {proc.stderr}")
            run("cue", "vet", "-c", folder / "schema.cue", path)
        run("conftest", "test", folder / "fixtures/pass.json", *policies, "--all-namespaces")
    for folder in [ROOT / "tests", *folders]:
        run(sys.executable, "-I", "-m", "unittest", "discover", "-f", "-s", folder,
            env={**os.environ, "PATH": str(ROOT / ".venv/bin") + os.pathsep + os.environ["PATH"]})
