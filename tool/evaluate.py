"""Evaluate one validated evidence file and retain each complete denial message."""
import json
import re
import subprocess


def evaluate(folder, path, check):
    proc = subprocess.run(["conftest", "test", str(path), "--policy", str(folder / "policy.rego"),
                           "--namespace", "checks." + check["id"].replace("-", "_"), "--output", "json",
                           "--no-color"], capture_output=True, text=True, timeout=120)
    if proc.returncode not in (0, 1):
        raise ValueError(proc.stderr.strip() or f"conftest exited {proc.returncode}")
    rows = json.loads(proc.stdout)
    if not isinstance(rows, list) or not rows:
        raise ValueError("conftest returned no evaluation")
    denials = []
    for row in rows:
        if not isinstance(row, dict) or row.get("exceptions") or (
                not row.get("successes") and not row.get("failures")):
            raise ValueError("conftest returned no verdict")
        for failure in row.get("failures", []):
            message = failure["msg"]
            match = re.search(r"\[rule: ([\w.-]+)\]$", message)
            rule = match[1] if match else "undeclared"
            denials.append({"rule": rule, "kind": check["rules"].get(rule, {}).get("kind", "violation"),
                            "message": message})
    if bool(denials) != bool(proc.returncode):
        raise ValueError("conftest exit code disagrees with its verdict")
    return denials
