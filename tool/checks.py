"""Load check folders and validate their contracts against the current dataset."""
import os
import re

import yaml

from .fedramp import ROOT, dataset, ksis, rules


def load(root=ROOT):
    data = dataset(root)
    requirements = ksis(data).keys() | rules(data).keys()
    checks = {}
    for folder in sorted((root / "checks").glob("*")):
        if not folder.is_dir() or folder.name.startswith((".", "__")):
            continue
        path = folder / "check.yaml"
        check = yaml.safe_load(path.read_text())
        key = folder.name
        def require(condition, message):
            if not condition:
                raise ValueError(f"{path}: {message}")
        require(check.get("id") == key and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", key), "invalid id")
        for field in ("title", "description", "frequency"):
            require(isinstance(check.get(field), str) and check[field].strip(), f"missing {field}")
        require(not re.search(r"\b(?:FedRAMP|KSI|NIST)\b", check["title"], re.I), "use a certification-neutral title")
        require(check.get("kind") in {"state", "event"}, "invalid kind")
        require(check.get("targets") in {"accounts", "repos", "pipelines", "clusters"}, "invalid targets")
        require(isinstance(check.get("limits"), list), "limits must be a list")
        require(isinstance(check.get("timeout-minutes", 30), int) and check.get("timeout-minutes", 30) > 0,
                "invalid timeout")
        require(check.get("requirements"), "no requirements")
        for item in check["requirements"]:
            require(item.get("id") in requirements and item.get("why"), f"invalid requirement {item}")
        require((folder / "collect").is_file() and os.access(folder / "collect", os.X_OK), "collector must be executable")
        policy = (folder / "policy.rego").read_text()
        require(f"package checks.{key.replace('-', '_')}" in policy.splitlines(), "invalid Rego package")
        require(f'applies if input.check == "{key}"' in policy.splitlines(), "missing applies guard")
        declared = check["rules"]
        used = set(re.findall(r'with_rule\(\s*"([\w.-]+)"', policy))
        used.update(re.findall(r'\[rule: ([\w.-]+)\]', policy))
        require(used == set(declared), f"rule declaration mismatch: {used ^ set(declared)}")
        for rule in declared.values():
            require(rule.get("kind") in {"violation", "incomplete"} and rule.get("title") and rule.get("fix"),
                    "invalid rule")
        checks[key] = check
    if not checks:
        raise ValueError("no check folders found")
    return checks


def sources(root=ROOT):
    data = dataset(root)
    entries = {}
    exclusions = {}
    for group, records in [("ksi", ksis(data)), ("rules", rules(data))]:
        for path in sorted((root / "sdr" / group).glob("*.yaml")):
            entry = yaml.safe_load(path.read_text()) or {}
            if path.name == "not-applicable.yaml" and group == "rules":
                if any(key not in records or not isinstance(reason, str) or not reason.strip() for key, reason in entry.items()):
                    raise ValueError(f"invalid rule exclusion in {path}")
                exclusions = entry
            elif path.stem != entry.get("id") or path.stem not in records:
                raise ValueError(f"invalid SDR entry id in {path}")
            else:
                entries[path.stem] = entry
    return entries, exclusions
