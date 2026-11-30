"""Build the shared SDR from human-authored text and aggregate check results."""
import json
import os
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import jsonschema
import yaml
from referencing import Registry, Resource

from .files import directory_lock
from . import checks, fedramp, history, leaks


def status(keys, run, gaps, minimum):
    if not keys:
        return "Not Implemented"
    if len(keys) >= minimum and not gaps and all(run["checks"].get(k, {}).get("result") == "pass" for k in keys):
        return "Implemented"
    return "Partially Implemented"


def written(entry, field, fallback=None):
    value = (entry.get(field) or "").strip()
    if value:
        return [("" if entry.get("reviewed") is True else "[Draft] ") + value]
    return [fallback] if fallback else []


def links(catalog):
    linked = defaultdict(dict)
    for key, check in catalog.items():
        for item in check["requirements"]:
            linked[item["id"]][key] = item["why"]
    return linked


def evidence(key, run, base):
    item = run["checks"].get(key, {})
    result = item.get("result", "not run")
    targets = item.get("targets", {})
    count = sum(t["result"] == result for t in targets.values())
    report = dict(evidenceType="Report", evidenceDescription=f"Latest result of {key}",
                  evidenceText=f"{key}: {result} on {count} of {len(targets)} targets ({run['covers_date']})",
                  lastUpdated=run["covers_date"])
    if base:
        report["evidenceLocation"] = base + "/sdr.html"
    return report


def build(root, runs, now, base=None):
    catalog = checks.load(root)
    entries, excluded = checks.sources(root)
    data = fedramp.dataset(root)
    package = yaml.safe_load((root / "sdr/package.yaml").read_text())
    run = runs[-1]
    linked = links(catalog)
    ksis = sorted(fedramp.ksis(data))
    metrics = history.metrics({key: linked[key] for key in ksis}, runs, now)
    shared = f"{base.rstrip('/')}/shared/sdr/{run['run_id']}" if base else None
    sdr = {"metadata": {"version": package["version"], "lastUpdated": metrics["generated_at"],
                        "updateSource": f"make sdr ({run['environment']}, run {run['run_id']})"},
           "certificationPackageOverviewUri": package["package-overview-uri"],
           "keySecurityIndicators": [], "fedRampRequirements": []}
    for key in ksis:
        entry, tests = entries.get(key, {}), linked[key]
        implementation = written(entry, "measures", "Not yet written.")
        cycles = defaultdict(list)
        for check in tests:
            cycles[catalog[check]["frequency"]].append(check)
        implementation.extend(f"Checks run {freq}: {', '.join(keys)}." for freq, keys in cycles.items())
        gaps = entry.get("gaps", [])
        implementation.extend(("" if entry.get("reviewed") else "[Draft] ") + g for g in gaps)
        validation = [f"{c}: {why}" for c, why in tests.items()]
        results = [evidence(c, run, shared) for c in tests]
        counts = metrics["ksis"][key]["last_30"]
        summary = ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in counts.items())
        hist = dict(evidenceType="Report", evidenceDescription="Daily results, last 30 days",
                    evidenceText=summary, lastUpdated=metrics["days"][-1])
        if shared:
            hist["evidenceLocation"] = shared + "/metrics.json"
        sdr["keySecurityIndicators"].append(dict(ksiId=key, ksiImplementationStatus=status(tests, run, gaps, 2),
            ksiImplementation=implementation, ksiValidation=validation + written(entry, "automation") + written(entry, "validation"),
            ksiAssessment=[], ksiTests=list(tests), ksiEvidence=results + [hist]))
    for key in fedramp.applicable_rules(data, excluded):
        entry, tests = entries.get(key, {}), linked[key]
        row = dict(frrID=key, frrImplementationStatus=status(tests, run, [], 1) if tests else entry.get("status", "Not Implemented"),
                   frrImplementation=written(entry, "implementation", "Not yet written."),
                   frrValidation=written(entry, "verification") + written(entry, "validation") +
                       [f"{c}: {why}" for c, why in tests.items()], frrAssessment=[])
        for item in entry.get("evidence", []):
            row["frrValidation"].append(("" if entry.get("reviewed") else "[Draft] ") +
                                        f"{item['description']} ({item['location']})")
        sdr["fedRampRequirements"].append(row)
    return sdr, metrics


def validate(sdr, root):
    registry = []
    directory = root / "fedramp/schemas"
    for path in directory.glob("*.json"):
        doc = json.loads(path.read_text())
        registry.append((doc["$id"], Resource.from_contents(doc)))
    schema, = directory.glob("fedramp-security-decision-record-schema-*.json")
    validator = jsonschema.Draft202012Validator(json.loads(schema.read_text()),
        registry=Registry().with_resources(registry), format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)
    validator.validate(sdr)


def generate(root=fedramp.ROOT):
    from . import render
    runs = history.records(root)
    now = datetime.now(timezone.utc)
    sdr, metrics = build(root, runs, now, os.getenv("TRUSTCENTER_BASE_URI"))
    validate(sdr, root)
    messages = history.alarms(runs, now.date())
    files = {name: json.dumps(value, indent=2) + "\n" for name, value in
             [("sdr.json", sdr), ("metrics.json", metrics), ("build.json", {"run_id": runs[-1]["run_id"]})]}
    files["sdr.html"] = render.shared(sdr, metrics)
    for value in files.values():
        leaks.guard(value)
    files["report.html"] = render.report(root, sdr, metrics, runs, messages)
    out = root / "out"
    out.mkdir(exist_ok=True)
    with directory_lock(out, exclusive=True), tempfile.TemporaryDirectory(dir=out) as temp:
        for name, value in files.items():
            (Path(temp) / name).write_text(value)
        # Write the build marker last. Push checks the same marker and SDR provenance.
        (out / "build.json").unlink(missing_ok=True)
        for name in [key for key in files if key != "build.json"] + ["build.json"]:
            os.replace(Path(temp) / name, out / name)
    for rows, field in [("keySecurityIndicators", "ksiImplementationStatus"), ("fedRampRequirements", "frrImplementationStatus")]:
        print(rows, dict(Counter(row[field] for row in sdr[rows])))
    for message in messages:
        print(message)
    print(out / "report.html")


main = generate
