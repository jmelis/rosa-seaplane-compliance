"""Read the published Class C requirements without modifying the source records."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def dataset(root=ROOT):
    return json.loads((root / "fedramp/rules.json").read_text())


def class_c(record):
    return {**record, **record.get("varies_by_class", {}).get("c", {})}


def statement(record):
    """Text of a requirement for the target certification class."""
    return class_c(record).get("statement")


def name(record):
    return class_c(record)["name"]


def ksis(data):
    return {key: {**class_c(indicator), "family": family, "family_name": group["name"]}
            for family, group in data["KSI"].items()
            for key, indicator in group["indicators"].items()}


def rules(data):
    return {key: {**class_c(rule), "track": track, "ruleset": ruleset}
            for ruleset, group in data["FRR"].items()
            for track, subsets in group["data"].items()
            for subset in subsets.values() for key, rule in subset.items()}


def applicable_rules(data, exclusions):
    return {key: rule for key, rule in sorted(rules(data).items())
            if key not in exclusions and rule["track"] in {"all", "20x"}
            and "Providers" in rule.get("affects", [])
            and ("varies_by_class" not in rule or "c" in rule["varies_by_class"])}
