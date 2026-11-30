"""Refresh FedRAMP data and report changes affecting local work."""
import argparse
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlsplit
from urllib.request import Request, urlopen

import yaml

from .fedramp import ROOT, dataset, ksis, rules, statement, name as requirement_name

REPO = "FedRAMP/rules"


def fetch(url):
    with urlopen(Request(url, headers={"User-Agent": "rosa-seaplane-compliance"}), timeout=60) as response:
        return response.read()


def objects(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from objects(child)
    elif isinstance(value, list):
        for child in value:
            yield from objects(child)


def schemas(data, download):
    pending = {obj["schema"]["url"] for obj in objects(data)
               if isinstance(obj.get("schema"), dict) and "url" in obj["schema"]}
    files, urls = {}, set()
    while pending:
        url = pending.pop()
        if url in urls:
            continue
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in {"www.fedramp.gov", "fedramp.gov"}:
            raise ValueError(f"unexpected schema URL {url}")
        raw = download(url)
        schema = json.loads(raw)
        if not schema.get("$id"):
            raise ValueError(f"schema has no $id: {url}")
        name = Path(parts.path).name
        if name in files and files[name] != raw:
            raise ValueError(f"conflicting schema name {name}")
        files[name] = raw
        urls.add(url)
        for obj in objects(schema):
            ref = urldefrag(obj.get("$ref", ""))[0]
            if ref:
                pending.add(urljoin(schema["$id"], ref))
    return files, sorted(urls)


def references(root):
    refs = []
    for path in sorted(root.glob("checks/*/check.yaml")):
        refs.extend((item["id"], path) for item in yaml.safe_load(path.read_text())["requirements"])
    for path in sorted(root.glob("sdr/*/*.yaml")):
        entry = yaml.safe_load(path.read_text()) or {}
        ids = entry if path.name == "not-applicable.yaml" else [entry["id"]]
        refs.extend((key, path) for key in ids)
    return refs


def sync(root=ROOT, check=False, download=fetch):
    source = root / "fedramp"
    commit = json.loads(download(f"https://api.github.com/repos/{REPO}/commits/HEAD"))["sha"]
    raw = download(f"https://raw.githubusercontent.com/{REPO}/{commit}/fedramp-consolidated-rules.json")
    data = json.loads(raw)
    old = dataset(root) if (source / "rules.json").exists() else {"KSI": {}, "FRR": {}, "info": {}}
    print(f"Dataset {old['info'].get('version', '(none)')} -> {data['info']['version']}")
    changed = set()
    for load, fields in [(ksis, {"name": requirement_name, "statement": statement}),
                         (rules, {"statement": statement, "force": lambda row: row.get("force")})]:
        before, after = load(old), load(data)
        for key in sorted(before.keys() | after.keys()):
            if key not in before:
                change = "added"
            elif key not in after:
                change = "removed"
            else:
                change = ", ".join(field for field, read in fields.items()
                                   if read(before[key]) != read(after[key]))
            if change:
                print(key, change)
                changed.add(key)
    current = ksis(data).keys() | rules(data).keys()
    removed = False
    for key, path in references(root):
        if key in changed or key not in current:
            print(f"Impact: {key} in {path.relative_to(root)}")
            removed |= key not in current
    files, urls = schemas(data, download)
    existing = {p.name: p.read_bytes() for p in (source / "schemas").glob("*.json")}
    for name in sorted(files.keys() | existing.keys()):
        if files.get(name) != existing.get(name):
            print(f"Schema changed: {name}")
    provenance = dict(repository=REPO, commit=commit, version=data["info"]["version"],
                      last_updated=data["info"]["last_updated"], schemas=urls)
    previous = source / "SOURCE.yaml"
    saved = yaml.safe_load(previous.read_text()) if previous.exists() else {}
    if not check and (old != data or files != existing or any(saved.get(k) != v for k, v in provenance.items())):
        provenance["fetched_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            staged = Path(tmp) / "fedramp"
            (staged / "schemas").mkdir(parents=True)
            (staged / "rules.json").write_bytes(raw)
            for name, content in files.items():
                (staged / "schemas" / name).write_bytes(content)
            (staged / "SOURCE.yaml").write_text(yaml.safe_dump(provenance, sort_keys=False))
            backup = Path(tmp) / "previous"
            if source.exists():
                os.rename(source, backup)
            try:
                os.rename(staged, source)
            except OSError:
                if backup.exists():
                    os.rename(backup, source)
                raise
    return int(removed)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    return sync(check=parser.parse_args(argv).check)


if __name__ == "__main__":
    raise SystemExit(main())
