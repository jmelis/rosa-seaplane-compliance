"""Render two offline documents. Only the explorer receives private run data."""
import json
import re
from html import escape
from pathlib import Path

from . import checks, fedramp, history


def page(title, body, script=""):
    style = Path(__file__).with_name("report.css").read_text()
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)}</title><style>{style}</style></head><body>
<header><div>ROSA Seaplane</div><h1>{escape(title)}</h1></header>
{body}{script}</body></html>"""


def shared(sdr, metrics):
    def paragraphs(values):
        return "".join(f"<p>{escape(v)}</p>" for v in values)
    def statements(values):
        def inline(value):
            parts = re.split(r"(`[^`\n]+`|\*\*[^*\n]+\*\*)", value)
            for index in range(1, len(parts), 2):
                part = parts[index]
                parts[index] = (f"<code>{escape(part[1:-1])}</code>" if part.startswith("`")
                                else f"<strong>{escape(part[2:-2])}</strong>")
            parts[::2] = [escape(part) for part in parts[::2]]
            return "".join(parts)

        if len(values) == 1:
            return f"<p>{inline(values[0])}</p>"
        return "<ul>" + "".join(f"<li>{inline(v)}</li>" for v in values) + "</ul>"

    sections = []
    for heading, rows, prefix, id_key in [
            ("Key security indicators", sdr["keySecurityIndicators"], "ksi", "ksiId"),
            ("FedRAMP rules", sdr["fedRampRequirements"], "frr", "frrID")]:
        sections.append(f"<h2>{heading}</h2>")
        for row in rows:
            key = row[id_key]
            sections.append(f"<details><summary>{escape(key)} <span class='sdr-status'>{escape(row[prefix+'ImplementationStatus'])}</span></summary>")
            for field in ("Implementation", "Validation", "Assessment", "Tests"):
                if row.get(prefix + field):
                    sections.append(f"<h3>{field}</h3>{statements(row[prefix+field])}")
            evidence = row.get("ksiEvidence", [])
            if evidence:
                sections.append('<h3>Evidence</h3><ul class="evidence-list">')
                for item in evidence:
                    sections.append(f"<li><strong>{escape(item['evidenceDescription'])}</strong> · "
                                    f"{escape(item['evidenceText'])}<small>{escape(item['evidenceType'])} · "
                                    f"Updated {escape(item['lastUpdated'])}</small>")
                    if item.get("evidenceLocation"):
                        sections.append(f"<small>{escape(item['evidenceLocation'])}</small>")
                    sections.append("</li>")
                sections.append("</ul>")
            if key in metrics["ksis"]:
                counts = metrics["ksis"][key]["last_365"]
                sections.append("<h3>Last 365 days</h3>" + paragraphs([", ".join(
                    f"{n} {state.replace('_', ' ')}" for state, n in counts.items())]))
            sections.append("</details>")
    meta = sdr["metadata"]
    intro = paragraphs([f"Version {meta['version']} · {meta['lastUpdated']}", meta["updateSource"],
                        sdr["certificationPackageOverviewUri"]])
    return page("Security Decision Record", '<main class="shared-sdr">' + intro + "".join(sections) + "</main>")


def documentation_state(entry):
    if entry is None:
        return "Missing file"
    fields = ("measures", "automation", "implementation", "verification", "validation")
    text = [entry.get(field) or "" for field in fields]
    text.extend(entry.get("gaps", []))
    text.extend(item["description"] for item in entry.get("evidence", []))
    if any(value.strip() for value in text):
        return "Reviewed" if entry.get("reviewed") else "Draft"
    return "No text"


def report(root, sdr, metrics, runs, alarms):
    data = fedramp.dataset(root)
    entries, exclusions = checks.sources(root)
    catalog = checks.load(root)
    by_day = history.latest_by_day(runs)
    check_days = {key: {d: by_day[d]["checks"].get(key, {}).get("result", "not_run")
                        for d in metrics["days"][-30:] if d in by_day} for key in catalog}
    rules = fedramp.applicable_rules(data, exclusions)
    ksis = fedramp.ksis(data)
    documentation = {key: documentation_state(entries.get(key)) for key in (*ksis, *rules)}
    linked = checks.by_requirement(catalog)
    rule_days = {
        rule: {day: history.daily_result(linked[rule], by_day[day]) for day in metrics["days"] if day in by_day}
        for rule in rules if rule in linked
    }
    payload = {"sdr": sdr, "metrics": metrics, "run": runs[-1], "alarms": alarms,
               "catalog": catalog, "entries": entries, "exclusions": exclusions, "checkDays": check_days,
               "ksi": ksis, "rules": rules, "ruleDays": rule_days, "documentation": documentation}
    # A denial can contain arbitrary markup, including an HTML script end tag.
    packed = json.dumps(payload, separators=(",", ":")).replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    script = Path(__file__).with_name("report.js").read_text()
    return page("Compliance report", '<nav aria-label="Report sections"></nav><main id="content"></main>',
                f'<script type="application/json" id="data">{packed}</script><script>{script}</script>')
