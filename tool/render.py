"""Render two offline documents. Only the explorer receives private run data."""
import json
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
    sections = []
    for heading, rows, prefix, id_key in [
            ("Key security indicators", sdr["keySecurityIndicators"], "ksi", "ksiId"),
            ("FedRAMP rules", sdr["fedRampRequirements"], "frr", "frrID")]:
        sections.append(f"<h2>{heading}</h2>")
        for row in rows:
            key = row[id_key]
            sections.append(f"<details><summary>{escape(key)} · {escape(row[prefix+'ImplementationStatus'])}</summary>")
            for field in ("Implementation", "Validation", "Assessment", "Tests"):
                if row.get(prefix + field):
                    sections.append(f"<h3>{field}</h3>{paragraphs(row[prefix+field])}")
            for item in row.get("ksiEvidence", []):
                sections.append(f"<h3>{escape(item['evidenceDescription'])}</h3>{paragraphs([item['evidenceText']])}")
                sections.append(paragraphs([f"{item['evidenceType']} · Updated {item['lastUpdated']}"]))
                if item.get("evidenceLocation"):
                    sections.append(paragraphs([item["evidenceLocation"]]))
            if key in metrics["ksis"]:
                counts = metrics["ksis"][key]["last_365"]
                sections.append("<h3>Last 365 days</h3>" + paragraphs([", ".join(
                    f"{n} {state.replace('_', ' ')}" for state, n in counts.items())]))
            sections.append("</details>")
    meta = sdr["metadata"]
    intro = paragraphs([f"Version {meta['version']} · {meta['lastUpdated']}", meta["updateSource"],
                        sdr["certificationPackageOverviewUri"]])
    return page("Security Decision Record", "<main>" + intro + "".join(sections) + "</main>")


def report(root, sdr, metrics, runs, alarms):
    data = fedramp.dataset(root)
    entries, exclusions = checks.sources(root)
    catalog = checks.load(root)
    by_day = history.latest_by_day(runs)
    check_days = {key: {d: by_day[d]["checks"].get(key, {}).get("result", "not_run")
                        for d in metrics["days"][-30:] if d in by_day} for key in catalog}
    payload = {"sdr": sdr, "metrics": metrics, "run": runs[-1], "alarms": alarms,
               "catalog": catalog, "entries": entries, "exclusions": exclusions, "checkDays": check_days,
               "ksi": fedramp.ksis(data), "rules": fedramp.applicable_rules(data, exclusions)}
    # A denial can contain arbitrary markup, including an HTML script end tag.
    packed = json.dumps(payload, separators=(",", ":")).replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    script = Path(__file__).with_name("report.js").read_text()
    return page("Compliance report", '<nav aria-label="Report sections"></nav><main id="content"></main>',
                f'<script type="application/json" id="data">{packed}</script><script>{script}</script>')
