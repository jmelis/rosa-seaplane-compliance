"""Read completed run folders and count the latest result for each UTC day."""
import json
import re
from collections import Counter
from datetime import date, timedelta


def records(root):
    runs = []
    for path in sorted((root / "runs").glob("*/*/results.json")):
        if not re.fullmatch(r"\d{8}T\d{6}Z", path.parent.name):
            continue
        record = json.loads(path.read_text())
        if record["run_id"] != path.parent.name or record["covers_date"] != path.parent.parent.name:
            raise ValueError(f"run identity differs from its folder: {path}")
        runs.append(record)
    if not runs:
        raise ValueError("no completed run yet. Run make run first.")
    return sorted(runs, key=lambda rec: rec["run_id"])


def latest_by_day(runs):
    return {rec["covers_date"]: rec for rec in sorted(runs, key=lambda r: r["run_id"])}


def daily_result(keys, run):
    if not run or not keys:
        return "not_run"
    results = [run["checks"].get(key, {}).get("result") for key in keys]
    if "fail" in results:
        return "fail"
    if all(result == "pass" for result in results):
        return "pass"
    return "unknown" if any(results) else "not_run"


def metrics(requirements, runs, now):
    end = now.date() - timedelta(days=1)
    days = [(end - timedelta(days=n)).isoformat() for n in reversed(range(365))]
    by_day = latest_by_day(runs)
    values = {}
    for key, linked in requirements.items():
        daily = {day: daily_result(linked, by_day.get(day)) for day in days}
        item = {"daily": daily}
        for size in [30, 365]:
            counts = Counter(daily[d] for d in days[-size:])
            item[f"last_{size}"] = {s: counts[s] for s in ("pass", "fail", "unknown", "not_run")}
        values[key] = item
    return {"generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "days": days, "ksis": values}


def alarms(runs, today):
    dates = sorted({date.fromisoformat(run["covers_date"]) for run in runs})
    newest = max(runs, key=lambda run: run["run_id"])
    age = (today - timedelta(days=1) - date.fromisoformat(newest["covers_date"])).days
    messages = []
    if age > 1:
        messages.append(f"{'ALERT' if age > 3 else 'WARN'}: newest evidence day is {age} days behind yesterday.")
    for prev, cur in zip(dates, dates[1:]):
        if (cur - prev).days > 3:
            messages.append(f"ALERT: {prev} and {cur} are {(cur - prev).days} days apart.")
    return messages
