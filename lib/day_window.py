#!/usr/bin/env python3
"""Resolve the UTC window used by event collectors."""
import argparse
import json
import os
import sys
from datetime import date, datetime, timedelta, timezone

MAX_AGE_DAYS = 90
DEFAULT_SETTLE_MINUTES = 120
TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


class DayError(ValueError):
    pass


def parse_time(value) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def utc_iso(value) -> str:
    return fmt(parse_time(value))


def fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(TS_FMT)


def day_for(text: str) -> dict:
    """The half-open window of a date, without any of resolve()'s policy (a collector that
    was handed a date already checked by the caller uses this)."""
    if not isinstance(text, str) or len(text) != 10:
        raise DayError(f"the date must be YYYY-MM-DD, not {text!r}")
    try:
        day = date.fromisoformat(text)
    except ValueError:
        raise DayError(f"the date must be YYYY-MM-DD, not {text!r}") from None
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    return {"covers_date": day.isoformat(), "start": fmt(start), "end": fmt(start + timedelta(days=1))}


def resolve(requested=None, now: datetime = None, settle_minutes: int = DEFAULT_SETTLE_MINUTES,
            allow_early: bool = False) -> dict:
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    today = now.date()
    window = day_for((today - timedelta(days=1)).isoformat() if requested in (None, "") else requested)
    day = date.fromisoformat(window["covers_date"])
    start = datetime.fromisoformat(window["start"].replace("Z", "+00:00"))
    end = start + timedelta(days=1)
    if day >= today:
        raise DayError(f"{day.isoformat()} is not a complete day yet (today is {today.isoformat()} UTC): "
                       "the newest day that can be collected is yesterday")
    if now - start > timedelta(days=MAX_AGE_DAYS):
        raise DayError(f"{day.isoformat()} is more than {MAX_AGE_DAYS} days ago: CloudTrail event history only keeps "
                       f"{MAX_AGE_DAYS} days, so the day could not be fully read")
    ready = end + timedelta(minutes=settle_minutes)
    if now < ready and not allow_early:
        raise DayError(f"{day.isoformat()} ended less than {settle_minutes} minutes ago: its late events may not have "
                       f"arrived. Run at or after {fmt(ready)}, or set RSC_ALLOW_EARLY=1 to collect anyway")
    return {**window, "backfill": day < today - timedelta(days=1)}


def configured_window(requested, now=None, settle_minutes=None, allow_early=None):
    if settle_minutes is None:
        settle_minutes = int(os.getenv("RSC_SETTLE_MINUTES") or DEFAULT_SETTLE_MINUTES)
    if allow_early is None:
        allow_early = os.getenv("RSC_ALLOW_EARLY") == "1"
    return resolve(requested, now, settle_minutes, allow_early)


def in_day(timestamp: str, start: str, end: str) -> bool:
    """True when an ISO timestamp falls in [start, end). Fractions of a second are honoured."""
    def parse(text):
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    return parse(start) <= parse(timestamp) < parse(end)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--date", default=os.environ.get("RSC_DATE"))
    ap.add_argument("--settle-minutes", type=int)
    ap.add_argument("--allow-early", action="store_true", default=None)
    ap.add_argument("--now", help="testing only: pretend it is this ISO time")
    args = ap.parse_args()
    now = datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now else None
    try:
        print(json.dumps(configured_window(args.date, now, args.settle_minutes, args.allow_early)))
    except DayError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
