import os

from lib.day_window import resolve


def covers_date(requested):
    return resolve(requested, settle_minutes=int(os.environ.get("RSC_SETTLE_MINUTES") or 120),
                   allow_early=os.environ.get("RSC_ALLOW_EARLY") == "1")["covers_date"]
