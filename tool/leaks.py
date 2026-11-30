"""Patterns forbidden in shareable output."""
import re

LEAK_PATTERNS = (r"/Users/", r"file://", r"[0-9]{12}", r"arn:aws")


def guard(text):
    if any(re.search(pattern, text) for pattern in LEAK_PATTERNS):
        raise ValueError("refusing to publish content matching a sensitive pattern")
