"""Common entry point for executable Python collectors."""
import json
import os
import re
import sys
from pathlib import Path

import yaml


class CollectionError(RuntimeError):
    pass


def mask_account_ids(text):
    return re.sub(r"[0-9]{12}", "<ID>", text)


def check_limits(module):
    return yaml.safe_load(Path(module).with_name("check.yaml").read_text())["limits"]


def run(collect):
    if len(sys.argv) != 2:
        sys.exit("usage: collect <target>")
    try:
        evidence = collect(sys.argv[1])
        Path(os.environ["RSC_OUT"]).write_text(json.dumps(evidence, indent=2) + "\n")
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        sys.exit(f"ERROR: {mask_account_ids(str(error))}")
