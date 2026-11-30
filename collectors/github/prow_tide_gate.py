#!/usr/bin/env python3
"""Read the Prow Tide queries applicable to a repository and branch."""
import json
import sys

import yaml

APPROVAL_LABELS = {"lgtm", "approved"}
HOLD_LABEL = "do-not-merge/hold"


def applicable_queries(configs: list, repo: str, branch: str) -> list:
    org = repo.split("/")[0]
    out = []
    for cfg in configs:
        for q in ((cfg or {}).get("tide") or {}).get("queries") or []:
            in_scope = repo in (q.get("repos") or []) or org in (q.get("orgs") or [])
            if repo in (q.get("excludedRepos") or []):
                in_scope = False
            included, excluded = q.get("includedBranches"), q.get("excludedBranches") or []
            if included is not None and branch not in included:
                in_scope = False
            if branch in excluded:
                in_scope = False
            if in_scope:
                out.append(q)
    return out


def base_login(login: str) -> str:
    """GitHub names app accounts "name[bot]" in some places and "name" in others."""
    return login[:-5] if login.endswith("[bot]") else login


def normalize(configs: list, repo: str, branch: str) -> dict:
    queries = applicable_queries(configs, repo, branch)
    without = [q.get("author") or "*" for q in queries
               if not APPROVAL_LABELS <= set(q.get("labels") or [])]
    return {
        "queries": len(queries),
        "requires_approval": bool(queries) and not without,
        "queries_without_approval": without,
        "holds_block_merge": bool(queries) and all(HOLD_LABEL in (q.get("missingLabels") or []) for q in queries),
        "author_queries": sorted({base_login(q["author"]) for q in queries
                                  if q.get("author") and APPROVAL_LABELS <= set(q.get("labels") or [])}),
    }


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    repo, branch, files = sys.argv[1], sys.argv[2], sys.argv[3:]
    configs = [yaml.safe_load(open(f)) for f in files]
    print(json.dumps(normalize(configs, repo, branch)))


if __name__ == "__main__":
    main()
