import json
import os
from datetime import datetime, timedelta, timezone
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
import sys
sys.path.insert(0, str(ROOT / "lib"))
GATE, MERGES = "merge-gate-enforced", "merges-approved"

# A stand-in for `gh` keyed on the repository name: *ok* works, *unprot* is a
# branch with no protection, anything else is refused.
FAKE_GH = r"""#!/usr/bin/env bash
args="$*"
case "$args" in
  *"api graphql"*"-f oid="*)
    # follow-up page of a commit's status contexts
    oid="$(sed -n 's/.*-f oid=\([^ ]*\).*/\1/p' <<<"$args")"
    after="$(sed -n 's/.*-f after=\([^ ]*\).*/\1/p' <<<"$args")"
    f="${FAKE_GH_DIR}/ctx.${oid}.${after}.json"
    if [[ -f "$f" ]]; then cat "$f"; exit 0; fi
    echo "gh: no such contexts page (HTTP 500)" >&2; exit 1
    ;;
  *"api graphql"*)
    name="$(sed -n 's/.*-f name=\([^ ]*\).*/\1/p' <<<"$args")"
    # A private repository and a fine-grained token: the contexts connection is refused.
    if [[ "$args" == *"contexts(first"* && "$name" == *priv* ]]; then
      echo "gh: Resource not accessible by personal access token" >&2; exit 1
    fi
    file="${FAKE_GH_DIR}/${name}.json"
    [[ "$args" == *"-f after="* ]] && file="${FAKE_GH_DIR}/${name}.2.json"
    if [[ -f "$file" ]]; then cat "$file"; exit 0; fi
    [[ "$name" == *ok* || "$name" == *unprot* ]] || { echo "gh: Resource not accessible by personal access token" >&2; exit 1; }
    cat "${FAKE_GH_DIR}/default.json"
    ;;
  *"/commits/"*"/status"*)
    # REST combined status of a commit (the fallback for private repositories)
    oid="$(sed -n 's#.*/commits/\([^/]*\)/status.*#\1#p' <<<"$args")"
    f="${FAKE_GH_DIR}/status.${oid}.json"
    if [[ -f "$f" ]]; then cat "$f"; exit 0; fi
    echo "gh: Not Found (HTTP 404)" >&2; exit 1
    ;;
  *"repos/openshift/release/contents/"*)
    path="$(sed -n 's#.*contents/\([^ ]*\).*#\1#p' <<<"$args")"
    f="${FAKE_GH_DIR}/prow/$(sed 's#.*02_config/##; s#/#__#g' <<<"$path")"
    if [[ -f "${FAKE_GH_DIR}/prow-forbidden" ]]; then echo "gh: Resource not accessible (HTTP 403)" >&2; exit 1; fi
    if [[ -f "$f" ]]; then cat "$f"; exit 0; fi
    echo "gh: Not Found (HTTP 404)" >&2; exit 1
    ;;
  *"/protection"*)
    name="$(sed -n 's#.*repos/[^/]*/\([^/]*\)/branches.*#\1#p' <<<"$args")"
    if [[ -f "${FAKE_GH_DIR}/protection-${name}.err" ]]; then cat "${FAKE_GH_DIR}/protection-${name}.err" >&2; exit 1; fi
    if [[ -f "${FAKE_GH_DIR}/protection-${name}.json" ]]; then cat "${FAKE_GH_DIR}/protection-${name}.json"; exit 0; fi
    case "$args" in
      *ok*) echo '{"enforce_admins":{"enabled":true}}' ;;
      *unprot*) echo "gh: Branch not protected (HTTP 404)" >&2; exit 1 ;;
      *) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
    esac
    ;;
  *) echo "unexpected gh call: $args" >&2; exit 2 ;;
esac
"""


# The day collected: three days ago (a backfill, so no settle delay applies), found at run time so the
# 90-day limit never expires the test data.
TODAY = datetime.now(timezone.utc).date()
DAY_DATE = (TODAY - timedelta(days=3)).isoformat()
DAY_AT = f"{DAY_DATE}T12:00:00Z"
DAY_BEFORE = f"{(TODAY - timedelta(days=4)).isoformat()}T12:00:00Z"


def user(login, bot=False):
    return {"login": login, "__typename": "Bot" if bot else "User"}


def sc(context, state):
    """A StatusContext as GraphQL returns it."""
    return {"__typename": "StatusContext", "context": context, "state": state}


def cr(name, status="COMPLETED", conclusion="SUCCESS"):
    """A CheckRun as GraphQL returns it."""
    return {"__typename": "CheckRun", "name": name, "status": status, "conclusion": conclusion}


def pr(number, author="alice", author_bot=False, merged_by="openshift-merge-bot", commits=(), labels=(), comments=(), reviews=(), opinionated=(), at=None, truncated=False,
       contexts=(), more_contexts=False, cursor="cur1", oid="oid1", rollup="SUCCESS", no_rollup=False):
    """A GraphQL pull request node. comments/reviews are (login, body[, time]); contexts are sc()/cr()."""
    t = at or DAY_AT
    return {
        "number": number, "mergedAt": t, "updatedAt": t,
        "author": user(author, author_bot), "mergedBy": {"login": merged_by},
        "labels": {"nodes": [{"name": n} for n in labels]},
        "latestOpinionatedReviews": {"nodes": [{"state": st, "author": user(a)} for a, st in opinionated]},
        "comments": {"pageInfo": {"hasNextPage": truncated},
                     "nodes": [{"author": user(c[0], len(c) > 3), "body": c[1], "createdAt": c[2] if len(c) > 2 else "2026-01-01T00:00:00Z"}
                               for c in comments]},
        "reviews": {"pageInfo": {"hasNextPage": False},
                    "nodes": [{"author": user(r[0]), "body": r[1], "submittedAt": r[2] if len(r) > 2 else "2026-01-01T00:00:00Z"}
                              for r in reviews]},
        "commits": {"nodes": [{"commit": {"oid": oid, "statusCheckRollup": None if no_rollup else {
            "state": rollup,
            "contexts": {"pageInfo": {"hasNextPage": more_contexts, "endCursor": cursor}, "nodes": list(contexts)}}}}]},
        "allCommits": {"totalCount": len(commits), "nodes": [
            {"commit": {"author": {"user": {"login": c[0]} if c[0] else None}, "signature": {"isValid": c[1]}}} for c in commits]},
    }


def page(nodes, has_next=False, cursor="c1"):
    return {"data": {"repository": {"pullRequests": {
        "pageInfo": {"hasNextPage": has_next, "endCursor": cursor}, "nodes": nodes}}}}


class Collectors(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        (t / "bin").mkdir()
        gh = t / "bin" / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
        self.out = t / "out"
        self.fake_dir = t / "fake"
        self.fake_dir.mkdir()
        self.graphql("default", page([pr(7, labels=["lgtm", "approved"], comments=[("bob", "/lgtm")])]))

    def graphql(self, name, body):
        (self.fake_dir / f"{name}.json").write_text(json.dumps(body))

    def run_collector(self, check, repos, extra_env=None):
        target, = repos
        path = self.out / check / (target.split("/")[-1] + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, PATH=f"{self.tmp.name}/bin:{os.environ['PATH']}", GITHUB_TOKEN="x",
                   RSC_ROOT=str(ROOT), RSC_CHECK=check, RSC_TARGET=target, RSC_OUT=str(path),
                   RSC_BASE_REF="main", RSC_ENV="integration", FAKE_GH_DIR=str(self.fake_dir))
        env.update({"RSC_DATE": DAY_DATE, **(extra_env or {})})
        self.last = subprocess.run([ROOT / "checks" / check / "collect", target], env=env, capture_output=True, text=True)
        return self.last


TIDE = """tide:
  queries:
  - labels: [approved, lgtm, jira/valid-reference]
    missingLabels: [do-not-merge/hold]
    repos: [o/ok-g]
"""
TIDE_BOT_WITHOUT_LABELS = TIDE + """  - author: dep-bot
    labels: [approved]
    repos: [o/ok-g]
"""


class ApprovalGate(unittest.TestCase):
    """How the merge gate collector normalizes the approval requirement and its enforcement."""

    def collect(self, protection=None, prow=None, forbid_prow=False):
        c = Collectors()
        c.setUp()
        self.addCleanup(c.tmp.cleanup)
        c.graphql  # noqa: B018 (shared fixture dir)
        (c.fake_dir / "protection-ok-g.json").write_text(json.dumps(protection or {"enforce_admins": {"enabled": False}}))
        if prow is not None:
            (c.fake_dir / "prow").mkdir()
            (c.fake_dir / "prow" / "o__ok-g___prowconfig.yaml").write_text(prow)
        if forbid_prow:
            (c.fake_dir / "prow-forbidden").write_text("")
        res = c.run_collector(GATE, ["o/ok-g"])
        self.c = c
        return res

    def gate(self):
        return json.loads((self.c.out / GATE / "ok-g.json").read_text())["approval_gate"]

    def test_tide_gate_not_enforced_on_github(self):
        self.assertEqual(self.collect(prow=TIDE).returncode, 0)
        g = self.gate()
        self.assertEqual((g["mechanism"], g["requires_approval"], g["enforced_on_github"]), ("prow-tide", True, False))

    def test_tide_gate_enforced_by_merge_restrictions(self):
        self.collect(protection={"restrictions": {"users": [], "teams": [], "apps": []}}, prow=TIDE)
        self.assertIs(self.gate()["enforced_on_github"], True)

    def test_tide_gate_enforced_by_requiring_the_tide_status(self):
        self.collect(protection={"required_status_checks": {"strict": False, "contexts": ["ci/x", "tide"]}}, prow=TIDE)
        self.assertIs(self.gate()["enforced_on_github"], True)

    def test_other_status_contexts_do_not_enforce_the_gate(self):
        self.collect(protection={"required_status_checks": {"strict": False, "contexts": ["ci/prow/x"]}}, prow=TIDE)
        self.assertIs(self.gate()["enforced_on_github"], False)

    def test_a_merge_rule_without_approval_labels_means_no_approval_requirement(self):
        self.collect(prow=TIDE_BOT_WITHOUT_LABELS)
        g = self.gate()
        self.assertIs(g["requires_approval"], False)
        self.assertEqual(g["queries_without_approval"], ["dep-bot"])

    def test_no_prow_config_means_no_gate(self):
        self.collect()
        self.assertEqual(self.gate(), {"mechanism": "none", "requires_approval": False, "enforced_on_github": False})

    def test_github_required_reviews_are_a_gate_enforced_by_github(self):
        self.collect(protection={"required_pull_request_reviews": {"required_approving_review_count": 1}})
        self.assertEqual(self.gate(), {"mechanism": "github-required-reviews", "requires_approval": True,
                                       "enforced_on_github": True})

    def test_failing_to_read_prow_config_is_an_error_not_no_gate(self):
        res = self.collect(prow=TIDE, forbid_prow=True)
        self.assertNotEqual(res.returncode, 0)  # the only repo failed
        self.assertFalse((self.c.out / GATE / "ok-g.json").exists())
