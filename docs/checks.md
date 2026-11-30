# How the checks work

What each check reads, how it decides, and what it cannot see. Terms are in
[glossary.md](glossary.md).

## How AR01 and AR02 judge approval

- **AR01** is mechanism-neutral. The collector normalizes how approval is required
  (GitHub required reviews, or the Prow Tide merge bot's labels, read from
  `openshift/release`) into `approval_gate`. The policy judges two separate facts:
  that a gate exists, and that GitHub enforces it (merge restrictions or a required
  `tide` status). A gate GitHub does not enforce can be skipped by a merge that
  ignores it. Administrator bypass is reported separately.
- **AR02** judges a normalized `approved_by`, built from GitHub approving reviews and
  Prow `/lgtm` history. A Prow approval counts only when both the `lgtm` and
  `approved` labels are present and a non-author, non-bot account has an
  unretracted `/lgtm` or `/approve` in a comment or review body made before the
  merge. A bot that labels its own PR has no human approver and is reported, unless
  the documented **automation exemption** (`config/automation.yaml`) applies. That
  needs all five facts: the author is allowlisted; the repo's Tide config has a
  dedicated approval-requiring query for it; the approval labels are present; the
  merge bot merged it; and every commit is the author's own with a valid signature.
  Failing required checks and self-merges are still reported. Results state how many
  merges relied on the exemption, and that its approval is pending until a person other
  than the proposer fills `approved-by`. AR02 also judges only the status checks the
  branch protection **requires**, on each PR's last commit; only a success passes
  (neutral, skipped, pending and never-reported are reported). The overall rollup is
  not judged: on a merged PR it includes items that never resolve, such as the merge
  bot's own pending status. In a private repository a fine-grained token cannot read
  check runs, so only commit statuses are judged and anything else is reported as
  incomplete evidence, never as a pass or a failure.

## How the identity checks work

`RSC.IAM.CTRL01` (KSI-IAM-SNU) has two checks per AWS account, each reading only through
the read-only role:
- **AR01** reads the IAM credential report and denies any principal holding an active
  long-term access key.
- **AR02** looks for use, without scanning the audit log (CloudTrail's lookup API returns 50
  events per call at 2 calls per second, which would take hours). It lists the keys that
  exist, asks CloudTrail for each key's events on the day collected (default yesterday, at most
  90 days back), stops at the first events found, and cross-checks IAM's own last-used record.
  IAM keeps only a key's most recent use, so it can contradict an empty day only if that use fell in the day.
  A lookup that fails, or a key IAM says was used that the audit log does not show, is denied,
  never passed. The evidence keeps a trimmed sample of events, never IPs or full key ids.

## How the change-logging check works

`RSC.CMT.CTRL02.AR01` (KSI-CMT-LMC) asks, per AWS account, whether modifications to the
environment are logged and whether anyone is alerted if that logging is stopped. It
uses **Prowler** as the data source and lets Prowler's PASS/FAIL be the verdict for what
its checks measure, under one rule: before a check is relied on, its meaning is read
against the requirement. `config/prowler/checks.yaml` records that reading for all 16
candidate checks (3 chosen, 13 left out, each with the reason) and what the chosen set
does not cover. The Rego adds only what Prowler cannot say about itself: every required
check must have a result, and "no result" or any status other than PASS or FAIL (such as
MANUAL) is denied, never passed. Prowler runs through the read-only role, its version is
pinned, and its raw output (IDs, ARNs, compliance text) is discarded: only the fields
the policy needs are kept.

## How the deployment check works

`RSC.CMT.CTRL03.AR01` covers what happens after the merge. For each deployment pipeline
listed under `deployment:` in `config/environments/<env>.yaml` (names only, plus the
repository and branch deployed and an allowed delay), the collector reads the pipeline's
execution history and the Apply step's exported record (`APPLIED`, `APPLIED_SHA`) through
the read-only role, and the repository's merged pull requests and branch head through
`gh`. A merged change counts as deployed when a successful run applied it, or applied a
later commit that contains it (the pipelines run in superseded mode, so a newer run can
overtake an older one); the policy denies a change that was never deployed within the
allowed delay, a head that is not deployed, a latest run that failed and was not recovered
or is stuck, and an applied record that contradicts the run's status. A run that failed and
was later recovered is kept in the evidence but is not a violation. It shows that deployments
were applied and finished, **not** that what was deployed is healthy afterwards: nothing in the
pipelines waits for that, which is why `RSC.CMT.CTRL03.AR02` exists.

`RSC.CMT.CTRL03.AR02` checks the health of what was deployed. The deployment tool's application
state (`sync` and `health` per application) is scraped into Prometheus and forwarded to a metrics
store behind an API gateway in the regional account; its resource policy lets principals of that
account run read queries, and the read-only role is one, so **no cluster access is used or
needed**. For each cluster listed under `deployment: health:` (names only, plus the lookback
window in minutes, a freshness limit and a step) the collector finds the gateway by name, makes
signed `GET` queries (`evidence/lib/sigv4.py`, tested against AWS's published vectors) and
judges every application over the lookback window (30 minutes by default):

- **Unhealthy for the window:** it was never healthy and in sync at any step, and was bad (out of
  sync, degraded, missing, unknown) at one or more. A violation.
- **Stuck progressing:** it was progressing at every step and never settled. A violation.
- **Tolerated:** anything that was healthy and in sync at least once in the window, so a rollout
  that settled or a blip that cleared is not flagged. An application seen at fewer than 90% of the
  steps (new, renamed, metric gaps) is recorded as partially observed and not judged.
- **Could not tell, never a pass:** a failed query, a newest sample older than the freshness limit
  (300 seconds by default), a cluster that reports no applications, or gaps across the window make
  the collection incomplete, which is its own finding.
