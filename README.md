# ROSA Seaplane Compliance

A framework for proving ROSA Seaplane meets its security certifications (the
first being FedRAMP Class C). New controls will be added through iteration.

To run the verification and diagnose a failure, jump to
[Run the verification and understand a failure](#run-the-verification-and-understand-a-failure).
To add or pick up a KSI, read the playbook [docs/adding-a-ksi.md](docs/adding-a-ksi.md) and the
[backlog of remaining KSIs](docs/ksi-backlog.md). Terms are defined in [docs/glossary.md](docs/glossary.md),
and what each check reads and decides is in [docs/checks.md](docs/checks.md).

It is built on [Gemara](https://github.com/gemaraproj/gemara)'s layered model: a
control is written once, in a certification-neutral way, and each certification is
a thin mapping layer on top. From that, the framework produces:

1. **The mappings:** for every requirement in a certification (e.g. a NIST 800-53
   control), which control satisfies it and why.
2. **The evidence:** the record of each evaluation, run against the live system
   via complytime, showing the controls actually held.

The pieces map onto Gemara's layers, called out below as L2 through L5. L2 and L3
are authored here, L4 is run with complyctl, and L5 is collected. The
MappingDocument ties the controls to each certification's requirement IDs.

## Run the verification and understand a failure

Assumes the [one-time setup](#one-time-setup) is done. Each time you want to verify:

```bash
export XDG_DATA_HOME="$HOME/.local/share"   # macOS only: where complyctl looks for the provider
export GITHUB_TOKEN=...                     # read-only; see docs/credentials.md
export RSC_PROWLER=~/.local/share/rsc-prowler/bin/prowler   # the pinned Prowler (one-time setup, step 5)
kinit && klist                              # Kerberos ticket for the AWS login; it expires after about 10 hours
podman start local-oci-registry             # the local registry from the one-time setup

make test      # 1. is the repo itself sound? No credentials needed.
make publish   # 2. publish what the scan fetches (redo after editing any control, policy or Rego)
make run       # 3. collect evidence from every repository and AWS account, then scan
make report    # 4. coverage, findings and the SDR; then open output/sdr/index.html
```

**Reading the result.** `make run` ends with one row per AR and a summary
such as `2 requirements: 0 passed, 2 failed, 0 not applicable, 0 skipped, 0 errors`.
- **Failed** is a finding: the check ran and the system does not meet the
  requirement. It is not a pipeline error.
- **errors > 0** is a problem with the pipeline itself (provider, config), not a
  finding.
- A repository that could not be reached is neither: it shows as missing scope
  (`targets 6/7` in `make report KSI=<id>`), never as a pass.

**If an AR failed, find out why.**

```bash
make report                       # every finding, grouped: output/findings.md (and the viewer's Findings tab)
make why AR=RSC.CMT.CTRL01.AR02   # one AR in detail: per-target denials, and any target the collector could not reach
```

The findings report keeps three kinds of thing apart: **findings** (each denial with its rule, subject and a
fix hint, split into *violations*, *incomplete evidence* where we could not tell, and *not reached*
targets, which are never mixed up), **gaps** in our own work, and **limits** of the checks. It is plain code
over the evidence on disk, with no AI and no network. The scan keeps only one message per AR, so both
commands re-read the evidence files (`evidence/output/<AR>/<target>.json`) with the same policies.
Then look at what the AR requires
(`complypack requirements --catalog RSC.CMT.CTRL --config complypack.yaml --format text`),
the check itself (`opa/<domain>/policy/<name>.rego`, named in the AR's page in the viewer), and
the scan's own report (`.complytime/scan/report-*.md`).

**If the run itself breaks, find your symptom.**

| What you see | What it means | What to do |
| :-- | :-- | :-- |
| `make test` fails | The code or a catalog is broken. | Fix it first; the output names the file. |
| `Kerberos authentication failed` from an AWS collector | No Kerberos ticket, or it expired. | `kinit`, then `klist` must list a ticket. |
| `ERROR: GITHUB_TOKEN must be set`, or `Bad credentials (HTTP 401)` | Token missing, expired or revoked. | `gh api user` to check it; mint a new one per `docs/credentials.md`. |
| `WARN: <AR>: could not collect <repo>: …` | One repo failed; the run continues and the repo shows as missing scope. | Read the reason. `Resource not accessible by personal access token` means the token lacks permission on that repo (`docs/credentials.md`). To retry just that collector: `RSC_EVIDENCE_DIR=$PWD/evidence/output ./evidence/<AR>.sh`. |
| `no evidence collected for <AR>; refusing to scan` or `no repository could be collected` | A collector produced nothing, so the scan is refused (missing evidence would look like a pass). | Run that collector alone (above) and fix what it prints. |
| `Prowler X is installed but Y is pinned`, or `cannot run Prowler` | The Prowler collector needs the pinned version, found through `$RSC_PROWLER` or `PATH`. | Install it as in the one-time setup (step 5); to upgrade on purpose, read the changed checks, then change the pin in `config/prowler/checks.yaml`, the README and the tests together. |
| `no providers found` | complyctl cannot find the `opa` provider. | Set `XDG_DATA_HOME` as above and install the provider (one-time setup, steps 3 and 4). |
| Policy or complypack fetch errors | Registry down, or nothing published. | `curl localhost:5050/v2/_catalog`, then `make publish`. |
| Scan summary shows `errors` above 0 | Provider or configuration failure. | `.complytime/complyctl.log` and `complyctl doctor --format text`. |
| `make report` shows `not run` under Scope | No collector manifests were written. | Run `make run` first. |
| An AR fails and you think the policy is wrong | Either the check or the collector is mis-measuring. | Reproduce with a fixture in `tests/fixtures/<AR>/`, fix what it measures in the Rego or collector, run `make test`. Do not loosen a check to make it pass. |

## The mental model

```mermaid
flowchart LR
    COL["collectors<br/>GitHub, AWS, Prowler, metrics"] --> EV["evidence + manifest<br/>per target"]
    CTRL["L2 controls.yaml<br/>ARs: what must be true"] --> POL["L3 policy.yaml<br/>AR to evaluator"]
    POL --> CC["L4 complyctl<br/>+ evaluator (opa)"]
    EV --> CC --> LOG["L5 EvaluationLog"]

    MAP["MappingDocument<br/>ARs to KSI / 800-53"] --> COVSC["coverage.py"]
    DS["vendored FedRAMP dataset<br/>KSIs + related controls"] --> COVSC
    KR["ksi/*.yaml<br/>KSI records"] --> COVSC
    POL --> CP["complypack<br/>coverage, triage"] --> COVSC

    LOG --> REC["record<br/>one per UTC day"]
    EV --> REC
    REC --> S3["S3 evidence store<br/>history + evidence"]
    EV --> PUSH["push-evidence"] --> S3
    S3 --> SUM["history-summary"]

    COVSC --> OUT["SDR, trace, findings,<br/>offline viewer"]
    LOG --> OUT
    SUM --> OUT
```

Collectors normalize what they read from each target into evidence, with a manifest of the
targets reached. A control is written once, neutrally (L2). A policy wires each of its ARs to an
evaluator (L3), complyctl runs it over the evidence (L4) and records the result (L5). Each UTC day's
results become a record in the history. Certifications are thin mapping layers on top: adding one
means adding a mapping file, never editing a control. Coverage (how far along each KSI is) is
derived from the policy, mappings, dataset and KSI records, and needs no scan.
The terms are defined in [docs/glossary.md](docs/glossary.md).

## One-time setup

Local-only by default: the OCI registry and S3 bucket below run in containers, so
nothing public or real AWS is touched. `docs/credentials.md` explains every
credential.

1. **Prerequisites:** `go` (1.23+), `podman` (or `docker`), `python3`, `uv`, `aws` CLI,
   `gh` CLI, `jq`, `cue` (v0.17.1, for `make test`), a Kerberos client (`kinit`), and a
   Python venv (the Makefile uses `.venv` when present):
   ```bash
   python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   ```
2. **Install the tools** at the versions this repository is run and tested with (complyctl and
   complypack are builds of their `main` branch from 2026-11-23):
   ```bash
   go install github.com/complytime/complyctl/cmd/complyctl@v1.2.1-0.20261123090651-a0420edf0aae
   go install github.com/open-policy-agent/conftest@v0.71.1
   go install oras.land/oras/cmd/oras@v1.4.0
   go install github.com/complytime/complypack/cmd/complypack@v0.1.1-0.20261123090947-c2e310124ece
   ```
3. **Build the stock `opa-provider`.** v0.3.0 works unpatched; complyctl delivers
   the Rego as a complypack, so the provider needs no registry access:
   ```bash
   go install github.com/complytime/complytime-providers/cmd/opa-provider@v0.3.0
   ```
4. **Install the provider where complyctl looks for it:**
   ```bash
   mkdir -p "$HOME/.local/share/complytime/providers"
   cp "$(go env GOPATH)/bin/opa-provider" "$HOME/.local/share/complytime/providers/complyctl-provider-opa"
   chmod +x "$HOME/.local/share/complytime/providers/complyctl-provider-opa"
   # macOS only: complyctl looks in ~/Library/Application Support/complytime by
   # default; this repo's config assumes the Linux XDG path above instead.
   export XDG_DATA_HOME="$HOME/.local/share"
   ```
5. **Install Prowler** (AWS configuration checks; open source, Apache-2.0, no account or key
   needed). The version is pinned in `config/prowler/checks.yaml` and the collector
   refuses any other. Keep it outside this repo (it needs Python below 3.14):
   ```bash
   uv venv --python 3.12 ~/.local/share/rsc-prowler
   uv pip install --python ~/.local/share/rsc-prowler/bin/python "prowler==5.52.0"
   export RSC_PROWLER=~/.local/share/rsc-prowler/bin/prowler
   ```
6. **Start the local registry and S3-compatible bucket:**
   ```bash
   podman run -d --name local-oci-registry -p 5050:5000 docker.io/library/registry:2
   podman run -d --name local-s3 -p 9090:9090 docker.io/adobe/s3mock:latest
   AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1 \
     aws --endpoint-url http://localhost:9090 s3 mb s3://rosa-seaplane-evidence
   ```
   Pass the `test` keys per command, as above. Exported in the shell that runs `make run`,
   they override the read-only AWS profiles and the AWS collectors fail.
7. **Set a scoped `GITHUB_TOKEN`** (`docs/credentials.md` says how; do not reuse a
   broad personal token): `export GITHUB_TOKEN=github_pat_xxxxxxxx`
8. **Clone the platform repositories next to this one** for the AWS checks:
   `../rosa-seaplane` (its SAML login helper) and `../rosa-seaplane-internal` (the account
   snapshot). Elsewhere, set `RSC_SEAPLANE_REPO` and `RSC_ACCOUNTS_FILE`
   (`docs/credentials.md`).

## Commands

| Command | What it does | How to look at the result |
| :-- | :-- | :-- |
| `make test` | Rego unit tests, pass/fail fixtures, complypack contract checks and Python tests, then `cue vet` of every `gemara/*/` file and every mapping against the upstream Gemara schema. No credentials. | pass/fail |
| `make publish` | Pushes each domain's controls and policy to the registry as one OCI artifact each, then packs every domain's Rego (minus tests) and the merged `complytime-mapping.json` into one complypack, validating first, and pushes it. | `oras pull --plain-http localhost:5050/rosa-seaplane-compliance/policies/change-management:v0.1.0 -o /tmp/policy-bundle`; after a run, `ls ~/.cache/complytime/complypacks/opa/*/content` (macOS: `~/Library/Caches/complytime/...`) |
| `make run` | Renders `.complytime/complytime.yaml`, collects evidence from every repo in `config/scope.yaml` and every AWS account of the environment (read-only; needs the AWS access in `docs/credentials.md` and Prowler from the one-time setup), then runs `complyctl scan`. The event checks cover one UTC day, `RSC_DATE` (or `DATE`), default yesterday and never an earlier one; the state checks judge now. | `evidence/output/<AR>/<repo>.json` and `manifest.json`; in `.complytime/scan/`: `report-*.md` (readable), `evaluation-log-*.yaml` (L5), `assessment-results-*.json` (OSCAL), `scan-*.sarif.json` |
| `make report [KSI=<id>]` | Builds every report from the last run, with no AI and no network. **Coverage:** per KSI its methods, scope, controls, explanations and state; `KSI=` adds a drill-down and next steps (needs `complypack`). **Findings:** violations, incomplete evidence and not-reached targets, each with rule, subject and fix hint, plus gaps in our work and limits of each check; skipped when there is no evidence. **Trace:** every AR joined to what it evidences (with each link's rationale), its plan, collector, schema, Rego, fixtures, targets reached and latest result; fails, listing every problem, if a link does not resolve. **SDR:** validated against the vendored schema; failed results stay visible, an AR with no result is "not evaluated", assessor fields stay empty, and local paths, usernames, account IDs and raw messages are never written. **Viewer:** one offline HTML page with the Assessment requirements, Findings, KSIs and History tabs. | `output/coverage.json`, `output/findings.md`, `output/trace.json`, `output/sdr/sdr.json`; open `output/sdr/index.html` |
| `make why AR=<id>` | Lists the per-target denials for an AR (with rule ids) and any target the collector could not reach. | stdout |
| `make history-init` | Once per history home: writes the `INIT` marker so the store can tell "never set up" from "unreadable". Home: `s3://$RSC_S3_BUCKET/$RSC_S3_PREFIX/history/` when `RSC_S3_BUCKET` is set, else `.history/` (gitignored). | `scripts/history.py status` |
| `make daily [DATE=<day>]` | The daily cycle, at or after 02:00 UTC. First it **backfills** every day of the last `RSC_BACKFILL_DAYS` (5, at least 3) before yesterday that has no record (event checks only, oldest first), then runs **yesterday** in full: `make run`, `make report`, the day's **record** (a result per KSI per automated method, counts only), the **history summary** (last 30 days, available history up to 365 days, and the alarms: WARN when a daily run was missed, ALERT when the 3-day cadence is broken), and `make report` again. A record is never overwritten, and stale evidence (over 24 hours old) or event evidence collected for another day is refused. `DATE=<day>` runs only that day: yesterday is the normal run, an earlier day a backfill (its state methods are `not_collected`); today, the future and over 90 days ago are refused. A failed backfill is reported and does not stop the normal run; the exit code is then non-zero. | records in `v1/runs/YYYY/MM/DD/<run_id>.json` in the history home; `output/history/summary.{json,md}` and `output/sdr/ksi-metrics.json`; a backfill's working files in `output/backfill/<day>/` |
| `make push-evidence` | Copies `evidence/output/` and `.complytime/scan/` to the evidence store under `s3://$RSC_S3_BUCKET/$RSC_S3_PREFIX/<run-timestamp>/`. Needs `RSC_S3_BUCKET` (and `RSC_S3_ENDPOINT_URL` for a local bucket). | `aws --endpoint-url "$RSC_S3_ENDPOINT_URL" s3 ls --recursive "s3://$RSC_S3_BUCKET/"` |
| `make aws-role ACTION=plan` | Plans, applies, verifies or deletes the read-only AWS role in every account of the environment (`YES=1` to write). The role and its permissions are defined in `config/aws/compliance-readonly-role.yaml`. | stdout |
| `make image` | Builds the container image for scheduled runs; run it with `podman run --rm -e GITHUB_TOKEN <image>`. GitHub collectors only: the AWS collectors need the SAML login and sibling checkouts that the image does not have yet. | |

Two checks have no target: `.venv/bin/python scripts/environment.py integration` shows the environment and whether each
of its AWS accounts resolves from the platform's account snapshot, and `complyctl doctor --format text` checks the
complyctl install.

Everything under `output/`, `evidence/output/` and `.complytime/` is gitignored: it
describes real findings, so do not publish it. The viewer has no external scripts,
fonts or requests and HTML-escapes all data.

## The AWS read-only role (created by hand, for now)

The AWS checks run with a read-only IAM role, `rosa-seaplane-compliance-readonly`, which **exists today in the three
integration accounts (central, regional, management-mc01) because we created it by hand** with
`make aws-role ACTION=apply YES=1`. It is **not managed by infrastructure as code yet, and it does not exist in `stage`**.
- **Where it is defined:** `config/aws/compliance-readonly-role.yaml` lists the role and every permission with the check that
  needs it. It is meant to move into the platform's Terraform (`rosa-seaplane`): translate that file, do not re-derive it.
  Until then it is the single source of truth, and `make aws-role` keeps the accounts in line with it.
- **Who uses it:** the checks use only its read-only profiles (`scripts/aws_access.py` builds them). Account administrators were
  needed only to create the role.
- **Inspect or change it:** `make aws-role ACTION=plan` (nothing is written), `ACTION=verify` (reads work, writes are denied),
  `ACTION=apply YES=1` and `ACTION=delete YES=1` (admin writes; edit the YAML first). Add a permission only with the check that
  needs it, as the file's `needed-by` comments show.

## History and daily records

FedRAMP's `SDR-CSX-KMT` asks for a 30-day summary, a summary up to the past year, and all
daily metric data, so each run leaves a **record**. A record is about one UTC day (`covers_date`,
the interval from `D 00:00:00Z` up to `D+1 00:00:00Z`), not about when it ran. It holds, per KSI
and automated method, only a result and counts, never raw evidence, IDs or ARNs:

- `pass`: complete, every expected target reached, no violation.
- `fail`: at least one violation (wins over `error`).
- `error`: could not be judged. Never a pass, never left out.
- `not_collected`: a backfill cannot reconstruct past state, so a *state* method (it judges the
  present, e.g. branch protection) has no result for a past day. Never a pass, and it never replaces
  a real result for the same method and day. An *event* method (it judges items timestamped inside
  the day, e.g. merged PRs) does get a real result. `config/history/ar-basis.yaml` declares which is which.

### One day at a time, and filling the gaps

A day is the UTC interval `[D 00:00:00Z, D+1 00:00:00Z)`: an event at exactly `D 00:00:00Z` is in `D`,
one at exactly `D+1 00:00:00Z` is in `D+1`. The three **event** checks (merged PRs reviewed, merged
changes deployed, long-term keys used) take that day, `RSC_DATE`, default yesterday, and their evidence
and the manifest say which day they cover. The record builder refuses evidence that covers another
day, so a day's result is never relabelled. A day with nothing in it (no merge, no key use) passes,
as long as the collection was complete: the repository was reached, the pages were read down to the
day, nothing was capped. The **state** checks (configuration, which keys exist, health) judge the
present and record when they looked.

`make daily` runs at or after 02:00 UTC (a day gets `RSC_SETTLE_MINUTES`, 120, for its late events;
`RSC_ALLOW_EARLY=1` overrides). It first backfills any day in the last `RSC_BACKFILL_DAYS` (5) before
yesterday that has no record, then runs yesterday. A **backfill** can recover an event check for a
past day (up to 90 days, CloudTrail's limit) but never a state check: that day's state cannot be
reconstructed and today's is not passed off as it, so those methods are `not_collected`. A backfill
writes into `output/backfill/<day>/`, never over the latest evidence or outputs, and makes no scan,
SDR or viewer. A backfill that fails writes no record, so the next run tries it again. `make daily
DATE=<day>` runs just that day. Alarms: **WARN** when the newest covered day is more than one day behind
yesterday, **ALERT** when it is more than 3 days old or two covered days are more than 3 days apart.

The store is append-only (a rerun of a day adds a record; the latest by `finished_at` is that day's
result and every record is kept) and fails closed: a missing marker, an unreadable store or an
incompatible layout is an error, never "no history". The record shape is `schemas/run-record.schema.json`.
The history holds real findings: keep it in the evidence store, never in git.

## Walking the trail

If you are new to this repo, or to compliance, start at an **AR page**: every path
from a requirement to evidence passes through exactly one AR. Run `make report`,
open `output/sdr/index.html`, and pick an AR. The page is an hourglass:

- **Above the waist, why it exists:** the KSIs, 800-53 controls and any other
  framework's requirements it evidences, each with the reason it counts.
- **Below the waist, how it is checked and the proof:** scope, collector, evidence
  shape, Rego and fixtures, what it checks, cadence, and the latest result. "Fails
  when" and "Failure handling" read **not defined yet**: the catalog has no
  structured home for them, and the viewer does not invent them.
- **Why did it fail? Look here:** the viewer shows pass or fail only. The box lists
  where the reason lives (see also `make why`).

The same trail without the viewer, for AR01: its text in
`gemara/<domain>/controls.yaml`; its plan in `policy.yaml`; the links to KSIs and
800-53 in `mappings/*.mapping.yaml`; the Rego in `opa/<domain>/policy/` (the package
is named in `complytime-mapping.json`); the shape it reads in `schemas/` (named by
the Rego's `# schema:` header); the collector `evidence/<AR>.sh`; the results in
`.complytime/scan/`.

**Convention `make report` enforces:** each Rego file starts with
`# platform: <name>` and `# schema: schemas/<name>.cue` headers. Every AR with an
Automated plan needs its collector, a package in `complytime-mapping.json`, the Rego
file and the schema.

## Where things live

- `gemara/<domain>/` the L2 catalog and L3 policy for one control domain,
  certification-independent. Adding a domain needs no config or Makefile edit, only
  entries in `complypack.yaml` `gemara.sources` (complypack has no glob support;
  `make test` fails if one is missing).
- `mappings/*.mapping.yaml` one MappingDocument per certification (KSI, NIST 800-53).
- `mappings/fedramp-20x/` `ksi-scope.yaml` (which KSIs this phase builds) and `ksi/*.yaml` (KSI records).
- `mappings/vendor/fedramp/` the FedRAMP consolidated rules dataset (the authority,
  read by `scripts/fedramp_data.py`), the SDR schemas, and legacy `layer*` reference
  files that no code reads.
- `config/` `scope.yaml` (repositories in scope), `environments/` (regions, logical
  account names and the deployment pipelines, no IDs), `automation.yaml` (the automation exemption),
  `aws/` (the read-only role), `prowler/checks.yaml` (which Prowler checks back which AR, and why),
  `findings/rules.yaml` (title and fix hint for every rule id a Rego `deny` carries as `[rule: <id>]`).
- `opa/<domain>/policy/*.rego` the checks, one package per AR; each judges only
  evidence whose `assessment_requirement` is its own. Published together as one complypack.
- `evidence/<AR>.sh` one collector per AR (GitHub via `gh api`, AWS via the IAM credential report and CloudTrail), writing
  `evidence/output/<AR>/<target>.json` plus a `manifest.json` of per-target
  `collected`/`error`. A target is a repo or an AWS account. One target failing never stops the others. Shared code in
  `evidence/lib/` (`aws.sh` for AWS targets).
- `evidence/known-gaps.yaml` what each check cannot see, in generic wording (public repo); shown in `make report`.
- `schemas/` the evidence shapes. `tests/` unit tests and pass/fail fixtures.
- `scripts/` coverage, SDR, trace and viewer generators, the publish and push helpers.
- `.complytime/complytime.yaml` complyctl config, **generated** by `make run` from the domains; gitignored.
- `containers/complyctl/` the image for scheduled runs.

## Known gaps

- The AWS read-only role was created by hand in the integration accounts and is not managed by infrastructure as code;
  `stage` has none, so the AWS checks are unverified there (see "The AWS read-only role").
- The health check (`RSC.CMT.CTRL03.AR02`) flags only an application that stayed unhealthy for the
  whole lookback window, so a break that began inside the window, or an outage between daily runs,
  is not seen; it depends on the platform's metrics pipeline and on the metrics gateway's access policy.
- History: nothing schedules `make daily` and nothing alerts anyone when a run is missing beyond the
  WARN and ALERT lines in the summary; laptop runs are not production evidence; history starts when records
  are first appended; FedRAMP's SDR schema
  has no field for the daily series, so it ships as `output/sdr/ksi-metrics.json` beside the SDR.
- The evidence store is append-only only because the scripts never overwrite: this repository does not
  configure S3 Object Lock, and the bucket does not yet live in an account outside the production accounts.
- Only `integration` and `stage` are configured; there is no production environment file yet.
- Backfill recovers event checks only, up to 90 days; a state check for a missed day stays
  `not_collected`. A backfilled day is judged with approvals, required checks and the exemption
  facts as they are when it is collected, and a change merged on the day and still undeployed is
  judged against the collection time. Reading a day deep in a busy repository's history can hit the
  page cap, which fails the collection (never an empty pass). Late events (CloudTrail can lag minutes,
  GitHub seconds) are why a day settles for two hours before it is collected.
- AR02 does not detect admin-bypass merges (needs the org audit log API).
- AR02 of the identity control cannot see keys deleted since the day collected, calls the audit log
  does not record (data-plane), or what a session did after it started. Reading the trail's S3
  logs would remove those limits but needs access to the log bucket.
- The change-logging check confirms the audit log and one alert exist. It does not cover alerts on other kinds of change, who receives an alert, or other regions than the environment's; `config/prowler/checks.yaml` lists what was left out and why.
- The scan records one result and one message per AR, not per target; `make why`
  recovers the per-target reasons from the evidence files.
- Containerfile tool versions are partly `@latest`; pin before relying on this for real evidence.
- `opa-provider` is upstream-flagged as testing-only, and its upstream `main` does
  not build on macOS (the new retained-evidence package is Linux-only), so we use
  the v0.3.0 release.
- complyctl's top-level `variables:` are not expanded for `${ENV_VAR}` references
  (only target-scoped ones are); flag if you hit this.
