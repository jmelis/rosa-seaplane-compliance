# ROSA Seaplane compliance

This repository builds the Security Decision Record (SDR) for ROSA Seaplane's FedRAMP 20x Class C submission. It collects read-only evidence, evaluates it with Rego, and records what is still missing. A local trust center stub stores private runs and shared reports.

## Five concepts

| Concept | Meaning | Location |
|---|---|---|
| Requirement | A FedRAMP key security indicator (KSI) or rule | `fedramp/` |
| SDR entry | The team's written answer to one requirement | `sdr/ksi/`, `sdr/rules/` |
| Check | A collector, policy and tests for one question | `checks/<id>/` |
| Evidence | Facts from one target in one run | `runs/<day>/<run-id>/evidence/<check>/` |
| Result | Pass, fail, incomplete or error for a check and target | The run's `results.json` |

Each check's `check.yaml` names its requirements and explains how the check supports each one.

## Layout

```text
fedramp/        Synced rules, schemas and their provenance
sdr/            Package metadata, KSI drafts, rule entries and exclusions
checks/         One folder per check
environments/   Repositories, accounts, pipelines and clusters
collectors/     Source readers for AWS, GitHub, Prometheus and Prowler
lib/            Shared UTC event windows
tool/           Collection, evaluation, history and reporting
trustcenter/    Local append-only publisher
tests/          Runner and repository tests
runs/           Immutable private runs, arranged by UTC day
out/            Current SDR, metrics and private explorer
.trustcenter/   Local private and shared storage
```

## Commands

| Command | Result |
|---|---|
| `make sync` | Refresh FedRAMP data and report changes affecting local checks or text. Review the diff before committing. |
| `make test` | Test policies, fixtures, schemas, collectors and the runner offline. |
| `make run` | Collect and evaluate each target. Write a new run with results and findings. |
| `make sdr` | Build and validate the shared JSON and HTML SDR, daily metrics and private explorer. |
| `make push` | Copy the latest run and matching SDR to the trust center stub. |

A typical day:

```sh
make run && make sdr && open out/report.html
make push
```

The default environment is `integration`. Use `ENV=stage` to select stage, `CHECK=merges-approved` for one check, or `DATE=YYYY-MM-DD` to select the UTC event day. State checks observe the present. The SDR uses the most recently started run, including a partial run. An omitted check shows as not run. Use `python -m tool sync --check` for a read-only upstream comparison.

## One-time setup

Install Python, Go, `gh`, `jq`, the AWS CLI and `uv`. Add Go's binary directory to your path.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
go install github.com/open-policy-agent/conftest@v0.71.1
go install cuelang.org/go/cmd/cue@v0.17.1
uv venv --python 3.12 ~/.local/share/rsc-prowler
uv pip install --python ~/.local/share/rsc-prowler/bin/python "prowler==5.52.0"
export RSC_PROWLER="$HOME/.local/share/rsc-prowler/bin/prowler"
make test
```

For live collection, keep sibling checkouts at `../rosa-seaplane` and `../rosa-seaplane-internal`. Set a read-only `GITHUB_TOKEN` and obtain a Kerberos ticket with `kinit`. See [credentials](docs/credentials.md).

## Add a check

1. Create `checks/<id>/check.yaml` with a neutral title, requirements, rules and limits.
2. Pick event or state and a target type from the environment.
3. Write an executable `collect` that reads one target and writes one JSON file. Reuse the [source readers](docs/collectors.md).
4. Describe the evidence in `schema.cue`. Write the guarded policy in `policy.rego`.
5. Add Rego tests, pass and fail fixtures, and collector tests with fake services.
6. Run `make test`, then `make run CHECK=<id>` with credentials. See [adding a check](docs/adding-a-check.md).

## Write an SDR entry

Give each entry its requirement ID, team owner and `reviewed` flag. KSI entries have `measures`, `automation`, `validation` and `gaps`. Rule entries have `implementation`, `verification`, `validation`, optional document evidence and a manual `status` for rules without checks. Leave unwritten text empty. Draft text is labeled and assessor fields stay empty.

A KSI with no checks is **Not Implemented**. At least two passing checks in the latest run and no declared gaps yield **Implemented**. Other checked KSIs are **Partially Implemented**. A checked rule needs one passing check and every linked check must pass. All 46 KSIs appear in the SDR. Coverage of applicable provider rules comes from the synced dataset and documented exclusions.

## Repository rules

This repository is public. Keep credentials, account IDs, personal logins, internal hosts, raw evidence and generated reports out of Git. Collectors only read. A failed collector or a check with no targets is an error. Incomplete evidence produces an incomplete result. Preserve genuine violations and keep check titles certification-neutral.

## Known gaps

The production environment for the submission does not exist yet. The read-only role was created manually in integration and is absent in stage. Daily runs are manual. Run folders provide history and missed days stay visible. The trust center is a local stub. See the [KSI backlog](docs/ksi-backlog.md) and the [parked Gemara and complyctl adapter](docs/gemara-complyctl.md).
