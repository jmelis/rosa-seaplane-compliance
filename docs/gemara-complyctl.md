# Gemara and complyctl: how to plug them back in (parked)

**Status: parked.** This repository no longer uses [Gemara](https://github.com/gemaraproj/gemara),
[complyctl](https://github.com/complytime/complyctl) or
[complypack](https://github.com/complytime/complypack). This page explains why, what keeps them easy
to bring back, and exactly how to do it.

The last working integration is the git tag **`gemara-complyctl-snapshot`** (commit `b565844`, 2026-11-30).
Every file named below as "from the snapshot" can be read with
`git show gemara-complyctl-snapshot:<path>`.

## Why they were removed

- FedRAMP 20x asks for a Security Decision Record (SDR) in FedRAMP's own JSON format. Neither Gemara nor
  complyctl knows about SDRs, KSIs or FedRAMP 20x (no code or issues for them in the `complytime` or
  `gemaraproj` organizations as of 2026-11-30), so the SDR was always this repository's own code.
- They made every check more expensive: a control catalog entry, a policy entry, two mapping files and a
  `complytime-mapping.json` entry per check, plus a local OCI registry, a publish step before every scan,
  and a provider install.
- The tools were young: a provider flagged testing-only upstream, a caching bug that needed a
  workaround, and one result per check instead of one per target.

## What they would add back

- **Gemara catalogs, policy and mappings:** a standard, certification-neutral description of our checks,
  reusable for other certifications (for example Canada's ITSG-33) by adding mapping documents.
- **complyctl:** standard Gemara L5 EvaluationLogs, plus OSCAL assessment results and SARIF, from the
  same evidence and Rego.
- **complypack:** packaging and validation of the Rego against each check's evidence schema.
- Alignment with the complytime project, where this team is a stakeholder.

## The design: a one-way adapter

The core (`checks/`, `fedramp/`, `tool/`) stays the only source of truth. An adapter **generates** the
Gemara and complyctl files from it; nothing is maintained by hand twice, and the core never imports the
adapter.

```
checks/*/check.yaml ─┐
checks/*/policy.rego ┼─► adapters/gemara/generate.py ─► adapters/gemara/build/   (gitignored)
checks/*/schema.cue ─┤                                    catalog.yaml      L2 control catalog
fedramp/rules.json ──┘                                    policy.yaml       L3 policy
                                                          ksi-guidance.yaml L1 guidance catalog of the KSIs
                                                          mappings/*.yaml   check -> KSI mapping documents
                                                          complypack/       every policy.rego + complytime-mapping.json
                                                          complytime.yaml   complyctl config

runs/<date>/<run-id>/evidence/ ─► complyctl scan ─► Gemara L5 EvaluationLog, OSCAL, SARIF
                                                    (optionally compared with results.json)
```

A `make gemara` target in the adapter runs generate, validate, publish and scan. It is not part of
`make test` unless the adapter becomes permanent.

## How the core maps onto Gemara and complyctl

| Core | Gemara / complyctl | Notes |
|---|---|---|
| `check.yaml` `id` | One control and one assessment requirement (AR) per check | Derive the IDs deterministically from the check id (for example control `RSC.MERGES-APPROVED`, AR `RSC.MERGES-APPROVED.AR01`), so they never change. Gemara groups ARs under controls; one AR per control is valid and keeps the generator trivial. |
| `title` | The AR's `text` | Titles are already certification-neutral. |
| `description` | The control's `objective` | |
| `targets` (`repos`, `accounts`, `pipelines`, `clusters`) | The AR's `applicability`, and the catalog's `applicability-groups` | |
| `frequency` | The policy's assessment plan `frequency` | |
| `kind` (`state`, `event`) | The evaluation method `type` (`Intent`, `Behavioral`) | Default `state` → `Intent`, `event` → `Behavioral`. They are not the same idea (for example `apps-healthy` is a state check that observes behavior), so allow overrides in `adapters/gemara/overrides.yaml`, never in the core. |
| `requirements[]` (`id`, `why`) | MappingDocument entries: source = the AR, target = the KSI guideline, `relationship: supports`, `rationale` = `why` | Mapping `strength` is not in the core; default it, or set it in the overrides file. |
| `fedramp/rules.json` | A Gemara **GuidanceCatalog** (L1) of the 46 KSIs: one guideline per KSI (`id`, `title` = name, `objective` = Class C statement), one group per KSI family | Record the dataset version and commit in the catalog's metadata, with the author "generated from github.com/FedRAMP/rules". Do **not** reuse the old `layer1/2/3` files from the snapshot: they had no public source and named FedRAMP or NIST as authors. |
| `checks/*/policy.rego` | The complypack | Copy each policy as `<check-id>.rego`; write `complytime-mapping.json` = `{"version": "1", "mappings": [{"id": "checks.<pkg>", "requirement_id": "<AR id>"}]}`; list each `schema.cue` as a platform schema in the generated `complypack.yaml`. |
| Evidence folder of a run | The OPA provider's `input_path` | Must be an absolute path. |
| `results.json` | Gemara L5 EvaluationLog (written by complyctl) | complyctl keeps one result per AR; the core keeps one per target. Compare per check: the L5 result must equal the check's overall result. |
| The SDR | No Gemara equivalent | The SDR stays generated by `tool/sdr.py`. Gemara's AuditLog could later carry the assessor's results (`ksiAssessment`). |

## The contract the core must keep (so this stays cheap)

1. **Conftest-style Rego:** one package per check (`checks.<check_id>`), a `deny` set of strings, one
   evidence file as input.
2. **Every evidence file names its check** (`"check": "<id>"`) and **every policy ignores other checks'
   files** (`applies if input.check == "<id>"`). complyctl's OPA provider evaluates every policy against
   every file in its input folder; without this guard a missing evidence file would look like a pass.
   `make test` checks it by running every policy against every passing fixture and testing each failing fixture in its own namespace.
3. **Evidence is one JSON per check in each target's folder under `evidence/<type>/<target>/`.**
4. **Check titles and Rego stay certification-neutral.** FedRAMP IDs appear only in `requirements` and in `sdr/`.

## Step by step

1. **Read the snapshot** for the working pieces:
   `scripts/render_complytime_config.py` (complyctl config), `scripts/publish-policy-bundle.sh` (oras push
   of a catalog and policy), `scripts/publish-complypack.sh` (complypack pack),
   `containers/complyctl/entrypoint.py` (the scan loop and the cache workaround), `complypack.yaml`,
   `gemara/*/controls.yaml` and `policy.yaml` (formats), `mappings/*-to-ksi.mapping.yaml` (format),
   `.mcp.json` (complypack's MCP server).
2. **Write `adapters/gemara/generate.py`** to produce the files in the diagram from `checks/` and `fedramp/`.
3. **Validate** with the Gemara CUE schemas, at the latest Gemara release, and set each file's
   `metadata.gemara-version` to that release (the snapshot declared `1.0.0` but was validated against
   `v1.6.0`):
   ```bash
   cue vet -c -d '#ControlCatalog'  github.com/gemaraproj/gemara@<version> build/catalog.yaml
   cue vet -c -d '#Policy'          github.com/gemaraproj/gemara@<version> build/policy.yaml
   cue vet -c -d '#GuidanceCatalog' github.com/gemaraproj/gemara@<version> build/ksi-guidance.yaml
   cue vet -c -d '#MappingDocument' github.com/gemaraproj/gemara@<version> build/mappings/*.yaml
   ```
   Also run `complypack validate-policy` and `complypack test-policy` on each policy with its platform
   schema and fixtures.
4. **Install the tools:** complyctl, complypack, oras, and the OPA provider built from
   `complytime-providers` (`cmd/opa-provider`), copied to
   `$XDG_DATA_HOME/complytime/providers/complyctl-provider-opa` (on macOS set
   `XDG_DATA_HOME=$HOME/.local/share`, because complyctl otherwise looks under
   `~/Library/Application Support/complytime`).
5. **Publish** (a local registry works: `podman run -d --name local-oci-registry -p 5050:5000 docker.io/library/registry:2`):
   ```bash
   oras push --plain-http localhost:5050/rosa-seaplane/policies/rosa-seaplane:v0.1.0 \
     "catalog.yaml:application/vnd.gemara.catalog.v1+yaml" \
     "policy.yaml:application/vnd.gemara.policy.v1+yaml"
   complypack pack build/complypack localhost:5050/rosa-seaplane/complypacks/rosa-seaplane:v0.1.0 --plain-http
   ```
   Keep a single complypack: complyctl uses one per evaluator.
6. **Render `complytime.yaml`**: `policies` (url + id), `complypacks` (url + id), and one target with
   those policies and `variables.input_path` set to the run's absolute evidence folder.
7. **Scan** each policy: `complyctl get`, then
   `complyctl scan --policy-id <id> --format oscal,sarif,pretty`. complyctl exits non-zero when a
   requirement fails; that is a finding, not an error. Results land in `.complytime/scan/`
   (`evaluation-log-*.yaml` is the L5 log: `evaluations[].assessment-logs[]` with `requirement.entry-id`,
   `result`, `start`).
8. **Compare** the L5 results with the run's `results.json` in a test, so the two never disagree silently.

## Known issues (as of 2026-11-30; check each before relying on it)

- **Provider cache keyed by input path.** The OPA provider stores one generated scan configuration per
  target input path, not per policy, while complyctl's own cache still says "up to date". With several
  policies over one evidence folder, the second scan used the first policy's configuration. The snapshot
  deleted `.complytime/generation` and `.complytime/opa/generated` before every scan. With a single
  generated policy (as above) this may not matter; check whether upstream has fixed it.
- The OPA provider is flagged testing-only upstream, and its `main` branch did not build on macOS (a
  Linux-only evidence package). Release v0.3.0 worked.
- complyctl records one result and one message per AR, not per target.
- complypack has no glob for Gemara sources: list every file.
- complyctl does not expand `${ENV_VAR}` in top-level `variables:` (only target-scoped ones).
- Versions last used together: complyctl `v1.2.1-0.20261123090651-a0420edf0aae` (a `main` build),
  complypack `v0.1.1-0.20261123090947-c2e310124ece` (a `main` build), opa-provider v0.3.0,
  conftest v0.71.1, Gemara schema v1.6.0. Latest releases at the time: complyctl v1.2.0,
  complypack v0.1.0, complytime-providers v0.3.0, Gemara v1.6.0.

## Worth proposing upstream

- A Gemara guidance catalog of the FedRAMP 20x KSIs, generated from FedRAMP's dataset.
- An SDR export from L5 EvaluationLogs plus per-KSI explanations (complyctl or a complypack plugin).
- Per-target results in complyctl's scan output.
- The provider cache keyed by policy, not by input path.

## Old IDs, for continuity

| Snapshot AR | Check id now |
|---|---|
| `RSC.CMT.CTRL01.AR01` | `merge-gate-enforced` |
| `RSC.CMT.CTRL01.AR02` | `merges-approved` |
| `RSC.CMT.CTRL02.AR01` | `change-logging` |
| `RSC.CMT.CTRL03.AR01` | `changes-deployed` |
| `RSC.CMT.CTRL03.AR02` | `apps-healthy` |
| `RSC.IAM.CTRL01.AR01` | `no-long-term-keys` |
| `RSC.IAM.CTRL01.AR02` | `long-term-key-use` |
