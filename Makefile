# TODO: point at a real registry when this project has one; update it here
# (`make run` renders .complytime/complytime.yaml from it). Defaults to a local-only registry
# (see docs/credentials.md) so `make publish` works out of the box without touching anything
# public. REGISTRY carries an "http://" prefix (stripped by the publish scripts, which pass
# --plain-http/--tls=false when they see it); IMAGE_REGISTRY has no scheme since image
# tags don't take one.
REGISTRY             ?= http://localhost:5050/rosa-seaplane-compliance
IMAGE_REGISTRY        ?= localhost:5050/rosa-seaplane-compliance
POLICY_VERSION       ?= v0.1.0
COMPLYPACK_VERSION   ?= v0.1.0
IMAGE                ?= $(IMAGE_REGISTRY)/complyctl-runner:latest

# Environment evaluated by local runs: config/environments/<name>.yaml
# (integration or stage). Switching it only changes which AWS profiles are used.
RSC_ENV              ?= integration
export RSC_ENV

# Prefer a local .venv (python3 -m venv .venv && .venv/bin/pip install -r requirements.txt).
PYTHON               ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

# Gemara CUE schema version to validate against; only affects `make test`,
# not complyctl itself. Pulled from the CUE Central Registry.
GEMARA_SCHEMA_VERSION ?= v1.6.0

# Renders .complytime/complytime.yaml (gitignored) from the gemara/*/ domains.
RENDER_CONFIG = $(PYTHON) scripts/render_complytime_config.py --registry $(REGISTRY) \
  --policy-version $(POLICY_VERSION) --complypack-version $(COMPLYPACK_VERSION)

.PHONY: test publish run report why daily history-init push-evidence aws-role image

## Check the repository itself, with no credentials: Rego unit tests, pass/fail fixtures,
## complypack checks, Python tests, then every domain's Gemara YAML and every mapping against
## the upstream CUE schema (needs the `cue` CLI).
test:
	PYTHON=$(PYTHON) ./tests/run.sh
	@set -e; for d in gemara/*/; do \
	  echo "cue vet $$d"; \
	  cue vet -c -d '#ControlCatalog' github.com/gemaraproj/gemara@$(GEMARA_SCHEMA_VERSION) $${d}controls.yaml; \
	  cue vet -c -d '#Policy' github.com/gemaraproj/gemara@$(GEMARA_SCHEMA_VERSION) $${d}policy.yaml; \
	done; \
	for m in mappings/*.mapping.yaml; do \
	  echo "cue vet $$m"; \
	  cue vet -c -d '#MappingDocument' github.com/gemaraproj/gemara@$(GEMARA_SCHEMA_VERSION) $$m; \
	done
	@echo "All Gemara YAML files are schema-valid."

## Publish what the scan fetches: each domain's controls and policy as one OCI artifact, and all
## domains' Rego (+ the merged complytime-mapping.json) as one complypack. Redo after editing any
## control, policy or Rego.
publish:
	@set -e; for d in gemara/*/; do d=$$(basename $$d); \
	  ./scripts/publish-policy-bundle.sh $$d $(REGISTRY)/policies/$$d:$(POLICY_VERSION); \
	done
	./scripts/publish-complypack.sh $(REGISTRY)/complypacks/rosa-seaplane:$(COMPLYPACK_VERSION)

## Collect evidence from every target and scan it, with locally installed complyctl + providers.
## The event collectors cover one UTC day: RSC_DATE (or DATE) = YYYY-MM-DD, default yesterday (the
## only day this accepts; earlier days are backfills: `make daily DATE=...`). The state collectors
## judge the present.
run:
	$(RENDER_CONFIG)
	RSC_EVIDENCE_DIR="$$(pwd)/evidence/output" RSC_REPO_ROOT="$$(pwd)" GITHUB_TOKEN=$${GITHUB_TOKEN:?set GITHUB_TOKEN} \
	  $(if $(or $(RSC_DATE),$(DATE)),RSC_DATE=$(or $(RSC_DATE),$(DATE))) \
	  $(PYTHON) containers/complyctl/entrypoint.py

## Build every report from the last `make run`: KSI coverage (output/coverage.json; KSI=<id> also
## prints a drill-down), findings (output/findings.md), the AR trace (output/trace.json), the
## Security Decision Record (output/sdr/sdr.json) and the offline viewer (output/sdr/index.html).
## Without evidence from a run, the findings are skipped and the viewer has no Findings tab.
report:
	$(PYTHON) scripts/coverage.py $(if $(KSI),--ksi $(KSI))
	@$(PYTHON) scripts/build_findings.py || echo "NOTE: no findings (run make run first)"
	$(PYTHON) scripts/build_trace.py
	$(PYTHON) scripts/generate_sdr.py
	$(PYTHON) scripts/render_sdr_html.py

## Explain why an AR failed: per-evidence-file denials and unreached targets.
## Usage: make why AR=RSC.CMT.CTRL01.AR02
why:
	./scripts/why.sh $(or $(AR),$(error set AR=<assessment requirement id>))

## Everything one daily run does; this is what a scheduler would run (none exists yet). Needs
## `make history-init` once. First it backfills every day of the last RSC_BACKFILL_DAYS (default 5, at
## least 3) before yesterday that has no record (event collectors only, oldest first, into
## output/backfill/<day>/), then runs yesterday in full: `make run`, `make report`, the day's record,
## the history summary, and `make report` again. DATE=<day> runs only that day (yesterday: the normal
## run; earlier: a backfill). A failed backfill is reported and does not stop the normal run; the exit
## code is non-zero if anything failed. Run it at or after 02:00 UTC (RSC_SETTLE_MINUTES).
daily:
	$(PYTHON) scripts/daily.py $(if $(DATE),--date $(DATE))

## Create the history store's version marker (idempotent). RSC_S3_BUCKET set => the evidence
## store (S3, RSC_S3_PREFIX, RSC_S3_ENDPOINT_URL); otherwise the local folder RSC_HISTORY_DIR
## or .history/ (gitignored). The history holds real findings: it never lives in this repo.
history-init:
	$(PYTHON) scripts/history.py init

## Push this run's evidence/output/ and .complytime/scan/ (the L5 EvaluationLog)
## to the shared evidence store. Requires RSC_S3_BUCKET; see scripts/push-evidence.sh.
push-evidence:
	./scripts/push-evidence.sh

## Manage the compliance read-only AWS role in every account of RSC_ENV.
## ACTION=plan|apply|verify|delete (default plan), YES=1 to write, ACCOUNT=<name> to limit.
aws-role:
	$(PYTHON) scripts/aws_readonly_role.py $(or $(ACTION),plan) --env $(RSC_ENV) $(if $(ACCOUNT),--account $(ACCOUNT)) $(if $(YES),--yes)

## Build the container image for scheduled runs (requires podman). Run it with
## `podman run --rm -e GITHUB_TOKEN $(IMAGE)`; it runs the GitHub collectors only so far.
image:
	$(RENDER_CONFIG)
	podman build -t $(IMAGE) -f containers/complyctl/Containerfile .

.PHONY: sync
sync:
	$(PYTHON) -m tool.sync
