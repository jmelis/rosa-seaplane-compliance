# Document a KSI or FedRAMP rule

`make sdr` generates a record for every KSI and applicable FedRAMP rule in the synced catalog, even when the team has yet to document it. To explain how Seaplane addresses a requirement, choose its existing ID and create or update the matching YAML file. The filename and the file's `id` field must match.

| Requirement | Where to write | What to document |
|---|---|---|
| KSI | `sdr/ksi/<id>.yaml`, for example [KSI-IAM-SNU](sdr/ksi/KSI-IAM-SNU.yaml) | `measures`, `automation`, `validation` and `gaps` |
| FedRAMP rule | `sdr/rules/<id>.yaml` | `implementation`, `verification`, `validation`, optional document evidence and a manual `status` for rules without checks |

Include the team `owner` and `reviewed` flag. A draft can start with just its `id`. Leave unwritten text empty. The builder labels draft text and leaves assessor fields empty.

## Examples

### KSI with a coverage gap

This shortened draft for `sdr/ksi/KSI-IAM-SNU.yaml` explains what the AWS checks observe and which identities still need coverage.

```yaml
id: KSI-IAM-SNU
owner: platform-team
reviewed: false
measures: The IAM credential report identifies active long-term AWS access keys.
automation: The collector reads the report and checks CloudTrail for management events signed with those keys.
validation: Collector tests exercise active keys, recorded use and incomplete reads.
gaps:
  - GitHub tokens and Kubernetes service accounts still need coverage.
```

### Rule with a manual status

Suppose a team supplies configuration evidence to an assessor for one account and is preparing the rest. Its draft in `sdr/rules/IVV-CSO-SEI.yaml` could read as follows. The evidence location is illustrative.

```yaml
id: IVV-CSO-SEI
owner: platform-team
reviewed: false
status: Partially Implemented
implementation: We shared the logging configuration for one production account. The other accounts are scheduled for Phase B.
verification: The evidence index maps the configuration snapshot to the logging measure in the SDR.
validation: The assessor confirmed read access to the snapshot for that account.
evidence:
  - description: Logging configuration snapshot for the reviewed account
    location: https://example.org/assessment/logging-snapshot
```

If the work is entirely planned, use `Not Implemented` for a manual rule. In `implementation`, describe the reason, customer risk and target date. Add verification, validation and evidence as they become available.

## Implementation status

A KSI with no checks is **Not Implemented**. At least two linked checks, all passing in the latest run, and no declared gaps yield **Implemented**. Other checked KSIs are **Partially Implemented**. A rule with linked checks is **Implemented** when every linked check passes. Document rule exclusions and their reasons in [not-applicable.yaml](sdr/rules/not-applicable.yaml).

## Validate and find missing documentation

Run `make sdr` after editing. It validates the YAML before building the report and flags unknown keys and incorrect types, such as a single string for `gaps`. `make test` also runs this validation. See the [KSI schema](sdr/schema/ksi.json) and [rule schema](sdr/schema/rule.json) for the accepted fields.

`make sdr` calculates documentation coverage for every applicable ID. In `out/report.html`, expand **Documentation coverage** on the Overview to see which YAML files are missing or have no text. The KSIs and Rules tabs also filter by documentation status. A nonblank narrative field, KSI gap, or rule evidence description counts as text, including drafts.
