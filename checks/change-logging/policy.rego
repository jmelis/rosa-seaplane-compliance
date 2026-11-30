# change-logging. Input: one target collected by checks/change-logging/collect.
package checks.change_logging

import rego.v1

applies if input.check == "change-logging"

# See check.yaml for each denial and its fix.
with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

required_checks := {
	"cloudtrail_multi_region_enabled",
	"cloudtrail_multi_region_enabled_logging_management_events",
	"cloudwatch_log_metric_filter_and_alarm_for_cloudtrail_configuration_changes_enabled",
}

# These two report once per region audited, so each region checked needs its own result.
per_region_checks := {
	"cloudtrail_multi_region_enabled",
	"cloudtrail_multi_region_enabled_logging_management_events",
}

results(check) := [f | some f in input.findings; f.check_id == check]

deny contains msg if {
	applies
	not input.collection.complete == true
	msg := with_rule("change-logging.collection-incomplete", sprintf("%s: the Prowler collection was incomplete, so nothing can be concluded", [input.target]))
}

# A required check with no result at all.
deny contains msg if {
	applies
	some check in required_checks
	count(results(check)) == 0
	msg := with_rule("change-logging.check-no-result", sprintf("%s: %s left no result, so it cannot be treated as passed", [input.target, check]))
}

# A per-region check missing a result for a region that was checked.
deny contains msg if {
	applies
	some check in per_region_checks
	count(results(check)) > 0
	some region in input.collection.regions
	count([f | some f in results(check); f.region == region]) == 0
	msg := with_rule("change-logging.check-no-region-result", sprintf("%s: %s left no result for region %s, so it cannot be treated as passed there", [input.target, check, region]))
}

deny contains msg if {
	applies
	some f in input.findings
	f.check_id in required_checks
	f.status == "FAIL"
	msg := with_rule("change-logging.check-failed", sprintf("%s: %s failed in %s for %s: %s", [input.target, f.check_id, f.region, f.resource_name, f.detail]))
}

deny contains msg if {
	applies
	some f in input.findings
	f.check_id in required_checks
	not f.status in {"PASS", "FAIL"}
	msg := with_rule("change-logging.check-not-assessed", sprintf("%s: %s could not be assessed in %s (status %s): %s", [input.target, f.check_id, f.region, f.status, f.detail]))
}
