package checks.cluster_direct_writes

import rego.v1

hours := [hour | some hour in numbers.range(0, 23)]

evidence(totals, positive, invalid, problems) := {
	"check": "cluster-direct-writes",
	"regions": [{"region": "test-region", "problems": [], "clusters": [{
		"name": "test-cluster", "problems": problems,
		"audit": {"positive_hours": positive, "missing_hours": [], "invalid_records": invalid, "totals": totals},
	}]}],
}

has_rule(messages, rule) if {
	some message in messages
	endswith(message, sprintf("[rule: %s]", [rule]))
}

test_complete_idle_audit_day_passes if {
	result := deny with input as evidence({"writes": 0, "anonymous_writes": 0}, hours, 0, [])
	count(result) == 0
}

test_unreviewed_authenticated_activity_is_incomplete if {
	totals := {"writes": 5, "anonymous_writes": 0, "unattributed_writes": 1}
	result := deny with input as evidence(totals, hours, 0, [])
	count(result) == 1
	has_rule(result, "cluster-writes.approval-unverified")
}

test_approved_writes_still_leave_anonymous_writes_as_violations if {
	totals := {"writes": 3, "anonymous_writes": 1, "approved_writes": 2, "unattributed_writes": 0}
	result := deny with input as evidence(totals, hours, 0, [])
	count(result) == 1
	has_rule(result, "cluster-writes.anonymous")
}

test_anonymous_write_and_missing_audit_hour_are_distinct if {
	totals := {"writes": 1, "anonymous_writes": 1, "unattributed_writes": 0}
	result := deny with input as evidence(totals, array.slice(hours, 1, 24), 0, [])
	count(result) == 2
	has_rule(result, "cluster-writes.anonymous")
	has_rule(result, "cluster-writes.evidence-incomplete")
}

test_unrecognized_stream_data_is_incomplete if {
	result := deny with input as evidence({"writes": 0, "anonymous_writes": 0}, hours, 1, [])
	has_rule(result, "cluster-writes.evidence-incomplete")
}
