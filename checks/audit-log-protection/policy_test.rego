package checks.audit_log_protection

import rego.v1

trail := {
	"name": "example",
	"logging": true,
	"file_validation": true,
	"customer_key": true,
	"cloudwatch": {"customer_key": true},
	"bucket": {"blocks_public": true, "policy_public": false, "public_acl": null},
}

doc(trails, complete, problems) := {
	"check": "audit-log-protection",
	"regions": [{"region": "us-east-1", "trails": trails, "inventory_complete": complete, "problems": problems}],
}

test_protected_active_trail_passes if {
	result := deny with input as doc([trail], true, [])
	count(result) == 0
}

test_confirmed_empty_inventory_fails if {
	result := deny with input as doc([], true, [])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: audit-protection.trail-missing]")
}

test_unreadable_inventory_is_incomplete if {
	result := deny with input as doc([], false, ["trail inventory was denied"])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: audit-protection.evidence-unverified]")
}

test_missing_key_remains_violation_with_unreadable_bucket if {
	part := object.union(trail, {"customer_key": false, "bucket": null})
	result := deny with input as doc([part], true, ["bucket lookup denied"])
	count(result) == 2
	some finding in result
	endswith(finding, "[rule: audit-protection.trail-key-missing]")
}
