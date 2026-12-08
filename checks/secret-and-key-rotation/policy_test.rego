package checks.secret_and_key_rotation

import rego.v1

key := {"id": "example-key", "enabled": true, "next_rotation": "2026-04-01T00:00:00Z"}
secret := {"name": "example-secret", "enabled": true, "next_rotation": "2026-03-20T00:00:00Z"}

sample(keys, secrets, problems) := {
	"check": "secret-and-key-rotation",
	"collected_at": "2026-03-01T00:00:00Z",
	"regions": [{"region": "us-east-1", "keys": keys, "secrets": secrets, "problems": problems}],
}

test_future_schedules_pass if {
	result := deny with input as sample([key], [secret], [])
	count(result) == 0
}

test_disabled_eligible_kms_key_fails if {
	item := object.union(key, {"enabled": false, "next_rotation": null})
	result := deny with input as sample([item], [secret], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: rotation.kms-disabled]")
}

test_overdue_secret_schedule_fails if {
	item := object.union(secret, {"next_rotation": "2026-02-28T00:00:00Z"})
	result := deny with input as sample([key], [item], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: rotation.overdue]")
}

test_unset_secret_schedule_requires_approved_expectation if {
	item := object.union(secret, {"enabled": null, "next_rotation": null})
	result := deny with input as sample([key], [item], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: rotation.evidence-unverified]")
}
