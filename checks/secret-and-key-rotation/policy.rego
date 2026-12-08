package checks.secret_and_key_rotation

import rego.v1

applies if input.check == "secret-and-key-rotation"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

overdue(item) if {
	item.enabled == true
	is_string(item.next_rotation)
	time.parse_rfc3339_ns(item.next_rotation) < time.parse_rfc3339_ns(input.collected_at)
}

deny contains msg if {
	applies
	some region in input.regions
	some key in region.keys
	key.enabled == false
	msg := with_rule("rotation.kms-disabled", sprintf("%s: automatic rotation is off for key %s", [region.region, key.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some key in region.keys
	overdue(key)
	msg := with_rule("rotation.overdue", sprintf("%s: rotation of key %s was due at %s", [region.region, key.id, key.next_rotation]))
}

deny contains msg if {
	applies
	some region in input.regions
	some secret in region.secrets
	overdue(secret)
	msg := with_rule("rotation.overdue", sprintf("%s: rotation of secret %s was due at %s", [region.region, secret.name, secret.next_rotation]))
}

deny contains msg if {
	applies
	some region in input.regions
	unscheduled := [secret |
		some secret in region.secrets
		secret.enabled != true
		object.get(secret, "expectation", null) == null
	]
	count(unscheduled) > 0
	msg := with_rule("rotation.evidence-unverified", sprintf("%s: the rotation expectation is unverified for %d secret(s) without an active Secrets Manager schedule", [region.region, count(unscheduled)]))
}

deny contains msg if {
	applies
	some region in input.regions
	some secret in region.secrets
	secret.enabled != true
	secret.expectation.method == "aws-schedule"
	msg := with_rule("rotation.secret-schedule-disabled", sprintf("%s: the required AWS rotation schedule is disabled for %s", [region.region, secret.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some secret in region.secrets
	secret.expectation.method == "retired-fixture"
	msg := with_rule("rotation.fixture-still-present", sprintf("%s: the test signing secret %s is still present after the fixture's lifecycle", [region.region, secret.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some secret in region.secrets
	secret.enabled != true
	secret.expectation.method == "external"
	msg := with_rule("rotation.evidence-unverified", sprintf("%s: external rotation evidence was not collected for %s", [region.region, secret.name]))
}

source_schedule_disabled(region, name) if {
	some source in region.secrets
	source.name == name
	source.expectation.method == "aws-schedule"
	source.enabled != true
}

deny contains msg if {
	applies
	some region in input.regions
	some secret in region.secrets
	secret.expectation.method == "derived"
	not source_schedule_disabled(region, secret.expectation.source_name)
	msg := with_rule("rotation.evidence-unverified", sprintf("%s: refresh of %s from its source credential was not verified", [region.region, secret.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("rotation.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("rotation.evidence-unverified", "no regions were available for credential rotation inventory")
}
