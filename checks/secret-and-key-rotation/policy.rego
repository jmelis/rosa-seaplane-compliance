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
	unscheduled := [secret | some secret in region.secrets; secret.enabled != true]
	count(unscheduled) > 0
	msg := with_rule("rotation.evidence-unverified", sprintf("%s: the rotation expectation is unverified for %d secret(s) without an active Secrets Manager schedule", [region.region, count(unscheduled)]))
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
