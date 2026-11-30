# no-long-term-keys. Input: one target collected by checks/no-long-term-keys/collect.
package checks.no_long_term_keys

import rego.v1

applies if input.check == "no-long-term-keys"

# See check.yaml for each denial and its fix.
with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

# Zero principals is valid; an unread or partly read inventory is not.
deny contains msg if {
	applies
	not input.collection.complete == true
	msg := with_rule("credentials.inventory-incomplete", sprintf("%s: the credential inventory was incomplete, so nothing can be concluded", [input.target]))
}

# One denial per principal and credential type, with how many are active (identical
# messages would collapse in a set, hiding a second key).
deny contains msg if {
	applies
	some principal in input.principals
	some credential in principal.credentials
	credential.long_term == true
	credential.active == true
	n := count([c |
		some c in principal.credentials
		c.long_term == true
		c.active == true
		c.credential_type == credential.credential_type
	])
	msg := with_rule("credentials.long-term-active", sprintf(
		"%s: %s %s holds %d active long-term credential(s) (%s)",
		[input.target, principal.principal_type, principal.name, n, credential.credential_type],
	))
}
