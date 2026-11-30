# long-term-key-use. Input: one target collected by checks/long-term-key-use/collect.
package checks.long_term_key_use

import rego.v1

applies if input.check == "long-term-key-use"

# See check.yaml for each denial and its fix.
with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

# Defaults so that a missing or partial collection block still produces a denial
# (a rule whose message cannot be formatted would silently produce none).
lookup_errors := input.collection.lookup_errors if is_number(input.collection.lookup_errors) else := 0

covers_date := input.covers_date if is_string(input.covers_date) else := "(unknown day)"

deny contains msg if {
	applies
	not input.collection.complete == true
	msg := with_rule("credential-use.log-not-searched", sprintf(
		"%s: the audit log was not fully searched (%d lookup error(s)), so nothing can be concluded",
		[input.target, lookup_errors],
	))
}

# The source says the key was used on the day, but nothing in the audit log
# accounts for it. It may only have been used for calls that event history does not
# record (data-plane calls), so use cannot be ruled in or out.
deny contains msg if {
	applies
	some key in input.keys
	key.cross_checked == true
	key.last_used_in_window == true
	key.events_found == 0
	msg := with_rule("credential-use.log-shows-no-events", sprintf(
		"%s: %s key ...%s was used on %s (UTC) per the account, but the audit log shows no events for it (it may have been used only for calls the audit log does not record)",
		[input.target, key.principal, key.key_suffix, covers_date],
	))
}

# Used somewhere that was not searched.
deny contains msg if {
	applies
	some key in input.keys
	key.cross_checked == true
	key.last_used_in_window == true
	key.last_used_region_checked == false
	msg := with_rule("credential-use.region-not-searched", sprintf(
		"%s: %s key ...%s was last used in region %s, which was not searched",
		[input.target, key.principal, key.key_suffix, key.last_used_region],
	))
}

# One denial per principal, with how many events were seen (a lower bound when the
# collector stopped early).
deny contains msg if {
	applies
	some principal in {e.principal | some e in input.events; e.credential_type == "long-term"}
	seen := sum([k.events_found | some k in input.keys; k.principal == principal])
	more := count([k | some k in input.keys; k.principal == principal; k.events_truncated == true]) > 0
	msg := with_rule("credential-use.long-term-authentication", sprintf(
		"%s: %s authenticated with a long-term credential on %s (UTC) (%s%d event(s))",
		[input.target, principal, covers_date, at_least(more), seen],
	))
}

at_least(true) := "at least " 

at_least(false) := ""
