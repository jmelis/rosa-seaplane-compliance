package checks.rate_limit_enforcement

import rego.v1

applies if input.check == "rate-limit-enforcement"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some region in input.regions
	some rule in region.rules
	rule.health in {"missing", "err", "error"}
	msg := with_rule("rate-limit.rule-unhealthy", sprintf("%s: alert rule %s is %s", [region.region, rule.name, rule.health]))
}

fail_open(region) if region.observed_firing == true

fail_open(region) if {
	is_number(region.fail_open_seconds)
	region.fail_open_seconds >= 300
}

deny contains msg if {
	applies
	some region in input.regions
	fail_open(region)
	msg := with_rule("rate-limit.fail-open", sprintf("%s: fail-open alert or a sustained fail-open ratio was observed", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("rate-limit.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

sufficient_window(region) if {
	count(region.rules) == 3
	every rule in region.rules {
		rule.health in {"ok", "missing", "err", "error"}
	}
	is_number(region.expected_pods)
	region.expected_pods > 0
	region.missing_pods == 0
	is_number(region.requests)
	region.requests >= 1
	region.coverage_minutes == 1440
	is_boolean(region.observed_firing)
}

deny contains msg if {
	applies
	some region in input.regions
	not sufficient_window(region)
	msg := with_rule("rate-limit.evidence-unverified", sprintf("%s: incomplete day with %v requests observed by the limiter, %v expected pods missing limiter samples, and %v of 1440 ratio samples", [region.region, region.requests, region.missing_pods, region.coverage_minutes]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("rate-limit.evidence-unverified", "no regional rate-limit evidence was collected")
}
