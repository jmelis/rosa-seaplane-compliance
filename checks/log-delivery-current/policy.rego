package checks.log_delivery_current

import rego.v1

applies if input.check == "log-delivery-current"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

stopped(source) if {
	is_number(source.requests)
	source.requests > 0
	source.events == 0
}

reconciled(source) if {
	is_number(source.requests)
	source.requests > 0
	source.events == source.requests
	is_number(source.ingested)
	source.ingested > 0
}

deny contains msg if {
	applies
	some region in input.regions
	some source in region.sources
	stopped(source)
	msg := with_rule("log-delivery.no-records", sprintf("%s %s: API Gateway counted %d requests and the scoped log query found zero records", [region.region, source.api, source.requests]))
}

deny contains msg if {
	applies
	some region in input.regions
	some source in region.sources
	some problem in source.problems
	msg := with_rule("log-delivery.evidence-unverified", sprintf("%s %s: %s", [region.region, source.api, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some source in region.sources
	not stopped(source)
	not reconciled(source)
	msg := with_rule("log-delivery.evidence-unverified", sprintf("%s %s: requests %v, logged events %v, and ingested events %v", [region.region, source.api, source.requests, source.events, source.ingested]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("log-delivery.evidence-unverified", "no regional access-log delivery evidence was collected")
}
