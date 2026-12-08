package checks.cluster_direct_writes

import rego.v1

applies if input.check == "cluster-direct-writes"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("cluster-writes.evidence-incomplete", "no regional cluster inventory was collected")
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some problem in cluster.problems
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: %s", [region.region, cluster.name, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	is_object(cluster.audit)
	count(cluster.audit.positive_hours) != 24
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: positive audit evidence covers %d of 24 UTC hours", [region.region, cluster.name, count(cluster.audit.positive_hours)]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.audit.invalid_records > 0
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: %d audit stream record(s) could not be recognized", [region.region, cluster.name, cluster.audit.invalid_records]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.audit.totals.unresolved_writes > 0
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: %d write candidate(s) lack a recorded outcome or request classification", [region.region, cluster.name, cluster.audit.totals.unresolved_writes]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	review := cluster.audit.totals.writes - cluster.audit.totals.anonymous_writes - object.get(cluster.audit.totals, "approved_writes", 0)
	review > 0
	msg := with_rule("cluster-writes.approval-unverified", sprintf("%s/%s: %d write or interactive operation(s) require approval review, including %d with an unattributed actor", [region.region, cluster.name, review, cluster.audit.totals.unattributed_writes]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.audit.totals.anonymous_writes > 0
	msg := with_rule("cluster-writes.anonymous", sprintf("%s/%s: %d anonymous mutating or interactive operation(s) succeeded", [region.region, cluster.name, cluster.audit.totals.anonymous_writes]))
}
