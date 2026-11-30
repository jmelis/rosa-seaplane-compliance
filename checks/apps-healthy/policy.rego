# apps-healthy. Input: one target collected by checks/apps-healthy/collect.
package checks.apps_healthy

import rego.v1

applies if input.check == "apps-healthy"

# See check.yaml for each denial and its fix.
with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

target := object.get(input, "target", "(unknown cluster)")

collection := object.get(input, "collection", {})

applications := object.get(input, "applications", [])

window_minutes := object.get(collection, "window_minutes", 0)

complete if collection.complete == true

# A cluster that reports no applications cannot be called healthy.
trustworthy if {
	complete
	count(applications) > 0
}

problem_text := concat("; ", collection.problems) if {
	count(object.get(collection, "problems", [])) > 0
} else := "the cluster reported no applications" if {
	complete
	count(applications) == 0
} else := "no reason recorded"

deny contains msg if {
	applies
	not trustworthy
	msg := with_rule("health.collection-incomplete", sprintf("%s: the state of the deployed applications could not be read reliably (%s), so nothing can be concluded", [target, problem_text]))
}

deny contains msg if {
	applies
	trustworthy
	some a in applications
	a.unhealthy_for_window == true
	msg := with_rule("health.application-unhealthy", sprintf("%s: application %s was unhealthy for the whole %d-minute window (sync: %s, health: %s)", [target, a.name, window_minutes, a.sync_state, a.health_state]))
}

deny contains msg if {
	applies
	trustworthy
	some a in applications
	a.stuck_progressing_for_window == true
	msg := with_rule("health.application-stuck", sprintf("%s: application %s kept progressing without ever settling for the whole %d-minute window", [target, a.name, window_minutes]))
}
