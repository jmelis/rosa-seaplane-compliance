# changes-deployed. Input: one target collected by checks/changes-deployed/collect.
package checks.changes_deployed

import rego.v1

applies if input.check == "changes-deployed"

# See check.yaml for each denial and its fix.
with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

target := object.get(input, "target", "(unknown pipeline)")

collection := object.get(input, "collection", {})

complete if collection.complete == true

problem_text := concat("; ", collection.problems) if {
	count(object.get(collection, "problems", [])) > 0
} else := "no reason recorded"

lag_ns := collection.allowed_lag_minutes * 60 * 1000000000

now_ns := time.parse_rfc3339_ns(collection.generated_at)

older_than_lag(ts) if now_ns - time.parse_rfc3339_ns(ts) > lag_ns

short(sha) := substring(sha, 0, 7)

deny contains msg if {
	applies
	not complete
	msg := with_rule("deployment.collection-incomplete", sprintf("%s: the deployment history could not be fully read (%s), so nothing can be concluded", [target, problem_text]))
}

# A merged change, other than the head (the head has its own rule below), that no
# successful run applied or contained, and that is old enough to have been deployed.
deny contains msg if {
	applies
	complete
	some c in input.merged_commits
	c.sha != input.head.sha
	not c.deployed
	older_than_lag(c.merged_at)
	msg := with_rule("deployment.change-not-deployed", sprintf("%s: change %s merged %s was not deployed by a successful run (latest attempt: %s)", [target, short(c.sha), c.merged_at, c.deployed_by_execution_status]))
}

# The environment is not running the head of the branch.
deny contains msg if {
	applies
	complete
	not input.head.deployed
	older_than_lag(input.head.committed_at)
	msg := with_rule("deployment.head-not-deployed", sprintf("%s: the environment is not running the head of %s (%s, committed %s); latest attempt: %s", [target, input.branch, short(input.head.sha), input.head.committed_at, input.head.deployed_by_execution_status]))
}

# The newest run failed and nothing later recovered it, or it is stuck.
deny contains msg if {
	applies
	complete
	e := input.latest_execution
	e != null
	e.status in {"failed", "stopped"}
	not e.recovered == true
	older_than_lag(e.started)
	msg := with_rule("deployment.latest-execution-failed", sprintf("%s: the latest deployment run started %s is %s and no later run recovered it", [target, e.started, e.status]))
}

deny contains msg if {
	applies
	complete
	e := input.latest_execution
	e != null
	e.status in {"in-progress", "unknown"}
	older_than_lag(e.started)
	msg := with_rule("deployment.latest-execution-stuck", sprintf("%s: the latest deployment run started %s is still %s after the allowed lag", [target, e.started, e.status]))
}

# The pipeline's applied record contradicts the run's status.
contradiction(e) if {
	e.status == "succeeded"
	e.applied == false
}

contradiction(e) if {
	e.status == "succeeded"
	e.applied == true
	e.applied_sha != e.commit
}

contradiction(e) if {
	e.status != "succeeded"
	e.applied == true
}

# Evidence without a window is judged whole rather than silently skipped.
started_on_the_day(_) if not input.window

started_on_the_day(e) if {
	t := time.parse_rfc3339_ns(e.started)
	t >= time.parse_rfc3339_ns(input.window.start)
	t < time.parse_rfc3339_ns(input.window.end)
}

deny contains msg if {
	applies
	complete
	some e in input.executions
	started_on_the_day(e)
	contradiction(e)
	msg := with_rule("deployment.record-contradicts-status", sprintf("%s: the run started %s is %s but its applied record says otherwise", [target, e.started, e.status]))
}
