check:        "cluster-audit-security-events"
target:       string
collected_at: string
covers_date:  string
window: {
	start: string
	end:   string
}
regions: [...{
	region: string
	problems: [...string]
	clusters: [...{
		name: string
		problems: [...string]
		audit: null | {
			positive_hours: [...{
				start:  string
				events: int & >=1
			}]
			missing_hours: [...string]
			invalid_records: int & >=0
			totals: {
				admission_annotations:      int & >=0
				pod_host_access:            int & >=0
				rbac_binding_changes:       int & >=0
				network_policy_deletions:   int & >=0
				external_service_writes:    int & >=0
				pod_context_missing:        int & >=0
				service_context_missing:    int & >=0
				legacy_tokens_used:         int & >=0
				invalidated_token_attempts: int & >=0
				anonymous_nonhealth:        int & >=0
			}
		}
	}]
}]
