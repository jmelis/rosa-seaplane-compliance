check:        "cluster-audit-security-events"
target:       string
collected_at: string
covers_date:  string
approval_register?: null | {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}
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
			namespace_cleanup?: [...{
				namespace:             string
				audit_id:              string
				namespace_delete_id:   string
				namespace_finalize_id: string
			}]
			binding_changes?: [...{
				audit_id:          string
				time:              string
				actor:             string
				impersonated_user: string
				verb:              string
				resource:          string
				namespace:         string
				name:              string
				role_ref: null | {
					apiGroup: string
					kind:     string
					name:     string
				}
				subjects: null | [...{
					apiGroup:  string
					kind:      string
					name:      string
					namespace: string
				}]
				approved_by: null | string
			}]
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
