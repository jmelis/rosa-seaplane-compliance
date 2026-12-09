check:        "cluster-direct-writes"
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
				namespace_delete_id:   string
				namespace_finalize_id: string
				writes:                int & >=1
			}]
			zoa_role_lifecycles?: [...{
				execution_id:   string
				grant_audit_id: string
				write_audit_ids: [...string]
			}]
			zoa?: {
				source: null | {
					account: string
					table:   string
				}
				problem: null | string
				writes: [...{
					audit_id:          string
					received_at:       string
					actor:             string
					impersonated_user: string
					pod_name:          string
					verb:              string
					api_group:         string
					resource:          string
					subresource:       string
					namespace:         string
					name:              string
					execution_id:      null | string
					problem:           null | string
					execution: null | {
						action:            string
						mode:              "sync" | "async"
						status:            string
						dispatched_at:     string
						completed_at:      string
						approver_recorded: bool
						revision?:         null | string
					}
				}]
			}
			totals: {
				writes:                    int & >=0
				sensitive_writes:          int & >=0
				interactive_writes:        int & >=0
				iam_writes:                int & >=0
				service_writes:            int & >=0
				system_writes:             int & >=0
				kubernetes_writes?:        int & >=0
				unattributed_writes:       int & >=0
				anonymous_writes:          int & >=0
				impersonated_writes:       int & >=0
				unresolved_writes:         int & >=0
				approved_writes?:          int & >=0
				zoa_identity_writes?:      int & >=0
				namespace_cleanup_writes?: int & >=0
			}
		}
	}]
}]
