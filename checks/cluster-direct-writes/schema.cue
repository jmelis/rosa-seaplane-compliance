check:        "cluster-direct-writes"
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
				writes:              int & >=0
				sensitive_writes:    int & >=0
				interactive_writes:  int & >=0
				iam_writes:          int & >=0
				service_writes:      int & >=0
				system_writes:       int & >=0
				unattributed_writes: int & >=0
				anonymous_writes:    int & >=0
				impersonated_writes: int & >=0
				unresolved_writes:   int & >=0
			}
		}
	}]
}]
