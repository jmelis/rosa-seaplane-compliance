check:        "audit-log-protection"
target:       string
collected_at: string
regions: [...{
	region:             string
	inventory_complete: bool
	problems: [...string]
	trails: [...{
		name:                  string
		organization:          bool
		logging:               null | bool
		file_validation:       null | bool
		customer_key:          null | bool
		cloudwatch_configured: null | bool
		cloudwatch: null | {
			customer_key:   bool
			retention_days: null | (int & >0)
		}
		bucket: null | {
			blocks_public: null | bool
			policy_public: null | bool
			public_acl:    null | bool
		}
	}]
}]
