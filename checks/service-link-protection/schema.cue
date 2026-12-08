check:        "service-link-protection"
target:       string
collected_at: string
register: null | {
	repository:        string
	path:              string
	branch:            string
	revision:          string
	blob:              string
	pull_request:      int & >0
	reviewed_revision: string
	merged_revision:   string
	approver:          string
	approval_source:   "github-review" | "prow"
}
expired_ids: [...string]
problems: [...string]
regions: [...{
	region: string
	problems: [...string]
	paths: [...{
		id: string
		expected: {transport: string, authentication: string}
		routed:         null | bool
		transport:      null | "tls" | "mtls"
		authentication: null | "aws-iam" | "other"
	}]
}]
