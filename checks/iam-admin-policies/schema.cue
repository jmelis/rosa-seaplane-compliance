check:        "iam-admin-policies"
target:       string
collected_at: string
problems: [...string]
principals: [...{
	type:                 "user" | "group" | "role"
	name:                 string
	permissions_boundary: bool
	explicit_deny:        bool
	problems: [...string]
	grants: [...{
		name:        string
		type:        "inline" | "managed"
		conditional: bool
	}]
}]
