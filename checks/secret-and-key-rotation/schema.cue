check:        "secret-and-key-rotation"
target:       string
collected_at: string
rotation_register?: null | {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}
regions: [...{
	region:         string
	keys_listed:    null | (int & >=0)
	secrets_listed: null | (int & >=0)
	keys: [...{
		id:            string
		enabled:       bool
		next_rotation: null | string
	}]
	secrets: [...{
		name:          string
		enabled:       null | bool
		next_rotation: null | string
		expectation?: {
			id:     string
			method: "aws-schedule" | "external" | "configuration" | "retired-fixture"
		}
	}]
	problems: [...string]
}]
