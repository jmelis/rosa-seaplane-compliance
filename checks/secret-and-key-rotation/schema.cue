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
			method: "aws-schedule" | "derived" | "external" | "configuration" | "retired-fixture"
			if method == "derived" {
				source_name: null | string
			}
		}
	}]
	problems: [...string]
}]
