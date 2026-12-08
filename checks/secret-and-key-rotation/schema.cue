check:        "secret-and-key-rotation"
target:       string
collected_at: string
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
	}]
	problems: [...string]
}]
