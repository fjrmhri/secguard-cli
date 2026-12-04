package version

import "testing"

func TestDefaultsAreNonEmpty(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
	}{
		{name: "version", value: Version},
		{name: "commit", value: Commit},
		{name: "date", value: Date},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.value == "" {
				t.Errorf("%s default is empty", tt.name)
			}
		})
	}
}
