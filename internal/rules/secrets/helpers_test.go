package secrets

import (
	"fmt"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "forty character token keeps four characters", value: "ghp_" + strings.Repeat("q", 36), want: "ghp_****... (40 chars)"},
		{name: "twelve characters keep three", value: "abcdefghijkl", want: "abc****... (12 chars)"},
		{name: "eight characters keep two", value: "abcdefgh", want: "ab****... (8 chars)"},
		{name: "three characters keep none", value: "abc", want: "****... (3 chars)"},
		{name: "empty value", value: "", want: "****... (0 chars)"},
		{name: "length counts code points", value: "пароль-секрет-1234", want: "паро****... (18 chars)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Redact(tt.value); got != tt.want {
				t.Errorf("Redact(%q) = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}

func TestRedactNeverRevealsMoreThanAQuarter(t *testing.T) {
	t.Parallel()

	for n := 1; n <= 80; n++ {
		value := gen(alnum, n, uint32(n))
		got := Redact(value)
		if n > 4 && strings.Contains(got, value) {
			t.Errorf("Redact leaks the whole value for length %d: %q", n, got)
		}
		visible := strings.Index(got, "****")
		if visible > 4 || visible > n/4 {
			t.Errorf("length %d reveals %d characters: %q", n, visible, got)
		}
		if !strings.HasSuffix(got, fmt.Sprintf("(%d chars)", n)) {
			t.Errorf("length %d missing from %q", n, got)
		}
	}
}

func TestIsPlaceholder(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		// documentation words
		{name: "example word", value: "my-example-token-1", want: true},
		{name: "changeme", value: "ChangeMe123", want: true},
		{name: "dummy", value: "dummy_secret_value", want: true},
		{name: "placeholder", value: "placeholder-value", want: true},
		{name: "your underscore", value: "your_api_key_here", want: true},
		{name: "xxx", value: "abcXXXdef9", want: true},
		{name: "redacted", value: "REDACTED", want: true},
		{name: "sample", value: "sample-token", want: true},
		{name: "wrapped in angle brackets", value: "<api-key>", want: true},
		// repeated characters
		{name: "run of four identical characters", value: "ab0000cdefgh", want: true},
		{name: "low unique character ratio", value: "abababababababababab", want: true},
		{name: "run of three is fine", value: "a1b2c3ddd4e5f6", want: false},
		// variable references
		{name: "braced shell variable", value: "${API_KEY}", want: true},
		{name: "plain shell variable", value: "$API_KEY", want: true},
		{name: "command substitution", value: "$(cat /run/secret)", want: true},
		{name: "windows variable", value: "%API_KEY%", want: true},
		{name: "template expression", value: "{{ .Values.key }}", want: true},
		{name: "node env", value: "process.env.API_KEY", want: true},
		{name: "go getenv", value: "os.Getenv(\"API_KEY\")", want: true},
		{name: "python environ", value: "os.environ['API_KEY']", want: true},
		{name: "dollar followed by digit is not a variable", value: "$2a$10$N9qo8uLOickgx2ZMRZoMye", want: false},
		// scalars
		{name: "boolean true", value: "TRUE", want: true},
		{name: "boolean false", value: "false", want: true},
		{name: "pure number", value: "1234567890123456", want: true},
		{name: "decimal number", value: "3.14159265358979", want: true},
		{name: "aws documented example", value: "AKIA" + "IOSFODNN7EXAMPLE", want: true},
		{name: "empty", value: "  ", want: true},
		// real-looking values
		{name: "random base64", value: b64Value, want: false},
		{name: "random hex", value: hexValue, want: false},
		{name: "github token shape", value: ghToken, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsPlaceholder(tt.value); got != tt.want {
				t.Errorf("IsPlaceholder(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestIsSensitiveName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		key  string
		want bool
	}{
		{name: "secret", key: "client_secret", want: true},
		{name: "token", key: "GITHUB_TOKEN", want: true},
		{name: "api key underscore", key: "api_key", want: true},
		{name: "api key dash", key: "x-api-key", want: true},
		{name: "api key camel", key: "apiKey", want: true},
		{name: "password", key: "DB_PASSWORD", want: true},
		{name: "passwd", key: "passwd", want: true},
		{name: "private key", key: "private_key", want: true},
		{name: "credential", key: "credentials_file", want: true},
		{name: "auth", key: "oauth_value", want: true},
		{name: "ordinary name", key: "database_host", want: false},
		{name: "empty", key: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsSensitiveName(tt.key); got != tt.want {
				t.Errorf("IsSensitiveName(%q) = %v, want %v", tt.key, got, tt.want)
			}
		})
	}
}

func TestIsHighEntropySecret(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		// boundary: 16 characters, 8 distinct hex characters twice each -> H = 3.0 exactly
		{name: "hex at the entropy boundary", value: "a1b2c3d4a1b2c3d4", want: true},
		{name: "hex just below the boundary", value: "a1b2c3d4a1b2c3a1", want: false},
		// boundary: 4 pairs and 8 singles over 16 characters -> H = 3.5 exactly
		{name: "general charset at the entropy boundary", value: "aabbccdd1fghijkl", want: true},
		{name: "general charset just below the boundary", value: "aabbccdd11ghijkl", want: false},
		{name: "length 16 passes", value: "Zx9Qm2Lp7Rt4Wv8N", want: true},
		{name: "length 15 is too short", value: "Zx9Qm2Lp7Rt4Wv8", want: false},
		{name: "letters only", value: "ZxQmLpRtWvNbKjHgFd", want: false},
		{name: "digits only", value: "7294816350472918", want: false},
		{name: "long random base64", value: b64Value, want: true},
		{name: "long random hex", value: hexValue, want: true},
		{name: "empty", value: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := isHighEntropySecret(tt.value); got != tt.want {
				t.Errorf("isHighEntropySecret(%q) = %v (H=%.3f), want %v", tt.value, got, shannon(tt.value), tt.want)
			}
		})
	}
}

func TestShannon(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  float64
	}{
		{name: "empty", value: "", want: 0},
		{name: "single repeated character", value: "aaaa", want: 0},
		{name: "two equally likely characters", value: "abab", want: 1},
		{name: "sixteen distinct characters", value: "abcdefghijklmnop", want: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := shannon(tt.value); got < tt.want-1e-9 || got > tt.want+1e-9 {
				t.Errorf("shannon(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestLooksLikeNonSecret(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "uuid", value: "123e4567-e89b-12d3-a456-426614174000", want: true},
		{name: "https url", value: "https://example.org/x", want: true},
		{name: "http url upper case", value: "HTTP://host/x", want: true},
		{name: "absolute path", value: "/etc/ssl/key.pem", want: true},
		{name: "relative path", value: "./certs/key.pem", want: true},
		{name: "parent path", value: "../certs/key.pem", want: true},
		{name: "home path", value: "~/keys/id", want: true},
		{name: "call expression", value: "getSecret(name)", want: true},
		{name: "plain token", value: b64Value, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := looksLikeNonSecret(tt.value); got != tt.want {
				t.Errorf("looksLikeNonSecret(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestFingerprintFormat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		a, b         [3]string
		wantSameHash bool
	}{
		{name: "identical inputs", a: [3]string{"R", "p", "m"}, b: [3]string{"R", "p", "m"}, wantSameHash: true},
		{name: "different rule", a: [3]string{"R1", "p", "m"}, b: [3]string{"R2", "p", "m"}},
		{name: "different path", a: [3]string{"R", "p1", "m"}, b: [3]string{"R", "p2", "m"}},
		{name: "different match", a: [3]string{"R", "p", "m1"}, b: [3]string{"R", "p", "m2"}},
		{name: "separator prevents field shifting", a: [3]string{"R|p", "", "m"}, b: [3]string{"R", "p|", "m"}, wantSameHash: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := Fingerprint(tt.a[0], tt.a[1], tt.a[2])
			b := Fingerprint(tt.b[0], tt.b[1], tt.b[2])
			if !fingerprintRE.MatchString(a) {
				t.Errorf("fingerprint %q is not 32 hex digits", a)
			}
			if (a == b) != tt.wantSameHash {
				t.Errorf("equal = %v, want %v", a == b, tt.wantSameHash)
			}
		})
	}
}
