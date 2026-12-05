package secrets_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/engine"
	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/secrets"
)

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// randomToken returns n deterministic pseudo-random characters; fixtures are
// built at runtime so no token-shaped literal is committed.
func randomToken(n int, seed uint32) string {
	var b strings.Builder
	x := seed*2654435761 + 12345
	for range n {
		x = x*1664525 + 1013904223
		b.WriteByte(alnum[int(x>>16)%len(alnum)])
	}
	return b.String()
}

func scanTree(t *testing.T, files map[string]string) rules.ScanReport {
	t.Helper()

	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	reg := rules.NewRegistry()
	if err := reg.RegisterFile(secrets.NewAnalyzer()); err != nil {
		t.Fatal(err)
	}
	report, err := engine.New(reg, engine.Info{ToolName: "secguard", ToolVersion: "test"}).Run(context.Background(), rules.ScanOptions{
		Root:         root,
		MinSeverity:  rules.SeverityLow,
		MaxFileSize:  1 << 20,
		Workers:      2,
		UseGitignore: true,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	return report
}

// TestFalsePositiveCorpus feeds the files that commonly trip secret scanners
// through the full engine; none may produce a finding.
func TestFalsePositiveCorpus(t *testing.T) {
	t.Parallel()

	hash := randomToken(86, 100)
	token := randomToken(40, 101)

	corpus := map[string]string{
		// lockfiles: skipped by name even though they hold long random values
		"package-lock.json": `{"packages": {"node_modules/x": {"integrity": "sha512-` + hash + `==", "token": "` + token + `"}}}` + "\n",
		"yarn.lock":         "x@^1.0.0:\n  integrity sha512-" + hash + "\n  auth_token " + token + "\n",
		"go.sum":            "example.org/x v1.0.0 h1:" + hash + "=\n",
		"poetry.lock":       "[[package]]\napi_key = \"" + token + "\"\n",
		// minified bundles
		"static/app.min.js":   `var a={apiKey:"` + token + `",secret:"` + hash + `"};` + "\n",
		"static/site.min.css": "/* token=" + token + " */\n",
		// documentation and templates full of placeholders
		"README.md": strings.Join([]string{
			"# Setup",
			"export AWS_ACCESS_KEY_ID=AKIA" + "IOSFODNN7EXAMPLE",
			"export AWS_SECRET_ACCESS_KEY=<your-secret-access-key>",
			"export GITHUB_TOKEN=${GITHUB_TOKEN}",
			"psql postgres://user:<password>@localhost:5432/db",
			"DATABASE_URL=postgres://app:changeme@db:5432/app",
			"STRIPE_SECRET=your_stripe_secret_here",
			"",
		}, "\n"),
		".env.example": strings.Join([]string{
			"API_KEY=your_api_key_here",
			"SECRET_KEY=changeme",
			"DB_PASSWORD=",
			"AUTH_TOKEN=xxxxxxxxxxxxxxxxxxxxxxxx",
			"CLIENT_SECRET=<client-secret>",
			"PRIVATE_KEY_PATH=/run/secrets/private_key_2024",
			"",
		}, "\n"),
		// code that reads secrets from the environment
		"main.go": strings.Join([]string{
			"package main",
			`var apiKey = os.Getenv("API_KEY")`,
			`var token = process.env.GITHUB_TOKEN_VALUE_1`,
			`secretName := "my-super-secret-name"`,
			"",
		}, "\n"),
		"deploy.yml": strings.Join([]string{
			"env:",
			"  PASSWORD: {{ .Values.dbPassword }}",
			"  TOKEN: ${{ secrets.DEPLOY_TOKEN }}",
			"  AUTH_ID: 123e4567-e89b-12d3-a456-426614174000",
			"  AUTH_URL: https://login.corp.io/oauth2/v1/authorize?client=abc123def456",
			"  CERT_FILE: ./certs/server-key-2024.pem",
			"",
		}, "\n"),
		// public cryptographic material
		"certs/server.pem": "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIE\n-----END CERTIFICATE-----\n",
		"certs/public.pem": "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEF\n-----END PUBLIC KEY-----\n",
	}

	report := scanTree(t, corpus)
	if len(report.Findings) != 0 {
		t.Errorf("false-positive corpus produced %d findings: %+v", len(report.Findings), report.Findings)
	}
	if len(report.Diagnostics) != 0 {
		t.Errorf("unexpected diagnostics: %+v", report.Diagnostics)
	}
}

func TestInlineSuppressionThroughEngine(t *testing.T) {
	t.Parallel()

	value := randomToken(32, 200)
	ghToken := "gh" + "p_" + randomToken(36, 201)

	tests := []struct {
		name    string
		content string
		want    []int // finding lines
	}{
		{name: "no directive reports the secret", content: "api_key = " + value + "\n", want: []int{1}},
		{name: "inline directive suppresses all rules", content: "api_key = " + value + " # secguard:ignore\n", want: nil},
		{name: "inline directive naming the rule suppresses it", content: "api_key = " + value + " # secguard:ignore SG-SEC-004\n", want: nil},
		{name: "inline directive naming another rule does not", content: "api_key = " + value + " # secguard:ignore SG-SEC-001\n", want: []int{1}},
		{name: "next-line directive covers the following line only", content: "# secguard:ignore SG-SEC-002\nt = " + ghToken + "\nu = " + ghToken + "\n", want: []int{3}},
		{name: "justification text after the marker still suppresses", content: "t = " + ghToken + " // secguard:ignore test fixture\n", want: nil},
		{name: "crlf file with a next-line directive", content: "# secguard:ignore\r\nt = " + ghToken + "\r\nu = " + ghToken + "\r\n", want: []int{3}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			report := scanTree(t, map[string]string{"app.conf": tt.content})
			var got []int
			for _, f := range report.Findings {
				got = append(got, f.Location.StartLine)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("finding lines = %v, want %v", got, tt.want)
			}
		})
	}
}
