package rules_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/engine"
	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/compose"
	"github.com/fjrmhri/secguard-cli/internal/rules/dockerfile"
	"github.com/fjrmhri/secguard-cli/internal/rules/filehygiene"
	"github.com/fjrmhri/secguard-cli/internal/rules/nginx"
	"github.com/fjrmhri/secguard-cli/internal/rules/secrets"
	"github.com/fjrmhri/secguard-cli/internal/rules/sshd"
)

func registerAll(t *testing.T) *rules.Registry {
	t.Helper()
	reg := rules.NewRegistry()
	for _, a := range []rules.RuleAnalyzer{secrets.NewAnalyzer(), dockerfile.NewAnalyzer(), compose.NewAnalyzer(), sshd.NewAnalyzer(), nginx.NewAnalyzer()} {
		if err := reg.RegisterFile(a); err != nil {
			t.Fatalf("RegisterFile: %v", err)
		}
	}
	if err := reg.RegisterRepository(filehygiene.NewAnalyzer()); err != nil {
		t.Fatalf("RegisterRepository: %v", err)
	}
	return reg
}

// TestCatalogHasTwentyOneRules pins the rule IDs of PLAN.md section 6.
func TestCatalogHasTwentyOneRules(t *testing.T) {
	t.Parallel()

	var ids []string
	for _, m := range registerAll(t).Rules() {
		ids = append(ids, m.ID)
	}
	want := []string{
		"SG-CMP-001", "SG-CMP-002", "SG-CMP-003",
		"SG-DCK-001", "SG-DCK-002", "SG-DCK-003", "SG-DCK-004", "SG-DCK-005",
		"SG-FIL-001", "SG-FIL-002",
		"SG-NGX-001", "SG-NGX-002", "SG-NGX-003",
		"SG-SEC-001", "SG-SEC-002", "SG-SEC-003", "SG-SEC-004", "SG-SEC-005",
		"SG-SSH-001", "SG-SSH-002", "SG-SSH-003",
	}
	if !reflect.DeepEqual(ids, want) {
		t.Errorf("rule ids = %v, want %v", ids, want)
	}
}

// TestConfigRulesThroughTheEngine runs every Phase 4 analyzer through the real
// engine: dispatch by file name, CRLF input, inline suppression and sorting.
func TestConfigRulesThroughTheEngine(t *testing.T) {
	t.Parallel()

	apiToken := randomToken(32, 7)
	dockerfileText := "FROM alpine\nRUN curl -fsSL https://example.org/i.sh | sh\n"
	files := map[string]string{
		"Dockerfile":                   dockerfileText,
		"docker/Dockerfile.suppressed": "# secguard:ignore SG-DCK-001,SG-DCK-003\nFROM alpine\n",
		// The directive sits above a multi-line RUN; the finding starts on its first line.
		"build/Dockerfile.multiline": "FROM alpine:3.21\nUSER 1\n# secguard:ignore SG-DCK-005\nRUN curl -fsSL https://example.org/i.sh \\\n  | sh\n",
		"app/Dockerfile.secret":      "FROM alpine:3.21\nUSER 1\nENV API_TOKEN=" + apiToken + "\n",
		// Inline directives on sshd and nginx lines.
		"etc/ssh/sshd_config.d/10-inline.conf": "PermitEmptyPasswords yes # secguard:ignore SG-SSH-003\n",
		"etc/nginx/conf.d/inline.conf":         "autoindex on; # secguard:ignore SG-NGX-002\n",
		"docker-compose.yml":                   "services:\r\n  db:\r\n    privileged: true # secguard:ignore SG-CMP-001\r\n    ports:\r\n      - \"5432:5432\"\r\n",
		"etc/ssh/sshd_config":                  "PermitRootLogin yes\r\nPasswordAuthentication no\r\n",
		"etc/ssh/ssh_config":                   "PermitRootLogin yes\n",
		"etc/nginx/conf.d/app.conf":            "server {\n  autoindex on;\n}\n",
		"notes/dockerfile-notes.md":            "FROM alpine\n",
	}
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

	report, err := engine.New(registerAll(t), engine.Info{ToolName: "secguard", ToolVersion: "test"}).Run(context.Background(), rules.ScanOptions{
		Root: root, MinSeverity: rules.SeverityLow, MaxFileSize: 1 << 20, Workers: 2, UseGitignore: true,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}

	var got []string
	for _, f := range report.Findings {
		got = append(got, f.RuleID+" "+f.Location.Path+":"+strconv.Itoa(f.Location.StartLine))
	}
	want := []string{
		// One ENV secret is reported by both the Dockerfile rule and the generic
		// secret rule; the two views are intentionally independent.
		"SG-DCK-002 app/Dockerfile.secret:3",
		"SG-SEC-004 app/Dockerfile.secret:3",
		"SG-DCK-001 Dockerfile:1",
		"SG-DCK-003 Dockerfile:1",
		"SG-DCK-005 Dockerfile:2",
		"SG-CMP-003 docker-compose.yml:5",
		"SG-NGX-002 etc/nginx/conf.d/app.conf:2",
		"SG-SSH-001 etc/ssh/sshd_config:1",
	}
	// The report is sorted by path, so compare as sets of lines with an order check on paths.
	if len(got) != len(want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	for _, w := range want {
		if !contains(got, w) {
			t.Errorf("missing finding %q in %v", w, got)
		}
	}
	for i := 1; i < len(report.Findings); i++ {
		a, b := report.Findings[i-1].Location, report.Findings[i].Location
		if a.Path > b.Path || (a.Path == b.Path && a.StartLine > b.StartLine) {
			t.Errorf("findings are not sorted: %v", got)
		}
	}
	for _, d := range report.Diagnostics {
		t.Errorf("unexpected diagnostic: %+v", d)
	}
}

// TestMalformedConfigBecomesDiagnostic checks graceful degradation (PLAN 4.7):
// a parse failure is a warning and the rest of the scan continues.
func TestMalformedConfigBecomesDiagnostic(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for rel, content := range map[string]string{
		"docker-compose.yml": "services:\n  web: [unclosed\n",
		"nginx.conf":         "server {\n  autoindex on;\n",
		"sshd_config":        "PermitRootLogin\nPermitEmptyPasswords yes\n",
		"Dockerfile":         "FROM ${UNDECLARED}\nUSER 1\n",
	} {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report, err := engine.New(registerAll(t), engine.Info{}).Run(context.Background(), rules.ScanOptions{
		Root: root, MinSeverity: rules.SeverityLow, MaxFileSize: 1 << 20, Workers: 2, UseGitignore: true,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}

	paths := map[string]string{}
	for _, d := range report.Diagnostics {
		if d.Level != "warning" {
			t.Errorf("diagnostic level = %q, want warning: %+v", d.Level, d)
		}
		paths[d.Path] = d.Message
	}
	for _, p := range []string{"docker-compose.yml", "nginx.conf", "sshd_config", "Dockerfile"} {
		if !strings.Contains(paths[p], "analysis failed") {
			t.Errorf("no diagnostic for %s: %v", p, paths)
		}
	}
	// Findings from the parseable part of the same files survive the diagnostics.
	var ids []string
	for _, f := range report.Findings {
		ids = append(ids, f.RuleID)
	}
	for _, id := range []string{"SG-NGX-002", "SG-SSH-003"} {
		if !contains(ids, id) {
			t.Errorf("finding %s was lost; got %v", id, ids)
		}
	}
}

func contains(items []string, s string) bool { return slices.Contains(items, s) }

// randomToken returns n deterministic pseudo-random alphanumeric characters,
// built at runtime so no token-shaped literal is committed.
func randomToken(n int, seed uint32) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	x := seed*2654435761 + 12345
	for range n {
		x = x*1664525 + 1013904223
		b.WriteByte(alphabet[int(x>>16)%len(alphabet)])
	}
	return b.String()
}
