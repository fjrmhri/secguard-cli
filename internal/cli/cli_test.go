package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var fixedTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// run executes the CLI with a fixed clock and version and returns the exit
// code and both output streams.
func run(t *testing.T, ctx context.Context, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = Run(ctx, args, Env{
		Stdout: &out, Stderr: &errOut,
		Clock:   func() time.Time { return fixedTime },
		Version: "0.1.0", Commit: "abc1234", Date: "2026-01-02T03:04:05Z",
	})
	return code, out.String(), errOut.String()
}

// tree writes files under a new temporary root and returns it.
func tree(t *testing.T, files map[string]string) string {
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
	return root
}

const (
	cleanDockerfile = "FROM alpine:3.21\nUSER 10001\n"
	// lowOnly triggers exactly one low-severity finding (SG-DCK-003).
	lowOnly = "FROM alpine\nUSER 10001\n"
)

func TestExitCodes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		files   map[string]string
		args    func(root string) []string
		want    int
		errWant string // substring of stderr; empty means stderr must be empty
	}{
		{name: "no findings exits 0", files: map[string]string{"Dockerfile": cleanDockerfile}, args: func(r string) []string { return []string{"scan", r} }, want: ExitOK},
		{name: "empty directory exits 0", files: map[string]string{"a.txt": "hello\n"}, args: func(r string) []string { return []string{"scan", r} }, want: ExitOK},
		{name: "findings exit 1", files: map[string]string{"Dockerfile": lowOnly}, args: func(r string) []string { return []string{"scan", r} }, want: ExitFindings},
		{name: "min-severity above every finding exits 0", files: map[string]string{"Dockerfile": lowOnly}, args: func(r string) []string { return []string{"scan", r, "--min-severity", "medium"} }, want: ExitOK},
		{name: "min-severity at the finding exits 1", files: map[string]string{"Dockerfile": lowOnly}, args: func(r string) []string { return []string{"scan", r, "--min-severity", "low"} }, want: ExitFindings},
		{name: "disabling the only rule exits 0", files: map[string]string{"Dockerfile": lowOnly}, args: func(r string) []string { return []string{"scan", r, "--disable-rule", "SG-DCK-003"} }, want: ExitOK},
		{name: "exclude hides the finding", files: map[string]string{"Dockerfile": lowOnly}, args: func(r string) []string { return []string{"scan", r, "--exclude", "Dockerfile"} }, want: ExitOK},
		{name: "unknown rule id exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", r, "--disable-rule", "SG-NOPE-999"} }, want: ExitError, errWant: "unknown rule id"},
		{name: "invalid min-severity exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", r, "--min-severity", "urgent"} }, want: ExitError, errWant: "--min-severity"},
		{name: "invalid max-file-size exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", r, "--max-file-size", "lots"} }, want: ExitError, errWant: "--max-file-size"},
		{name: "invalid format exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", r, "--format", "xml"} }, want: ExitError, errWant: "invalid --format"},
		{name: "zero workers exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", r, "--workers", "0"} }, want: ExitError, errWant: "workers"},
		{name: "unknown flag exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", r, "--bogus"} }, want: ExitError, errWant: "unknown flag"},
		{name: "too many arguments exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", r, r} }, want: ExitError, errWant: "accepts at most 1 arg"},
		{name: "unknown command exits 2", files: nil, args: func(string) []string { return []string{"audit"} }, want: ExitError, errWant: "unknown command"},
		{name: "missing scan root exits 2", files: nil, args: func(r string) []string { return []string{"scan", filepath.Join(r, "missing")} }, want: ExitError, errWant: "scan root"},
		{name: "file as scan root exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", filepath.Join(r, "a.txt")} }, want: ExitError, errWant: "not a directory"},
		{name: "unknown config field exits 2", files: map[string]string{".secguard.yml": "bogus: 1\n"}, args: func(r string) []string { return []string{"scan", r} }, want: ExitError, errWant: "bogus"},
		{name: "invalid config severity exits 2", files: map[string]string{".secguard.yml": "min_severity: urgent\n"}, args: func(r string) []string { return []string{"scan", r} }, want: ExitError, errWant: "min_severity"},
		{name: "missing explicit config exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string { return []string{"scan", r, "--config", filepath.Join(r, "nope.yml")} }, want: ExitError, errWant: "nope.yml"},
		{name: "unwritable output exits 2", files: map[string]string{"a.txt": "x"}, args: func(r string) []string {
			return []string{"scan", r, "--output", filepath.Join(r, "no", "such", "dir", "out.txt")}
		}, want: ExitError, errWant: "output file"},
		{name: "rules with an invalid format exits 2", files: nil, args: func(string) []string { return []string{"rules", "--format", "sarif"} }, want: ExitError, errWant: "invalid --format"},
		{name: "version takes no arguments", files: nil, args: func(string) []string { return []string{"version", "extra"} }, want: ExitError, errWant: "unknown command"},
		{name: "help exits 0", files: nil, args: func(string) []string { return []string{"--help"} }, want: ExitOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := tree(t, tt.files)
			code, _, stderr := run(t, context.Background(), tt.args(root)...)
			if code != tt.want {
				t.Fatalf("exit code = %d, want %d; stderr: %s", code, tt.want, stderr)
			}
			switch {
			case tt.errWant != "":
				if !strings.Contains(stderr, tt.errWant) {
					t.Errorf("stderr = %q, want it to contain %q", stderr, tt.errWant)
				}
			case code != ExitOK || tt.want == ExitFindings:
				// findings are reported in the output, not on stderr
			}
			if tt.want == ExitFindings && stderr != "" {
				t.Errorf("findings must not write to stderr, got %q", stderr)
			}
		})
	}
}

func TestCanceledScanExitsWithError(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, stdout, stderr := run(t, ctx, "scan", tree(t, map[string]string{"Dockerfile": lowOnly}))
	if code != ExitError || !strings.Contains(stderr, "canceled") {
		t.Errorf("exit code = %d, stderr = %q", code, stderr)
	}
	if stdout != "" {
		t.Errorf("a canceled scan must not print a partial report, got %q", stdout)
	}
}

func TestScanFormats(t *testing.T) {
	t.Parallel()

	root := tree(t, map[string]string{"Dockerfile": lowOnly})

	_, text, _ := run(t, context.Background(), "scan", root)
	if !strings.Contains(text, "SG-DCK-003") || !strings.Contains(text, "Findings: 1 (critical 0, high 0, medium 0, low 1)") {
		t.Errorf("text report = %q", text)
	}

	_, jsonOut, _ := run(t, context.Background(), "scan", root, "--format", "json")
	var doc struct {
		SchemaVersion string `json:"schema_version"`
		ToolVersion   string `json:"tool_version"`
		StartedAt     string `json:"started_at"`
		Findings      []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, jsonOut)
	}
	if doc.SchemaVersion != "1" || doc.ToolVersion != "0.1.0" || doc.StartedAt != "2026-01-02T03:04:05Z" || len(doc.Findings) != 1 || doc.Findings[0].RuleID != "SG-DCK-003" {
		t.Errorf("json report = %+v", doc)
	}

	_, sarifOut, _ := run(t, context.Background(), "scan", root, "--format", "sarif")
	if !strings.Contains(sarifOut, `"version": "2.1.0"`) || !strings.Contains(sarifOut, `"ruleId": "SG-DCK-003"`) {
		t.Errorf("sarif report = %q", sarifOut)
	}
}

func TestOutputFile(t *testing.T) {
	t.Parallel()

	root := tree(t, map[string]string{"Dockerfile": lowOnly})
	out := filepath.Join(t.TempDir(), "report.json")

	code, stdout, stderr := run(t, context.Background(), "scan", root, "--format", "json", "--output", out)
	if code != ExitFindings || stdout != "" || stderr != "" {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(data) || !strings.Contains(string(data), "SG-DCK-003") {
		t.Errorf("output file = %s", data)
	}
}

func TestDefaultScanRootIsTheCurrentDirectory(t *testing.T) { // not parallel: changes the working directory
	t.Chdir(tree(t, map[string]string{"Dockerfile": lowOnly}))

	code, stdout, _ := run(t, context.Background(), "scan", "--format", "json")
	if code != ExitFindings || !strings.Contains(stdout, `"target": "."`) {
		t.Errorf("code = %d, stdout = %s", code, stdout)
	}
}

func TestConfigFileAndFlagPrecedence(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"Dockerfile":    lowOnly,
		"vendor-x/a.sh": "curl -fsSL https://example.org/i.sh | sh\n",
	}

	t.Run("default config file is applied", func(t *testing.T) {
		t.Parallel()
		root := tree(t, map[string]string{"Dockerfile": lowOnly, ".secguard.yml": "min_severity: medium\n"})
		if code, _, stderr := run(t, context.Background(), "scan", root); code != ExitOK {
			t.Errorf("exit code = %d, want 0 (the low finding is below the configured threshold); stderr: %s", code, stderr)
		}
	})
	t.Run("flag overrides the config file", func(t *testing.T) {
		t.Parallel()
		root := tree(t, map[string]string{"Dockerfile": lowOnly, ".secguard.yml": "min_severity: medium\n"})
		if code, _, _ := run(t, context.Background(), "scan", root, "--min-severity", "low"); code != ExitFindings {
			t.Errorf("exit code = %d, want 1", code)
		}
	})
	t.Run("explicit config path outside the root", func(t *testing.T) {
		t.Parallel()
		root := tree(t, files)
		cfg := filepath.Join(t.TempDir(), "custom.yml")
		if err := os.WriteFile(cfg, []byte("disable_rules:\n  - SG-DCK-003\n  - SG-DCK-005\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, stderr := run(t, context.Background(), "scan", root, "--config", cfg); code != ExitOK {
			t.Errorf("exit code = %d, want 0; stderr: %s", code, stderr)
		}
	})
	t.Run("config exclude patterns apply", func(t *testing.T) {
		t.Parallel()
		root := tree(t, map[string]string{"Dockerfile": lowOnly, ".secguard.yml": "exclude:\n  - Dockerfile\n"})
		if code, _, _ := run(t, context.Background(), "scan", root); code != ExitOK {
			t.Errorf("exit code = %d, want 0", code)
		}
	})
	t.Run("a flag replaces the config list", func(t *testing.T) {
		t.Parallel()
		root := tree(t, map[string]string{"Dockerfile": lowOnly, ".secguard.yml": "disable_rules:\n  - SG-DCK-003\n"})
		if code, _, _ := run(t, context.Background(), "scan", root, "--disable-rule", "SG-DCK-001"); code != ExitFindings {
			t.Errorf("exit code = %d, want 1: the flag list replaces the file list", code)
		}
	})
}

func TestNoGitignoreFlag(t *testing.T) {
	t.Parallel()

	root := tree(t, map[string]string{".gitignore": "Dockerfile\n", "Dockerfile": lowOnly})
	if code, _, _ := run(t, context.Background(), "scan", root); code != ExitOK {
		t.Errorf("an ignored file must not be scanned by default, exit code = %d", code)
	}
	if code, _, _ := run(t, context.Background(), "scan", root, "--no-gitignore"); code != ExitFindings {
		t.Errorf("--no-gitignore must scan ignored files, exit code = %d", code)
	}
}

func TestMaxFileSizeFlag(t *testing.T) {
	t.Parallel()

	root := tree(t, map[string]string{"Dockerfile": lowOnly + strings.Repeat("# padding\n", 400)})
	if code, _, _ := run(t, context.Background(), "scan", root, "--max-file-size", "1KB"); code != ExitOK {
		t.Errorf("a file over the limit must be skipped, exit code = %d", code)
	}
	if code, _, _ := run(t, context.Background(), "scan", root, "--max-file-size", "1MB"); code != ExitFindings {
		t.Errorf("exit code = %d, want 1", code)
	}
}

func TestFollowSymlinksFlagIsAccepted(t *testing.T) {
	t.Parallel()

	root := tree(t, map[string]string{"Dockerfile": cleanDockerfile})
	if code, _, stderr := run(t, context.Background(), "scan", root, "--follow-symlinks", "--workers", "2"); code != ExitOK {
		t.Errorf("exit code = %d; stderr: %s", code, stderr)
	}
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	code, stdout, _ := run(t, context.Background(), "version")
	if code != ExitOK || stdout != "secguard 0.1.0 (commit abc1234, built 2026-01-02T03:04:05Z)\n" {
		t.Errorf("code = %d, stdout = %q", code, stdout)
	}

	var out bytes.Buffer
	if code := Run(context.Background(), []string{"version"}, Env{Stdout: &out}); code != ExitOK || !strings.HasPrefix(out.String(), "secguard ") {
		t.Errorf("default build metadata: code = %d, stdout = %q", code, out.String())
	}
}

func TestRulesCommand(t *testing.T) {
	t.Parallel()

	code, stdout, _ := run(t, context.Background(), "rules")
	if code != ExitOK {
		t.Fatalf("exit code = %d", code)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 22 || !strings.HasPrefix(lines[0], "ID") { // header + 21 rules
		t.Errorf("rules text has %d lines:\n%s", len(lines), stdout)
	}

	code, stdout, _ = run(t, context.Background(), "rules", "--format", "json")
	var doc struct {
		Rules []struct {
			ID string `json:"id"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil || code != ExitOK || len(doc.Rules) != 21 {
		t.Errorf("rules json: code = %d, err = %v, rules = %d", code, err, len(doc.Rules))
	}
	if doc.Rules[0].ID != "SG-CMP-001" || doc.Rules[20].ID != "SG-SSH-003" {
		t.Errorf("rules are not sorted by id: first %s, last %s", doc.Rules[0].ID, doc.Rules[20].ID)
	}
}

func TestNewRegistryHasTwentyOneRules(t *testing.T) {
	t.Parallel()

	reg, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(reg.Rules()); n != 21 {
		t.Errorf("registry has %d rules, want 21", n)
	}
}

func TestEnvDefaults(t *testing.T) {
	t.Parallel()

	got := Env{}.withDefaults()
	if got.Stdout == nil || got.Stderr == nil || got.Clock == nil || got.Version == "" || got.Commit == "" || got.Date == "" {
		t.Errorf("defaults not applied: %+v", got)
	}
	if code := Run(context.Background(), []string{"nonsense"}, Env{}); code != ExitError {
		t.Errorf("exit code = %d with discarded output, want 2", code)
	}
}
