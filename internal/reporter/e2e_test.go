package reporter_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fjrmhri/secguard-cli/internal/cli"
	"github.com/fjrmhri/secguard-cli/internal/reporter"
)

const schemaPath = "testdata/schema/sarif-schema-2.1.0.json"

// scan runs the CLI with a fixed clock and version from the repository root.
func scan(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = cli.Run(context.Background(), args, cli.Env{
		Stdout: &out, Stderr: &errOut,
		Clock:   func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		Version: "0.1.0", Commit: "none", Date: "unknown",
	})
	return code, out.String(), errOut.String()
}

// TestEndToEndGolden scans testdata/e2e and compares the three report formats
// with testdata/golden. Regenerate with: go test ./internal/reporter -update
func TestEndToEndGolden(t *testing.T) { // not parallel: changes the working directory
	t.Chdir("../..") // repository root, so the report target is the stable "testdata/e2e"

	cases := []struct {
		file string
		args []string
	}{
		{"report.txt", []string{"scan", "testdata/e2e", "--workers", "4"}},
		{"report.json", []string{"scan", "testdata/e2e", "--format", "json", "--workers", "4"}},
		{"report.sarif", []string{"scan", "testdata/e2e", "--format", "sarif", "--workers", "4"}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			code, stdout, stderr := scan(t, c.args...)
			if code != cli.ExitFindings || stderr != "" {
				t.Fatalf("exit code = %d, stderr = %q", code, stderr)
			}

			if strings.HasSuffix(c.file, ".sarif") {
				errs, err := reporter.ValidateSARIF(schemaPath, []byte(stdout))
				if err != nil {
					t.Fatal(err)
				}
				if len(errs) > 0 {
					t.Errorf("e2e SARIF does not validate against the 2.1.0 schema:\n%s", strings.Join(errs, "\n"))
				}
			}

			path := filepath.Join("testdata", "golden", c.file)
			if *reporter.Update {
				if err := os.WriteFile(path, []byte(stdout), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden file (regenerate with: go test ./internal/reporter -update): %v", err)
			}
			if w := strings.ReplaceAll(string(want), "\r\n", "\n"); w != stdout {
				t.Errorf("output differs from %s; review and regenerate with: go test ./internal/reporter -update\n--- got ---\n%s", path, stdout)
			}
		})
	}
}

// TestScanIsDeterministic runs the same scan 20 times; the JSON must be
// byte-identical regardless of worker scheduling.
func TestScanIsDeterministic(t *testing.T) { // not parallel: changes the working directory
	t.Chdir("../..")

	_, first, _ := scan(t, "scan", "testdata/e2e", "--format", "json", "--workers", "8")
	for range 20 {
		if _, got, _ := scan(t, "scan", "testdata/e2e", "--format", "json", "--workers", "8"); got != first {
			t.Fatal("scan output changed between runs")
		}
	}
}
