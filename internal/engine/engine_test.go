package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

var fixedTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// fakeAnalyzer is a configurable rules.RuleAnalyzer.
type fakeAnalyzer struct {
	metas   []rules.RuleMetadata
	applies func(string) bool
	analyze func(context.Context, *rules.SourceFile) ([]rules.Finding, error)
}

func (f fakeAnalyzer) Rules() []rules.RuleMetadata { return f.metas }
func (f fakeAnalyzer) Applies(p string) bool {
	if f.applies == nil {
		return true
	}
	return f.applies(p)
}
func (f fakeAnalyzer) Analyze(ctx context.Context, file *rules.SourceFile) ([]rules.Finding, error) {
	return f.analyze(ctx, file)
}

type fakeRepoAnalyzer struct {
	metas   []rules.RuleMetadata
	analyze func(context.Context, rules.ScanOptions) ([]rules.Finding, error)
}

func (f fakeRepoAnalyzer) Rules() []rules.RuleMetadata { return f.metas }
func (f fakeRepoAnalyzer) AnalyzeRepository(ctx context.Context, o rules.ScanOptions) ([]rules.Finding, error) {
	return f.analyze(ctx, o)
}

func meta(id string, sev rules.Severity) rules.RuleMetadata {
	return rules.RuleMetadata{ID: id, Name: "Rule", Severity: sev}
}

// secretAnalyzer reports rule id at column 1 of every line containing "SECRET".
func secretAnalyzer(id string, sev rules.Severity) fakeAnalyzer {
	return fakeAnalyzer{
		metas: []rules.RuleMetadata{meta(id, sev)},
		analyze: func(_ context.Context, f *rules.SourceFile) ([]rules.Finding, error) {
			var out []rules.Finding
			for _, l := range f.Lines {
				if strings.Contains(l.Text, "SECRET") {
					out = append(out, rules.Finding{
						RuleID:   id,
						Severity: sev,
						Message:  "found",
						Location: rules.Location{Path: f.RelPath, StartLine: l.Number, StartColumn: 1, EndLine: l.Number, EndColumn: 7},
					})
				}
			}
			return out, nil
		},
	}
}

func newRegistry(t *testing.T, analyzers ...rules.RuleAnalyzer) *rules.Registry {
	t.Helper()
	r := rules.NewRegistry()
	for _, a := range analyzers {
		if err := r.RegisterFile(a); err != nil {
			t.Fatalf("RegisterFile: %v", err)
		}
	}
	return r
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func opts(root string) rules.ScanOptions {
	return rules.ScanOptions{
		Root:         root,
		MinSeverity:  rules.SeverityLow,
		MaxFileSize:  4096,
		Workers:      4,
		UseGitignore: true,
		Clock:        func() time.Time { return fixedTime },
	}
}

func run(t *testing.T, reg *rules.Registry, o rules.ScanOptions) rules.ScanReport {
	t.Helper()
	rep, err := New(reg, Info{ToolName: "secguard", ToolVersion: "test"}).Run(context.Background(), o)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	return rep
}

type loc struct {
	path string
	line int
}

func locs(findings []rules.Finding) []loc {
	out := make([]loc, 0, len(findings))
	for _, f := range findings {
		out = append(out, loc{f.Location.Path, f.Location.StartLine})
	}
	return out
}

func TestSplitLines(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{name: "empty content has no lines", input: "", want: nil},
		{name: "single line without newline", input: "a", want: []string{"a"}},
		{name: "trailing newline adds no empty line", input: "a\nb\n", want: []string{"a", "b"}},
		{name: "no trailing newline", input: "a\nb", want: []string{"a", "b"}},
		{name: "blank line in the middle is kept", input: "a\n\nb\n", want: []string{"a", "", "b"}},
		{name: "only a newline is one empty line", input: "\n", want: []string{""}},
		{name: "two trailing newlines keep one empty line", input: "a\n\n", want: []string{"a", ""}},
		{name: "crlf endings are stripped", input: "a\r\nb\r\n", want: []string{"a", "b"}},
		{name: "mixed endings", input: "a\r\nb\nc\r\n", want: []string{"a", "b", "c"}},
		{name: "lone carriage return inside a line is kept", input: "a\rb\n", want: []string{"a\rb"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lines := splitLines([]byte(tt.input))
			var got []string
			for i, l := range lines {
				if l.Number != i+1 {
					t.Errorf("line %d has Number %d", i+1, l.Number)
				}
				got = append(got, l.Text)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("lines = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRunFindingsAndLineNumbers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		files map[string]string
		want  []loc
	}{
		{
			name:  "lf file reports the right line",
			files: map[string]string{"a.txt": "one\ntwo\nSECRET\n"},
			want:  []loc{{"a.txt", 3}},
		},
		{
			name:  "crlf file reports identical line numbers",
			files: map[string]string{"a.txt": "one\r\ntwo\r\nSECRET\r\n"},
			want:  []loc{{"a.txt", 3}},
		},
		{
			name: "results are sorted by path then line regardless of discovery order",
			files: map[string]string{
				"z.txt":     "SECRET\n",
				"a/b.txt":   "x\nSECRET\nSECRET\n",
				"a/a.txt":   "SECRET\n",
				"m/n/o.txt": "SECRET\n",
			},
			want: []loc{{"a/a.txt", 1}, {"a/b.txt", 2}, {"a/b.txt", 3}, {"m/n/o.txt", 1}, {"z.txt", 1}},
		},
		{
			name:  "clean files produce no findings",
			files: map[string]string{"a.txt": "nothing here\n"},
			want:  []loc{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeTree(t, root, tt.files)
			rep := run(t, newRegistry(t, secretAnalyzer("SG-T-001", rules.SeverityHigh)), opts(root))

			if got := locs(rep.Findings); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("findings at %v, want %v", got, tt.want)
			}
			if rep.Summary.FilesScanned != len(tt.files) {
				t.Errorf("FilesScanned = %d, want %d", rep.Summary.FilesScanned, len(tt.files))
			}
		})
	}
}

func TestRunReportMetadata(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTree(t, root, map[string]string{"a.txt": "SECRET\n"})
	calls := 0
	o := opts(root)
	o.Clock = func() time.Time {
		calls++
		return fixedTime.Add(time.Duration(calls-1) * 5 * time.Second)
	}

	reg := newRegistry(t,
		secretAnalyzer("SG-T-002", rules.SeverityLow),
		secretAnalyzer("SG-T-001", rules.SeverityCritical),
	)
	rep := run(t, reg, o)

	if rep.SchemaVersion != "1" || rep.ToolName != "secguard" || rep.ToolVersion != "test" {
		t.Errorf("identity = %q %q %q", rep.SchemaVersion, rep.ToolName, rep.ToolVersion)
	}
	if rep.Target != root {
		t.Errorf("Target = %q, want %q", rep.Target, root)
	}
	if !rep.StartedAt.Equal(fixedTime) {
		t.Errorf("StartedAt = %v, want %v", rep.StartedAt, fixedTime)
	}
	if rep.Summary.Duration != 5*time.Second {
		t.Errorf("Duration = %v, want 5s", rep.Summary.Duration)
	}
	if ids := []string{rep.Rules[0].ID, rep.Rules[1].ID}; !reflect.DeepEqual(ids, []string{"SG-T-001", "SG-T-002"}) {
		t.Errorf("Rules not sorted by ID: %v", ids)
	}
	want := map[rules.Severity]int{rules.SeverityLow: 1, rules.SeverityMedium: 0, rules.SeverityHigh: 0, rules.SeverityCritical: 1}
	if !reflect.DeepEqual(rep.Summary.FindingsBySeverity, want) {
		t.Errorf("FindingsBySeverity = %v, want %v", rep.Summary.FindingsBySeverity, want)
	}
	if rep.Diagnostics == nil || rep.Findings == nil {
		t.Error("Findings and Diagnostics must be non-nil for stable JSON")
	}
}

func TestRunSuppressions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		content   string
		want      []loc
		wantDiags int
	}{
		{
			name:    "inline directive without ids suppresses every rule",
			content: "SECRET # secguard:ignore\nSECRET\n",
			want:    []loc{{"a.txt", 2}, {"a.txt", 2}},
		},
		{
			name:    "inline directive naming one rule suppresses only that rule",
			content: "SECRET # secguard:ignore SG-T-001\n",
			want:    []loc{{"a.txt", 1}},
		},
		{
			name:    "inline directive naming both rules suppresses both",
			content: "SECRET # secguard:ignore SG-T-001, SG-T-002\n",
			want:    []loc{},
		},
		{
			name:    "next-line directive applies to the following non-empty line",
			content: "# secguard:ignore\n\nSECRET\nSECRET\n",
			want:    []loc{{"a.txt", 4}, {"a.txt", 4}},
		},
		{
			name:    "next-line directive with a specific rule",
			content: "// secguard:ignore SG-T-002\nSECRET\n",
			want:    []loc{{"a.txt", 2}},
		},
		{
			name:      "unknown rule id is reported and suppresses nothing",
			content:   "SECRET # secguard:ignore SG-T-999\n",
			want:      []loc{{"a.txt", 1}, {"a.txt", 1}},
			wantDiags: 1,
		},
		{
			name:    "crlf file suppresses the same line",
			content: "# secguard:ignore\r\nSECRET\r\nSECRET\r\n",
			want:    []loc{{"a.txt", 3}, {"a.txt", 3}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeTree(t, root, map[string]string{"a.txt": tt.content})
			reg := newRegistry(t,
				secretAnalyzer("SG-T-001", rules.SeverityHigh),
				secretAnalyzer("SG-T-002", rules.SeverityHigh),
			)
			rep := run(t, reg, opts(root))

			if got := locs(rep.Findings); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("findings at %v, want %v", got, tt.want)
			}
			if len(rep.Diagnostics) != tt.wantDiags {
				t.Errorf("diagnostics = %+v, want %d", rep.Diagnostics, tt.wantDiags)
			}
		})
	}
}

func TestRunFiltersAndFileHandling(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		files       map[string]string
		mutate      func(o *rules.ScanOptions)
		wantFinds   []loc
		wantScanned int
		wantSkipped int
	}{
		{
			name:        "min severity drops lower findings",
			files:       map[string]string{"a.txt": "SECRET\n"},
			mutate:      func(o *rules.ScanOptions) { o.MinSeverity = rules.SeverityHigh },
			wantFinds:   []loc{{"a.txt", 1}},
			wantScanned: 1,
		},
		{
			name:        "min severity above every finding yields none",
			files:       map[string]string{"a.txt": "SECRET\n"},
			mutate:      func(o *rules.ScanOptions) { o.MinSeverity = rules.SeverityCritical },
			wantFinds:   []loc{},
			wantScanned: 1,
		},
		{
			name:        "invalid min severity falls back to low",
			files:       map[string]string{"a.txt": "SECRET\n"},
			mutate:      func(o *rules.ScanOptions) { o.MinSeverity = 0 },
			wantFinds:   []loc{{"a.txt", 1}, {"a.txt", 1}},
			wantScanned: 1,
		},
		{
			name:        "disabled rule findings are dropped",
			files:       map[string]string{"a.txt": "SECRET\n"},
			mutate:      func(o *rules.ScanOptions) { o.DisabledRules = []string{"SG-T-001"} },
			wantFinds:   []loc{{"a.txt", 1}},
			wantScanned: 1,
		},
		{
			name:        "binary content is skipped and counted",
			files:       map[string]string{"bin.txt": "SECRET\x00\n", "ok.txt": "SECRET\n"},
			wantFinds:   []loc{{"ok.txt", 1}, {"ok.txt", 1}},
			wantScanned: 1,
			wantSkipped: 1,
		},
		{
			name:        "oversized file is skipped by the walker and counted",
			files:       map[string]string{"big.txt": "SECRET\n" + strings.Repeat("x", 5000), "ok.txt": "SECRET\n"},
			wantFinds:   []loc{{"ok.txt", 1}, {"ok.txt", 1}},
			wantScanned: 1,
			wantSkipped: 1,
		},
		{
			name:        "zero max file size uses the default limit",
			files:       map[string]string{"big.txt": "SECRET\n" + strings.Repeat("x", 5000)},
			mutate:      func(o *rules.ScanOptions) { o.MaxFileSize = 0 },
			wantFinds:   []loc{{"big.txt", 1}, {"big.txt", 1}},
			wantScanned: 1,
		},
		{
			name:        "ignored files are neither scanned nor counted",
			files:       map[string]string{".gitignore": "skip.txt\n", "skip.txt": "SECRET\n", "keep.txt": "SECRET\n"},
			wantFinds:   []loc{{"keep.txt", 1}, {"keep.txt", 1}},
			wantScanned: 2, // keep.txt and .gitignore
		},
		{
			name:        "zero workers falls back to the CPU count",
			files:       map[string]string{"a.txt": "SECRET\n"},
			mutate:      func(o *rules.ScanOptions) { o.Workers = 0 },
			wantFinds:   []loc{{"a.txt", 1}, {"a.txt", 1}},
			wantScanned: 1,
		},
		{
			name:        "nil clock falls back to wall time",
			files:       map[string]string{"a.txt": "SECRET\n"},
			mutate:      func(o *rules.ScanOptions) { o.Clock = nil },
			wantFinds:   []loc{{"a.txt", 1}, {"a.txt", 1}},
			wantScanned: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeTree(t, root, tt.files)
			o := opts(root)
			if tt.mutate != nil {
				tt.mutate(&o)
			}
			reg := newRegistry(t,
				secretAnalyzer("SG-T-001", rules.SeverityHigh),
				secretAnalyzer("SG-T-002", rules.SeverityLow),
			)
			rep := run(t, reg, o)

			got := locs(rep.Findings)
			if !reflect.DeepEqual(got, tt.wantFinds) {
				t.Errorf("findings at %v, want %v", got, tt.wantFinds)
			}
			if rep.Summary.FilesScanned != tt.wantScanned {
				t.Errorf("FilesScanned = %d, want %d", rep.Summary.FilesScanned, tt.wantScanned)
			}
			if rep.Summary.FilesSkipped != tt.wantSkipped {
				t.Errorf("FilesSkipped = %d, want %d", rep.Summary.FilesSkipped, tt.wantSkipped)
			}
		})
	}
}

func TestRunDisabledRuleListsOnlyEnabledRules(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTree(t, root, map[string]string{"a.txt": "x\n"})
	o := opts(root)
	o.DisabledRules = []string{"SG-T-002"}
	reg := newRegistry(t, secretAnalyzer("SG-T-001", rules.SeverityHigh), secretAnalyzer("SG-T-002", rules.SeverityHigh))

	rep := run(t, reg, o)
	if len(rep.Rules) != 1 || rep.Rules[0].ID != "SG-T-001" {
		t.Errorf("Rules = %+v, want only SG-T-001", rep.Rules)
	}
}

func TestRunErrors(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	reg := newRegistry(t, secretAnalyzer("SG-T-001", rules.SeverityHigh))

	tests := []struct {
		name   string
		mutate func(o *rules.ScanOptions)
		wantIs error
		want   string
	}{
		{name: "unknown disabled rule", mutate: func(o *rules.ScanOptions) { o.DisabledRules = []string{"SG-NOPE-001"} }, wantIs: rules.ErrUnknownRule},
		{name: "missing root", mutate: func(o *rules.ScanOptions) { o.Root = filepath.Join(root, "missing") }, wantIs: os.ErrNotExist},
		{name: "invalid exclude", mutate: func(o *rules.ScanOptions) { o.Excludes = []string{"[z-a]"} }, want: "invalid exclude pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := opts(root)
			tt.mutate(&o)
			_, err := New(reg, Info{}).Run(context.Background(), o)
			if err == nil {
				t.Fatal("Run succeeded, want error")
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("error = %v, want errors.Is %v", err, tt.wantIs)
			}
			if tt.want != "" && !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestRunAnalyzerDispatchAndFailures(t *testing.T) {
	t.Parallel()

	panicker := fakeAnalyzer{
		metas:   []rules.RuleMetadata{meta("SG-P-001", rules.SeverityHigh)},
		applies: func(p string) bool { return strings.HasSuffix(p, "boom.txt") },
		analyze: func(context.Context, *rules.SourceFile) ([]rules.Finding, error) { panic("kaboom") },
	}
	applyPanicker := fakeAnalyzer{
		metas:   []rules.RuleMetadata{meta("SG-P-002", rules.SeverityHigh)},
		applies: func(p string) bool { panic("applies exploded") },
		analyze: func(context.Context, *rules.SourceFile) ([]rules.Finding, error) { return nil, nil },
	}
	failing := fakeAnalyzer{
		metas:   []rules.RuleMetadata{meta("SG-E-001", rules.SeverityHigh)},
		applies: func(p string) bool { return strings.HasSuffix(p, "bad.yml") },
		analyze: func(_ context.Context, f *rules.SourceFile) ([]rules.Finding, error) {
			return []rules.Finding{{RuleID: "SG-E-001", Severity: rules.SeverityHigh, Location: rules.Location{StartLine: 1}}},
				errors.New("syntax error on line 2")
		},
	}
	onlyYAML := fakeAnalyzer{
		metas:   []rules.RuleMetadata{meta("SG-Y-001", rules.SeverityMedium)},
		applies: func(p string) bool { return strings.HasSuffix(p, ".yml") },
		analyze: func(_ context.Context, f *rules.SourceFile) ([]rules.Finding, error) {
			return []rules.Finding{{RuleID: "SG-Y-001", Message: "y", Location: rules.Location{StartLine: 1}}}, nil
		},
	}

	tests := []struct {
		name       string
		analyzers  []rules.RuleAnalyzer
		files      map[string]string
		wantFinds  []loc
		wantDiag   string // substring of the single expected diagnostic message
		wantLevel  string
		wantDiagAt string
	}{
		{
			name:       "panic in an analyzer becomes an error diagnostic and other files still scan",
			analyzers:  []rules.RuleAnalyzer{panicker, secretAnalyzer("SG-T-001", rules.SeverityHigh)},
			files:      map[string]string{"boom.txt": "SECRET\n", "ok.txt": "SECRET\n"},
			wantFinds:  []loc{{"boom.txt", 1}, {"ok.txt", 1}},
			wantDiag:   "analyzer panic: kaboom",
			wantLevel:  "error",
			wantDiagAt: "boom.txt",
		},
		{
			name:       "panic in Applies is isolated too",
			analyzers:  []rules.RuleAnalyzer{applyPanicker},
			files:      map[string]string{"a.txt": "x\n"},
			wantFinds:  []loc{},
			wantDiag:   "analyzer panic: applies exploded",
			wantLevel:  "error",
			wantDiagAt: "a.txt",
		},
		{
			name:       "analyzer error becomes a warning and keeps partial findings",
			analyzers:  []rules.RuleAnalyzer{failing},
			files:      map[string]string{"bad.yml": "a: [\n", "fine.txt": "x\n"},
			wantFinds:  []loc{{"bad.yml", 1}},
			wantDiag:   "analysis failed: syntax error on line 2",
			wantLevel:  "warning",
			wantDiagAt: "bad.yml",
		},
		{
			name:      "Applies decides which files an analyzer sees",
			analyzers: []rules.RuleAnalyzer{onlyYAML},
			files:     map[string]string{"a.yml": "x\n", "a.txt": "x\n"},
			wantFinds: []loc{{"a.yml", 1}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeTree(t, root, tt.files)
			rep := run(t, newRegistry(t, tt.analyzers...), opts(root))

			if got := locs(rep.Findings); !reflect.DeepEqual(got, tt.wantFinds) {
				t.Errorf("findings at %v, want %v", got, tt.wantFinds)
			}
			if tt.wantDiag == "" {
				if len(rep.Diagnostics) != 0 {
					t.Errorf("unexpected diagnostics: %+v", rep.Diagnostics)
				}
				return
			}
			if len(rep.Diagnostics) != 1 {
				t.Fatalf("diagnostics = %+v, want exactly one", rep.Diagnostics)
			}
			d := rep.Diagnostics[0]
			if !strings.Contains(d.Message, tt.wantDiag) || d.Level != tt.wantLevel || d.Path != tt.wantDiagAt {
				t.Errorf("diagnostic = %+v, want %q level %s at %s", d, tt.wantDiag, tt.wantLevel, tt.wantDiagAt)
			}
		})
	}
}

func TestRunFillsMissingFindingFields(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTree(t, root, map[string]string{"sub/a.txt": "x\n"})
	bare := fakeAnalyzer{
		metas: []rules.RuleMetadata{meta("SG-B-001", rules.SeverityMedium)},
		analyze: func(context.Context, *rules.SourceFile) ([]rules.Finding, error) {
			return []rules.Finding{{RuleID: "SG-B-001", Message: "no path, no severity", Location: rules.Location{StartLine: 1}}}, nil
		},
	}
	rep := run(t, newRegistry(t, bare), opts(root))

	if len(rep.Findings) != 1 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	f := rep.Findings[0]
	if f.Location.Path != "sub/a.txt" || f.Severity != rules.SeverityMedium {
		t.Errorf("finding = %+v, want path sub/a.txt and severity medium", f)
	}
}

func TestRunRepositoryAnalyzers(t *testing.T) {
	t.Parallel()

	var filesDone atomic.Bool
	fileA := fakeAnalyzer{
		metas: []rules.RuleMetadata{meta("SG-T-001", rules.SeverityHigh)},
		analyze: func(context.Context, *rules.SourceFile) ([]rules.Finding, error) {
			filesDone.Store(true)
			return nil, nil
		},
	}

	tests := []struct {
		name      string
		repo      func(order *atomic.Bool) fakeRepoAnalyzer
		mutate    func(o *rules.ScanOptions)
		wantFinds int
		wantDiag  string
		wantLevel string
	}{
		{
			name: "runs once after file analysis and contributes findings",
			repo: func(order *atomic.Bool) fakeRepoAnalyzer {
				return fakeRepoAnalyzer{
					metas: []rules.RuleMetadata{meta("SG-R-001", rules.SeverityCritical)},
					analyze: func(context.Context, rules.ScanOptions) ([]rules.Finding, error) {
						order.Store(filesDone.Load())
						return []rules.Finding{{RuleID: "SG-R-001", Message: "repo", Location: rules.Location{Path: "k.pem", StartLine: 1}}}, nil
					},
				}
			},
			wantFinds: 1,
		},
		{
			name: "findings below min severity are dropped",
			repo: func(*atomic.Bool) fakeRepoAnalyzer {
				return fakeRepoAnalyzer{
					metas: []rules.RuleMetadata{meta("SG-R-001", rules.SeverityLow)},
					analyze: func(context.Context, rules.ScanOptions) ([]rules.Finding, error) {
						return []rules.Finding{{RuleID: "SG-R-001", Location: rules.Location{Path: "x"}}}, nil
					},
				}
			},
			mutate:    func(o *rules.ScanOptions) { o.MinSeverity = rules.SeverityHigh },
			wantFinds: 0,
		},
		{
			name: "disabled repository rule is dropped",
			repo: func(*atomic.Bool) fakeRepoAnalyzer {
				return fakeRepoAnalyzer{
					metas: []rules.RuleMetadata{meta("SG-R-001", rules.SeverityHigh)},
					analyze: func(context.Context, rules.ScanOptions) ([]rules.Finding, error) {
						return []rules.Finding{{RuleID: "SG-R-001", Location: rules.Location{Path: "x"}}}, nil
					},
				}
			},
			mutate:    func(o *rules.ScanOptions) { o.DisabledRules = []string{"SG-R-001"} },
			wantFinds: 0,
		},
		{
			name: "error becomes a warning diagnostic",
			repo: func(*atomic.Bool) fakeRepoAnalyzer {
				return fakeRepoAnalyzer{
					metas: []rules.RuleMetadata{meta("SG-R-001", rules.SeverityHigh)},
					analyze: func(context.Context, rules.ScanOptions) ([]rules.Finding, error) {
						return nil, errors.New("index corrupt")
					},
				}
			},
			wantDiag:  "repository analysis failed: index corrupt",
			wantLevel: "warning",
		},
		{
			name: "panic becomes an error diagnostic",
			repo: func(*atomic.Bool) fakeRepoAnalyzer {
				return fakeRepoAnalyzer{
					metas: []rules.RuleMetadata{meta("SG-R-001", rules.SeverityHigh)},
					analyze: func(context.Context, rules.ScanOptions) ([]rules.Finding, error) {
						panic("repo boom")
					},
				}
			},
			wantDiag:  "repository analyzer panic: repo boom",
			wantLevel: "error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filesDone.Store(false)
			root := t.TempDir()
			writeTree(t, root, map[string]string{"a.txt": "x\n"})
			var sawFilesFirst atomic.Bool
			reg := newRegistry(t, fileA)
			if err := reg.RegisterRepository(tt.repo(&sawFilesFirst)); err != nil {
				t.Fatal(err)
			}
			o := opts(root)
			if tt.mutate != nil {
				tt.mutate(&o)
			}
			rep := run(t, reg, o)

			if len(rep.Findings) != tt.wantFinds {
				t.Errorf("findings = %+v, want %d", rep.Findings, tt.wantFinds)
			}
			if tt.wantDiag != "" {
				if len(rep.Diagnostics) != 1 || !strings.Contains(rep.Diagnostics[0].Message, tt.wantDiag) || rep.Diagnostics[0].Level != tt.wantLevel {
					t.Errorf("diagnostics = %+v, want %q at level %s", rep.Diagnostics, tt.wantDiag, tt.wantLevel)
				}
			}
			if tt.wantFinds == 1 && !sawFilesFirst.Load() {
				t.Error("repository analyzer ran before file analysis finished")
			}
		})
	}
}

func TestRunManyFilesIsDeterministicAndComplete(t *testing.T) {
	t.Parallel()

	const dirs, perDir = 25, 50 // 1250 files
	root := t.TempDir()
	files := make(map[string]string, dirs*perDir)
	for d := range dirs {
		for f := range perDir {
			files[fmt.Sprintf("d%02d/f%02d.txt", d, f)] = fmt.Sprintf("line\nSECRET %d\n", d*perDir+f)
		}
	}
	writeTree(t, root, files)

	reg := newRegistry(t, secretAnalyzer("SG-T-001", rules.SeverityHigh))
	o := opts(root)
	o.Workers = 8

	first := run(t, reg, o)
	if len(first.Findings) != dirs*perDir {
		t.Fatalf("findings = %d, want %d", len(first.Findings), dirs*perDir)
	}
	if first.Summary.FilesScanned != dirs*perDir {
		t.Errorf("FilesScanned = %d, want %d", first.Summary.FilesScanned, dirs*perDir)
	}

	for i := range 19 { // 20 runs in total
		if got := run(t, reg, o); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d produced a different report", i+2)
		}
	}

	o.Workers = 1
	if got := run(t, reg, o); !reflect.DeepEqual(got, first) {
		t.Error("single-worker report differs from the 8-worker report")
	}
}

func TestRunContextCancellation(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	files := make(map[string]string, 400)
	for i := range 400 {
		files[fmt.Sprintf("d%d/f%03d.txt", i%10, i)] = "SECRET\n"
	}
	writeTree(t, root, files)

	t.Run("canceled mid-scan returns context.Canceled without hanging", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var seen atomic.Int32
		cancelling := fakeAnalyzer{
			metas: []rules.RuleMetadata{meta("SG-T-001", rules.SeverityHigh)},
			analyze: func(context.Context, *rules.SourceFile) ([]rules.Finding, error) {
				if seen.Add(1) == 5 {
					cancel()
				}
				return nil, nil
			},
		}
		done := make(chan error, 1)
		go func() {
			_, err := New(newRegistry(t, cancelling), Info{}).Run(ctx, opts(root))
			done <- err
		}()

		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("error = %v, want context.Canceled", err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("Run did not return after cancellation")
		}
		if got := seen.Load(); got >= 400 {
			t.Errorf("analyzed %d files; cancellation should stop work early", got)
		}
	})

	t.Run("already canceled context fails fast", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := New(newRegistry(t, secretAnalyzer("SG-T-001", rules.SeverityHigh)), Info{}).Run(ctx, opts(root))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want context.Canceled", err)
		}
	})

	t.Run("canceled while repository analyzers run", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		reg := newRegistry(t, secretAnalyzer("SG-T-001", rules.SeverityHigh))
		first := fakeRepoAnalyzer{
			metas: []rules.RuleMetadata{meta("SG-R-001", rules.SeverityHigh)},
			analyze: func(context.Context, rules.ScanOptions) ([]rules.Finding, error) {
				cancel()
				return nil, nil
			},
		}
		second := fakeRepoAnalyzer{
			metas: []rules.RuleMetadata{meta("SG-R-002", rules.SeverityHigh)},
			analyze: func(context.Context, rules.ScanOptions) ([]rules.Finding, error) {
				t.Error("second repository analyzer ran after cancellation")
				return nil, nil
			},
		}
		if err := reg.RegisterRepository(first); err != nil {
			t.Fatal(err)
		}
		if err := reg.RegisterRepository(second); err != nil {
			t.Fatal(err)
		}
		small := t.TempDir()
		writeTree(t, small, map[string]string{"a.txt": "x\n"})
		_, err := New(reg, Info{}).Run(ctx, opts(small))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want context.Canceled", err)
		}
	})
}

func TestRunWalkerDiagnosticsAreIncluded(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTree(t, root, map[string]string{".gitignore": "[z-a]\n", "a.txt": "x\n"})
	rep := run(t, newRegistry(t, secretAnalyzer("SG-T-001", rules.SeverityHigh)), opts(root))

	if len(rep.Diagnostics) != 1 || rep.Diagnostics[0].Path != ".gitignore" {
		t.Errorf("diagnostics = %+v, want one for .gitignore", rep.Diagnostics)
	}
}

func TestRunSortsDiagnostics(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTree(t, root, map[string]string{"b.txt": "x\n", "a.txt": "x\n", "c.txt": "x\n"})
	failing := fakeAnalyzer{
		metas: []rules.RuleMetadata{meta("SG-E-001", rules.SeverityHigh)},
		analyze: func(context.Context, *rules.SourceFile) ([]rules.Finding, error) {
			return nil, errors.New("nope")
		},
	}
	rep := run(t, newRegistry(t, failing), opts(root))

	var paths []string
	for _, d := range rep.Diagnostics {
		paths = append(paths, d.Path)
	}
	if want := []string{"a.txt", "b.txt", "c.txt"}; !reflect.DeepEqual(paths, want) {
		t.Errorf("diagnostic paths = %v, want %v", paths, want)
	}
}

func TestSortFindingsTieBreakers(t *testing.T) {
	t.Parallel()

	mk := func(path string, line, col int, rule, fp, msg string) rules.Finding {
		return rules.Finding{RuleID: rule, Fingerprint: fp, Message: msg, Location: rules.Location{Path: path, StartLine: line, StartColumn: col}}
	}
	findings := []rules.Finding{
		mk("b", 1, 1, "R1", "f1", "m"),
		mk("a", 2, 1, "R1", "f1", "m"),
		mk("a", 1, 2, "R1", "f1", "m"),
		mk("a", 1, 1, "R2", "f1", "m"),
		mk("a", 1, 1, "R1", "f2", "m"),
		mk("a", 1, 1, "R1", "f1", "z"),
		mk("a", 1, 1, "R1", "f1", "a"),
	}
	sortFindings(findings)

	var got []string
	for _, f := range findings {
		got = append(got, fmt.Sprintf("%s:%d:%d:%s:%s:%s", f.Location.Path, f.Location.StartLine, f.Location.StartColumn, f.RuleID, f.Fingerprint, f.Message))
	}
	want := []string{
		"a:1:1:R1:f1:a", "a:1:1:R1:f1:z", "a:1:1:R1:f2:m", "a:1:1:R2:f1:m",
		"a:1:2:R1:f1:m", "a:2:1:R1:f1:m", "b:1:1:R1:f1:m",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v\nwant    %v", got, want)
	}
}
