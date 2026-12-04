package config

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

func TestDefaults(t *testing.T) {
	t.Parallel()

	got := Defaults()
	if got.MinSeverity != rules.SeverityLow {
		t.Errorf("MinSeverity = %v, want low", got.MinSeverity)
	}
	if got.MaxFileSize != 1<<20 {
		t.Errorf("MaxFileSize = %d, want 1 MiB", got.MaxFileSize)
	}
	if got.Workers != runtime.NumCPU() {
		t.Errorf("Workers = %d, want %d", got.Workers, runtime.NumCPU())
	}
	if !got.UseGitignore {
		t.Error("UseGitignore = false, want true")
	}
	if got.FollowSymlinks {
		t.Error("FollowSymlinks = true, want false")
	}
	if got.Clock == nil {
		t.Error("Clock is nil")
	}
}

func TestParseSize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    int64
		wantErr bool
	}{
		{name: "megabytes", input: "1MB", want: 1 << 20},
		{name: "kilobytes", input: "512KB", want: 512 << 10},
		{name: "lower case unit", input: "2mb", want: 2 << 20},
		{name: "mixed case unit", input: "4Kb", want: 4 << 10},
		{name: "explicit bytes unit", input: "100B", want: 100},
		{name: "bare number is bytes", input: "2048", want: 2048},
		{name: "whitespace around value and unit", input: " 3 MB ", want: 3 << 20},
		{name: "empty is rejected", input: "", wantErr: true},
		{name: "unit without number is rejected", input: "MB", wantErr: true},
		{name: "unknown unit is rejected", input: "1GB", wantErr: true},
		{name: "fraction is rejected", input: "1.5MB", wantErr: true},
		{name: "negative is rejected", input: "-1MB", wantErr: true},
		{name: "zero is rejected", input: "0KB", wantErr: true},
		{name: "overflow is rejected", input: "9223372036854775807MB", wantErr: true},
		{name: "text is rejected", input: "big", wantErr: true},
		{name: "largest exact value fits", input: "8191MB", want: 8191 << 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseSize(tt.input)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidSize) {
					t.Fatalf("ParseSize(%q) error = %v, want ErrInvalidSize", tt.input, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseSize(%q) unexpected error: %v", tt.input, err)
			}
			if got != tt.want {
				t.Errorf("ParseSize(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}

func TestParse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		input      string
		want       File
		wantErr    error
		wantErrMsg string
	}{
		{
			name:  "valid full file",
			input: "min_severity: medium\nmax_file_size: 1MB\nexclude:\n  - \"testdata/\"\ndisable_rules:\n  - SG-DCK-003\n",
			want: File{
				MinSeverity:  "medium",
				MaxFileSize:  "1MB",
				Exclude:      []string{"testdata/"},
				DisableRules: []string{"SG-DCK-003"},
			},
		},
		{name: "empty input yields empty file", input: "", want: File{}},
		{name: "comments only yields empty file", input: "# nothing here\n", want: File{}},
		{name: "crlf line endings", input: "min_severity: high\r\nmax_file_size: 512KB\r\n", want: File{MinSeverity: "high", MaxFileSize: "512KB"}},
		{name: "unknown field is rejected", input: "min_severity: low\nbogus: 1\n", wantErrMsg: "field bogus not found"},
		{name: "invalid severity is rejected", input: "min_severity: urgent\n", wantErr: rules.ErrInvalidSeverity},
		{name: "invalid size is rejected", input: "max_file_size: 1GB\n", wantErr: ErrInvalidSize},
		{name: "wrong type is rejected", input: "exclude: nope\n", wantErrMsg: "decode config"},
		{name: "empty exclude pattern is rejected", input: "exclude:\n  - \"\"\n", wantErrMsg: "exclude: patterns must not be empty"},
		{name: "empty disabled rule id is rejected", input: "disable_rules:\n  - \"\"\n", wantErrMsg: "disable_rules: rule ids must not be empty"},
		{name: "multiple documents are rejected", input: "min_severity: low\n---\nmin_severity: high\n", wantErrMsg: "single YAML document"},
		{name: "malformed yaml is rejected", input: "min_severity: [\n", wantErrMsg: "decode config"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse([]byte(tt.input))
			if tt.wantErr != nil || tt.wantErrMsg != "" {
				if err == nil {
					t.Fatal("Parse succeeded, want error")
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
				if tt.wantErrMsg != "" && !strings.Contains(err.Error(), tt.wantErrMsg) {
					t.Errorf("error = %q, want it to contain %q", err, tt.wantErrMsg)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Parse = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseRejectsOversizedInput(t *testing.T) {
	t.Parallel()

	big := "# " + strings.Repeat("x", maxFileBytes) + "\n"
	if _, err := Parse([]byte(big)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("Parse error = %v, want size limit error", err)
	}
}

func TestLoadFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name    string
		ctx     context.Context
		path    string
		want    File
		wantErr string
		wantIs  error
	}{
		{name: "valid file", ctx: context.Background(), path: write("ok.yml", "min_severity: high\n"), want: File{MinSeverity: "high"}},
		{name: "unknown field names the file", ctx: context.Background(), path: write("bad.yml", "nope: 1\n"), wantErr: "bad.yml"},
		{name: "invalid severity names the file", ctx: context.Background(), path: write("sev.yml", "min_severity: x\n"), wantErr: "sev.yml", wantIs: rules.ErrInvalidSeverity},
		{name: "missing file wraps not-exist", ctx: context.Background(), path: filepath.Join(dir, "missing.yml"), wantErr: "missing.yml", wantIs: os.ErrNotExist},
		{name: "canceled context is honored", ctx: canceled, path: write("c.yml", ""), wantErr: "c.yml", wantIs: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := LoadFile(tt.ctx, tt.path)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatal("LoadFile succeeded, want error")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
				}
				if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
					t.Errorf("error = %v, want errors.Is %v", err, tt.wantIs)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadFile unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("LoadFile = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestResolvePrecedence(t *testing.T) {
	t.Parallel()

	sev := func(s rules.Severity) *rules.Severity { return &s }
	i64 := func(n int64) *int64 { return &n }
	num := func(n int) *int { return &n }
	flag := func(b bool) *bool { return &b }

	tests := []struct {
		name  string
		file  File
		flags Flags
		check func(t *testing.T, got rules.ScanOptions)
	}{
		{
			name: "defaults apply when file and flags are empty",
			check: func(t *testing.T, got rules.ScanOptions) {
				if got.Root != "repo" || got.MinSeverity != rules.SeverityLow || got.MaxFileSize != DefaultMaxFileSize || !got.UseGitignore {
					t.Errorf("unexpected defaults: %+v", got)
				}
			},
		},
		{
			name: "file overrides defaults",
			file: File{MinSeverity: "medium", MaxFileSize: "512KB", Exclude: []string{"a/"}, DisableRules: []string{"SG-X-001"}},
			check: func(t *testing.T, got rules.ScanOptions) {
				if got.MinSeverity != rules.SeverityMedium || got.MaxFileSize != 512<<10 {
					t.Errorf("file values not applied: %+v", got)
				}
				if !reflect.DeepEqual(got.Excludes, []string{"a/"}) || !reflect.DeepEqual(got.DisabledRules, []string{"SG-X-001"}) {
					t.Errorf("file lists not applied: %+v", got)
				}
			},
		},
		{
			name:  "flags override file",
			file:  File{MinSeverity: "medium", MaxFileSize: "512KB", Exclude: []string{"a/"}, DisableRules: []string{"SG-X-001"}},
			flags: Flags{MinSeverity: sev(rules.SeverityCritical), MaxFileSize: i64(2048), Excludes: []string{"b/"}, DisabledRules: []string{"SG-Y-002"}},
			check: func(t *testing.T, got rules.ScanOptions) {
				if got.MinSeverity != rules.SeverityCritical || got.MaxFileSize != 2048 {
					t.Errorf("flag scalars not applied: %+v", got)
				}
				if !reflect.DeepEqual(got.Excludes, []string{"b/"}) || !reflect.DeepEqual(got.DisabledRules, []string{"SG-Y-002"}) {
					t.Errorf("flag lists must replace file lists: %+v", got)
				}
			},
		},
		{
			name:  "unset flags leave file values untouched",
			file:  File{MinSeverity: "high", Exclude: []string{"a/"}},
			flags: Flags{},
			check: func(t *testing.T, got rules.ScanOptions) {
				if got.MinSeverity != rules.SeverityHigh || !reflect.DeepEqual(got.Excludes, []string{"a/"}) {
					t.Errorf("file values lost: %+v", got)
				}
			},
		},
		{
			name:  "boolean and worker flags apply",
			flags: Flags{Workers: num(3), FollowSymlinks: flag(true), UseGitignore: flag(false)},
			check: func(t *testing.T, got rules.ScanOptions) {
				if got.Workers != 3 || !got.FollowSymlinks || got.UseGitignore {
					t.Errorf("flag booleans not applied: %+v", got)
				}
			},
		},
		{
			name:  "explicit empty flag list clears file list",
			file:  File{Exclude: []string{"a/"}},
			flags: Flags{Excludes: []string{}},
			check: func(t *testing.T, got rules.ScanOptions) {
				if len(got.Excludes) != 0 {
					t.Errorf("Excludes = %v, want empty", got.Excludes)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Resolve("repo", tt.file, tt.flags)
			if err != nil {
				t.Fatalf("Resolve unexpected error: %v", err)
			}
			tt.check(t, got)
		})
	}
}

func TestResolveErrors(t *testing.T) {
	t.Parallel()

	badSev := rules.Severity(42)
	zeroSize := int64(0)
	zeroWorkers := 0

	tests := []struct {
		name    string
		file    File
		flags   Flags
		wantErr error
	}{
		{name: "invalid severity in file", file: File{MinSeverity: "nope"}, wantErr: rules.ErrInvalidSeverity},
		{name: "invalid size in file", file: File{MaxFileSize: "x"}, wantErr: ErrInvalidSize},
		{name: "invalid severity flag", flags: Flags{MinSeverity: &badSev}, wantErr: rules.ErrInvalidSeverity},
		{name: "non-positive size flag", flags: Flags{MaxFileSize: &zeroSize}, wantErr: ErrInvalidSize},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := Resolve("repo", tt.file, tt.flags); !errors.Is(err, tt.wantErr) {
				t.Errorf("Resolve error = %v, want %v", err, tt.wantErr)
			}
		})
	}

	t.Run("workers below one is rejected", func(t *testing.T) {
		t.Parallel()
		if _, err := Resolve("repo", File{}, Flags{Workers: &zeroWorkers}); err == nil {
			t.Error("Resolve succeeded, want error")
		}
	})
}

func TestParseSizeMaxBoundary(t *testing.T) {
	t.Parallel()

	got, err := ParseSize("9223372036854775807")
	if err != nil || got != math.MaxInt64 {
		t.Errorf("ParseSize(max int64) = %d, %v", got, err)
	}
}
