package filehygiene

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/engine"
	"github.com/fjrmhri/secguard-cli/internal/rules"
)

func pemKey() string {
	return "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
}

const pemCert = "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIE\n-----END CERTIFICATE-----\n"

// repo creates a scan root holding files and, when tracked is non-nil, a
// .git/index listing those paths.
func repo(t *testing.T, files map[string]string, tracked []string) string {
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
		// WriteFile honours the umask; Chmod does not, so modes stay deterministic.
		if runtime.GOOS != "windows" {
			if err := os.Chmod(p, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if tracked != nil {
		entries := make([]entry, len(tracked))
		for i, p := range tracked {
			entries[i] = file(p)
		}
		gitDir := filepath.Join(root, ".git")
		if err := os.MkdirAll(gitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "index"), buildIndex(2, entries), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func scanOpts(root string) rules.ScanOptions {
	return rules.ScanOptions{Root: root, MinSeverity: rules.SeverityLow, MaxFileSize: 1 << 20, Workers: 2, UseGitignore: true}
}

func paths(findings []rules.Finding, ruleID string) []string {
	var out []string
	for _, f := range findings {
		if f.RuleID == ruleID {
			out = append(out, f.Location.Path)
		}
	}
	slices.Sort(out)
	return out
}

// onlyTracked returns an Analyzer that skips the permission walk.
func onlyTracked() *Analyzer {
	a := NewAnalyzer()
	a.goos = "windows"
	return a
}

func TestTrackedSensitiveFiles(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		files   map[string]string
		tracked []string
		mutate  func(o *rules.ScanOptions)
		want    []string
	}{
		{
			name:    "env files are flagged",
			files:   map[string]string{".env": "A=1\n", ".env.production": "A=1\n", "svc/.env.local": "A=1\n"},
			tracked: []string{".env", ".env.production", "svc/.env.local"},
			want:    []string{".env", ".env.production", "svc/.env.local"},
		},
		{
			name:    "env template variants are not flagged",
			files:   map[string]string{".env.example": "A=1\n", ".env.sample": "A=1\n", ".env.template": "A=1\n", ".env.dist": "A=1\n", ".env.production.example": "A=1\n"},
			tracked: []string{".env.example", ".env.sample", ".env.template", ".env.dist", ".env.production.example"},
			want:    nil,
		},
		{
			name:    "similar names are not env files",
			files:   map[string]string{"env": "x", ".environment": "x", "dotenv.go": "x"},
			tracked: []string{"env", ".environment", "dotenv.go"},
			want:    nil,
		},
		{
			name:    "ssh private keys by name",
			files:   map[string]string{"id_rsa": "x", "keys/id_ed25519": "x", "id_dsa": "x", "id_ecdsa": "x"},
			tracked: []string{"id_rsa", "keys/id_ed25519", "id_dsa", "id_ecdsa"},
			want:    []string{"id_dsa", "id_ecdsa", "id_rsa", "keys/id_ed25519"},
		},
		{
			name:    "public ssh keys are not flagged",
			files:   map[string]string{"id_rsa.pub": "ssh-rsa AAAA", "id_ed25519.pub": "x"},
			tracked: []string{"id_rsa.pub", "id_ed25519.pub"},
			want:    nil,
		},
		{
			name:    "key containers by extension",
			files:   map[string]string{"tls/server.key": "x", "ci/bundle.p12": "x", "ci/cert.pfx": "x", "TLS/UPPER.KEY": "x"},
			tracked: []string{"tls/server.key", "ci/bundle.p12", "ci/cert.pfx", "TLS/UPPER.KEY"},
			want:    []string{"TLS/UPPER.KEY", "ci/bundle.p12", "ci/cert.pfx", "tls/server.key"},
		},
		{
			name:    "pem is flagged only with a private key header",
			files:   map[string]string{"a/private.pem": pemKey(), "a/cert.pem": pemCert, "a/pub.pem": "-----BEGIN PUBLIC KEY-----\nMIIB\n"},
			tracked: []string{"a/private.pem", "a/cert.pem", "a/pub.pem"},
			want:    []string{"a/private.pem"},
		},
		{
			name:    "tracked pem missing from the work tree is skipped quietly",
			files:   map[string]string{"keep.txt": "x"},
			tracked: []string{"gone.pem", "keep.txt"},
			want:    nil,
		},
		{
			name:    "untracked sensitive files are not reported by the index rule",
			files:   map[string]string{".env": "A=1\n", "id_rsa": "x"},
			tracked: []string{"README.md"},
			want:    nil,
		},
		{
			name:    "tracked file ignored by gitignore is still reported",
			files:   map[string]string{".gitignore": ".env\n", ".env": "A=1\n"},
			tracked: []string{".env", ".gitignore"},
			want:    []string{".env"},
		},
		{
			name:    "exclude pattern hides a tracked fixture",
			files:   map[string]string{"testdata/.env": "A=1\n", ".env": "A=1\n"},
			tracked: []string{"testdata/.env", ".env"},
			mutate:  func(o *rules.ScanOptions) { o.Excludes = []string{"testdata/"} },
			want:    []string{".env"},
		},
		{
			name:    "secguardignore hides a tracked fixture",
			files:   map[string]string{".secguardignore": "fixtures/\n", "fixtures/id_rsa": "x", "id_rsa": "x"},
			tracked: []string{"fixtures/id_rsa", "id_rsa"},
			want:    []string{"id_rsa"},
		},
		{
			name:    "index entries that escape the root are ignored",
			files:   map[string]string{"safe.txt": "x"},
			tracked: []string{"../outside.key", "/abs/path.key", "a/../../up.key", "safe.txt"},
			want:    nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := repo(t, tt.files, tt.tracked)
			o := scanOpts(root)
			if tt.mutate != nil {
				tt.mutate(&o)
			}
			findings, err := onlyTracked().AnalyzeRepository(context.Background(), o)
			if err != nil {
				t.Fatalf("AnalyzeRepository error: %v", err)
			}
			if got := paths(findings, RuleSensitiveFileTracked); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("tracked findings = %v, want %v", got, tt.want)
			}
			for _, f := range findings {
				if f.Severity != rules.SeverityHigh || f.Location.StartLine != 1 || len(f.Fingerprint) != 32 || f.Snippet != "" {
					t.Errorf("malformed finding: %+v", f)
				}
			}
		})
	}
}

func TestTrackedPemThroughSymlinkIsNotRead(t *testing.T) {
	t.Parallel()

	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "k.pem"), []byte(pemKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	root := repo(t, map[string]string{"x.txt": "x"}, []string{"link.pem"})
	if err := os.Symlink(filepath.Join(outside, "k.pem"), filepath.Join(root, "link.pem")); err != nil {
		t.Skipf("symbolic links unavailable on this system: %v", err)
	}

	findings, err := onlyTracked().AnalyzeRepository(context.Background(), scanOpts(root))
	if err != nil || len(findings) != 0 {
		t.Errorf("findings = %+v, err = %v; a symlinked pem must not be followed", findings, err)
	}
}

func TestAnalyzeRepositoryIndexProblems(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		setup        func(t *testing.T, root string)
		wantIs       error
		wantFindings []string
	}{
		{name: "no git directory is not an error", setup: func(*testing.T, string) {}},
		{
			name:  "git directory without an index is an empty index",
			setup: func(t *testing.T, root string) { _ = os.MkdirAll(filepath.Join(root, ".git"), 0o755) },
		},
		{
			name: "gitdir pointing at a missing directory is an error",
			setup: func(t *testing.T, root string) {
				_ = os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: nowhere/at/all\n"), 0o644)
			},
			wantIs: fs.ErrNotExist,
		},
		{
			name: "corrupt index reports a diagnostic error",
			setup: func(t *testing.T, root string) {
				_ = os.MkdirAll(filepath.Join(root, ".git"), 0o755)
				_ = os.WriteFile(filepath.Join(root, ".git", "index"), []byte("not an index at all"), 0o644)
			},
			wantIs: ErrCorruptIndex,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			tt.setup(t, root)
			findings, err := onlyTracked().AnalyzeRepository(context.Background(), scanOpts(root))
			if tt.wantIs == nil {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			} else {
				if !errors.Is(err, tt.wantIs) {
					t.Errorf("error = %v, want errors.Is %v", err, tt.wantIs)
				}
				if err != nil && (strings.Contains(err.Error(), root) || strings.Contains(err.Error(), filepath.ToSlash(root))) {
					t.Errorf("diagnostic %q leaks the absolute scan root", err)
				}
			}
			if len(findings) != 0 {
				t.Errorf("findings = %+v, want none", findings)
			}
		})
	}
}

func TestAnalyzeRepositoryStopsOnCancellation(t *testing.T) {
	t.Parallel()

	root := repo(t, map[string]string{".env": "A=1\n"}, []string{".env", "b", "c"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewAnalyzer().AnalyzeRepository(ctx, scanOpts(root)); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestAnalyzeRepositoryRejectsUnreadableSecguardignore(t *testing.T) {
	t.Parallel()

	root := repo(t, nil, nil)
	if err := os.MkdirAll(filepath.Join(root, ".secguardignore"), 0o755); err != nil { // a directory cannot be read
		t.Fatal(err)
	}
	if _, err := onlyTracked().AnalyzeRepository(context.Background(), scanOpts(root)); err == nil {
		t.Error("AnalyzeRepository succeeded, want error")
	}
}

func TestKeyFileModes(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"id_rsa":                "key",
		"tls/server.key":        "key",
		"ci/bundle.p12":         "key",
		"auth/priv.pem":         pemKey(),
		"auth/cert.pem":         pemCert,
		"notes.txt":             "hello",
		"node_modules/x/id_rsa": "ignored directory",
	}

	t.Run("windows is skipped silently", func(t *testing.T) {
		t.Parallel()
		root := repo(t, files, nil)
		a := NewAnalyzer()
		a.goos = "windows"
		findings, err := a.AnalyzeRepository(context.Background(), scanOpts(root))
		if err != nil || len(findings) != 0 {
			t.Errorf("findings = %+v, err = %v; the mode check must not run on windows", findings, err)
		}
	})

	t.Run("permissive private keys are reported with their octal mode", func(t *testing.T) {
		t.Parallel()
		root := repo(t, files, nil)
		a := NewAnalyzer()
		a.goos = "linux" // exercise the check on every host; Windows reports synthetic modes

		findings, err := a.AnalyzeRepository(context.Background(), scanOpts(root))
		if err != nil {
			t.Fatalf("AnalyzeRepository error: %v", err)
		}
		got := paths(findings, RuleKeyFileMode)
		want := []string{"auth/priv.pem", "ci/bundle.p12", "id_rsa", "tls/server.key"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("key mode findings = %v, want %v", got, want)
		}
		for _, f := range findings {
			info, err := os.Stat(filepath.Join(root, filepath.FromSlash(f.Location.Path)))
			if err != nil {
				t.Fatal(err)
			}
			if wantMsg := fmt.Sprintf("permissive mode %04o", info.Mode().Perm()); !strings.Contains(f.Message, wantMsg) {
				t.Errorf("message %q does not contain %q", f.Message, wantMsg)
			}
			if f.Severity != rules.SeverityHigh {
				t.Errorf("severity = %v, want high", f.Severity)
			}
		}
	})

	t.Run("binary key containers are checked", func(t *testing.T) {
		t.Parallel()
		// Real PKCS#12 and DER files start with NUL-bearing ASN.1 bytes.
		root := repo(t, map[string]string{"bundle.p12": "\x30\x82\x00\x01\x00\x00\x02\x01", "key.der.key": "\x30\x82\x00\x00\x00"}, nil)
		a := NewAnalyzer()
		a.goos = "linux"
		findings, err := a.AnalyzeRepository(context.Background(), scanOpts(root))
		if want := []string{"bundle.p12", "key.der.key"}; err != nil || !reflect.DeepEqual(paths(findings, RuleKeyFileMode), want) {
			t.Errorf("findings = %+v, err = %v, want paths %v", findings, err, want)
		}
	})

	t.Run("gitignored keys are still checked", func(t *testing.T) {
		t.Parallel()
		root := repo(t, map[string]string{".gitignore": "secret.key\n", "secret.key": "key"}, nil)
		a := NewAnalyzer()
		a.goos = "linux"
		findings, err := a.AnalyzeRepository(context.Background(), scanOpts(root))
		if err != nil || !reflect.DeepEqual(paths(findings, RuleKeyFileMode), []string{"secret.key"}) {
			t.Errorf("findings = %+v, err = %v", findings, err)
		}
	})

	t.Run("excluded paths are skipped", func(t *testing.T) {
		t.Parallel()
		root := repo(t, map[string]string{"fixtures/id_rsa": "key", "id_rsa": "key"}, nil)
		a := NewAnalyzer()
		a.goos = "linux"
		o := scanOpts(root)
		o.Excludes = []string{"fixtures/"}
		findings, err := a.AnalyzeRepository(context.Background(), o)
		if err != nil || !reflect.DeepEqual(paths(findings, RuleKeyFileMode), []string{"id_rsa"}) {
			t.Errorf("findings = %+v, err = %v", findings, err)
		}
	})

	t.Run("owner-only keys are not reported", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("unix permission bits are not meaningful on windows")
		}
		t.Parallel()
		root := repo(t, map[string]string{"id_rsa": "key", "b.key": "key", "c.pem": pemKey()}, nil)
		for _, n := range []string{"id_rsa", "b.key", "c.pem"} {
			if err := os.Chmod(filepath.Join(root, n), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		findings, err := NewAnalyzer().AnalyzeRepository(context.Background(), scanOpts(root))
		if err != nil || len(findings) != 0 {
			t.Errorf("findings = %+v, err = %v", findings, err)
		}
	})

	t.Run("group and other bits are reported on unix", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("unix permission bits are not meaningful on windows")
		}
		t.Parallel()
		root := repo(t, map[string]string{"a.key": "key", "b.key": "key", "c.key": "key"}, nil)
		modes := map[string]os.FileMode{"a.key": 0o644, "b.key": 0o640, "c.key": 0o607}
		for n, m := range modes {
			if err := os.Chmod(filepath.Join(root, n), m); err != nil {
				t.Fatal(err)
			}
		}
		findings, err := NewAnalyzer().AnalyzeRepository(context.Background(), scanOpts(root))
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 3 {
			t.Fatalf("findings = %+v, want 3", findings)
		}
		for _, f := range findings {
			if want := fmt.Sprintf("mode %04o", modes[f.Location.Path]); !strings.Contains(f.Message, want) {
				t.Errorf("%s: message %q lacks %q", f.Location.Path, f.Message, want)
			}
		}
	})
}

func TestPermissive(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		mode fs.FileMode
		want bool
	}{
		{name: "owner only read write", mode: 0o600, want: false},
		{name: "owner only read", mode: 0o400, want: false},
		{name: "group readable", mode: 0o640, want: true},
		{name: "world readable", mode: 0o644, want: true},
		{name: "other execute only", mode: 0o701, want: true},
		{name: "group write only", mode: 0o620, want: true},
		{name: "fully open", mode: 0o777, want: true},
		{name: "type bits are ignored", mode: fs.ModeSymlink | 0o600, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := permissive(tt.mode); got != tt.want {
				t.Errorf("permissive(%04o) = %v, want %v", tt.mode, got, tt.want)
			}
		})
	}
}

func TestNameClassification(t *testing.T) {
	t.Parallel()

	envTests := []struct {
		base string
		want bool
	}{
		{".env", true}, {".env.local", true}, {".env.prod.json", true},
		{".env.example", false}, {".env.sample", false}, {".env.template", false}, {".env.dist", false},
		{"env", false}, {".envrc", false}, {"x.env", false},
	}
	for _, tt := range envTests {
		if got := isEnvFile(tt.base); got != tt.want {
			t.Errorf("isEnvFile(%q) = %v, want %v", tt.base, got, tt.want)
		}
	}

	keyTests := []struct {
		base string
		want keyClass
	}{
		{"id_rsa", keyAlways}, {"id_dsa", keyAlways}, {"id_ecdsa", keyAlways}, {"id_ed25519", keyAlways},
		{"server.key", keyAlways}, {"a.p12", keyAlways}, {"a.pfx", keyAlways},
		{"a.pem", keyIfHeader},
		{"id_rsa.pub", notKey}, {"id_rsa_backup", notKey}, {"key", notKey}, {"a.crt", notKey}, {"keyring", notKey},
	}
	for _, tt := range keyTests {
		if got := classifyKeyName(tt.base); got != tt.want {
			t.Errorf("classifyKeyName(%q) = %v, want %v", tt.base, got, tt.want)
		}
	}
}

func TestRulesMetadata(t *testing.T) {
	t.Parallel()

	reg := rules.NewRegistry()
	if err := reg.RegisterRepository(NewAnalyzer()); err != nil {
		t.Fatalf("RegisterRepository: %v", err)
	}
	got := reg.Rules()
	if len(got) != 2 || got[0].ID != "SG-FIL-001" || got[1].ID != "SG-FIL-002" {
		t.Fatalf("rules = %+v", got)
	}
	for _, m := range got {
		if m.Name == "" || m.Title == "" || m.Description == "" || m.Remediation == "" || m.HelpURI == "" ||
			len(m.CWE) == 0 || m.Category != "filesystem" || m.Precision == "" || !m.Severity.Valid() {
			t.Errorf("incomplete metadata: %+v", m)
		}
	}
	// Pinned to the PLAN.md catalog so drift fails the build.
	if got[0].Title != "Sensitive file tracked by Git" || got[0].Severity != rules.SeverityHigh ||
		!reflect.DeepEqual(got[0].CWE, []string{"CWE-538"}) || got[0].Precision != "high" ||
		got[0].Remediation[:len("git rm --cached")] != "git rm --cached" {
		t.Errorf("SG-FIL-001 metadata drifted: %+v", got[0])
	}
	if got[1].Title != "Private key with permissive mode" || got[1].Severity != rules.SeverityHigh ||
		!reflect.DeepEqual(got[1].CWE, []string{"CWE-732"}) || got[1].Precision != "very-high" ||
		got[1].Remediation != "chmod 600 <file>" {
		t.Errorf("SG-FIL-002 metadata drifted: %+v", got[1])
	}
}

func TestRunsThroughTheEngine(t *testing.T) {
	t.Parallel()

	root := repo(t,
		map[string]string{".env": "A=1\n", "id_rsa": "x", "src/main.go": "package main\n"},
		[]string{".env", "src/main.go"})

	reg := rules.NewRegistry()
	a := NewAnalyzer()
	a.goos = "windows" // keep the result identical on every host
	if err := reg.RegisterRepository(a); err != nil {
		t.Fatal(err)
	}
	report, err := engine.New(reg, engine.Info{}).Run(context.Background(), scanOpts(root))
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if got := paths(report.Findings, RuleSensitiveFileTracked); !reflect.DeepEqual(got, []string{".env"}) {
		t.Errorf("findings = %+v", report.Findings)
	}

	t.Run("a corrupt index becomes a diagnostic and does not abort the scan", func(t *testing.T) {
		t.Parallel()
		bad := repo(t, map[string]string{"a.txt": "x"}, nil)
		_ = os.MkdirAll(filepath.Join(bad, ".git"), 0o755)
		_ = os.WriteFile(filepath.Join(bad, ".git", "index"), []byte("corrupt corrupt corrupt"), 0o644)

		report, err := engine.New(reg, engine.Info{}).Run(context.Background(), scanOpts(bad))
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if len(report.Diagnostics) != 1 || report.Diagnostics[0].Level != "warning" || !strings.Contains(report.Diagnostics[0].Message, "corrupt") {
			t.Errorf("diagnostics = %+v", report.Diagnostics)
		}
	})
}
