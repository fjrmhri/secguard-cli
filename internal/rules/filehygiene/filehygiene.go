package filehygiene

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/ignore"
	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/secrets"
	"github.com/fjrmhri/secguard-cli/internal/walker"
)

// Rule IDs owned by this package.
const (
	RuleSensitiveFileTracked = "SG-FIL-001"
	RuleKeyFileMode          = "SG-FIL-002"
)

// keyClass says how a file name relates to private key material.
type keyClass int

const (
	notKey      keyClass = iota
	keyAlways            // the name alone identifies a key container
	keyIfHeader          // a PEM file, a key only if its content says so
)

// Analyzer reports sensitive files tracked by Git (SG-FIL-001) and private
// key files with permissive modes (SG-FIL-002). It runs once per scan.
type Analyzer struct {
	meta     []rules.RuleMetadata
	severity map[string]rules.Severity
	goos     string // injectable so the platform guard can be tested everywhere
}

// NewAnalyzer returns an Analyzer for the file hygiene rules.
func NewAnalyzer() *Analyzer {
	meta := []rules.RuleMetadata{
		{
			ID: RuleSensitiveFileTracked, Name: "SensitiveFileTracked", Title: "Sensitive file tracked by Git",
			Description: "A file that normally holds secrets, such as .env or a private key, is tracked by Git.",
			Remediation: "git rm --cached <file>, add it to .gitignore, rotate the secret, and purge history if the repository was published.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/538.html",
			Severity:    rules.SeverityHigh, CWE: []string{"CWE-538"}, Category: "filesystem", Precision: "high",
		},
		{
			ID: RuleKeyFileMode, Name: "PrivateKeyPermissiveMode", Title: "Private key with permissive mode",
			Description: "A private key file is readable or writable by group or other users.",
			Remediation: "chmod 600 <file>",
			HelpURI:     "https://cwe.mitre.org/data/definitions/732.html",
			Severity:    rules.SeverityHigh, CWE: []string{"CWE-732"}, Category: "filesystem", Precision: "very-high",
		},
	}
	sev := make(map[string]rules.Severity, len(meta))
	for _, m := range meta {
		sev[m.ID] = m.Severity
	}
	return &Analyzer{meta: meta, severity: sev, goos: runtime.GOOS}
}

// Rules returns the metadata of the rules this analyzer owns.
func (a *Analyzer) Rules() []rules.RuleMetadata {
	return append([]rules.RuleMetadata(nil), a.meta...)
}

// AnalyzeRepository checks the repository at opts.Root. A missing or corrupt
// Git index is returned as an error alongside any findings, so the permission
// check still contributes. A root without .git is not an error.
func (a *Analyzer) AnalyzeRepository(ctx context.Context, opts rules.ScanOptions) ([]rules.Finding, error) {
	findings, err := a.analyze(ctx, opts)
	return findings, relativize(err, opts.Root)
}

// scrubbedError carries a message with the scan root removed while keeping the
// original error reachable for errors.Is and errors.As.
type scrubbedError struct {
	msg string
	err error
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.err }

// relativize strips the scan root from err's message: diagnostics report paths
// relative to the root, in slash form, so output is stable across machines.
func relativize(err error, root string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, r := range []string{root, filepath.ToSlash(root)} {
		for _, sep := range []string{string(filepath.Separator), "/"} {
			msg = strings.ReplaceAll(msg, r+sep, "")
		}
	}
	if msg == err.Error() {
		return err
	}
	return &scrubbedError{msg: filepath.ToSlash(msg), err: err}
}

func (a *Analyzer) analyze(ctx context.Context, opts rules.ScanOptions) ([]rules.Finding, error) {
	skip, err := excludeMatcher(ctx, opts)
	if err != nil {
		return nil, err
	}

	var (
		findings []rules.Finding
		errs     []error
	)

	tracked, found, err := TrackedFiles(ctx, opts.Root)
	switch {
	case err != nil:
		errs = append(errs, err)
	case found:
		more, err := a.trackedFindings(ctx, opts, skip, tracked)
		findings = append(findings, more...)
		errs = append(errs, err)
	}

	// Unix permission bits are meaningless on Windows, where ACLs apply.
	if a.goos != "windows" {
		more, err := a.modeFindings(ctx, opts)
		findings = append(findings, more...)
		errs = append(errs, err)
	}
	return findings, errors.Join(errs...)
}

// excludeMatcher builds the matcher for user-chosen exclusions. .gitignore is
// deliberately left out: a tracked file that is also ignored is the very
// mistake SG-FIL-001 reports.
func excludeMatcher(ctx context.Context, opts rules.ScanOptions) (*ignore.Matcher, error) {
	m := ignore.NewMatcher()
	data, err := walker.ReadBounded(ctx, filepath.Join(opts.Root, ".secguardignore"), 1<<20)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("read .secguardignore: %w", err)
	default:
		_ = m.Add(ignore.LayerIgnoreFile, "", data) // malformed patterns are reported by the walker
	}
	_ = m.AddPatterns(ignore.LayerExclude, "", opts.Excludes)
	return m, nil
}

func (a *Analyzer) trackedFindings(ctx context.Context, opts rules.ScanOptions, skip *ignore.Matcher, tracked []string) ([]rules.Finding, error) {
	var findings []rules.Finding
	for _, rel := range tracked {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		if !filepath.IsLocal(filepath.FromSlash(rel)) || skip.Ignored(rel, false) {
			continue // an index entry must never lead outside the scan root
		}

		base := strings.ToLower(path.Base(rel))
		sensitive := isEnvFile(base)
		if !sensitive {
			switch classifyKeyName(base) {
			case keyAlways:
				sensitive = true
			case keyIfHeader:
				sensitive = hasKeyHeader(ctx, filepath.Join(opts.Root, filepath.FromSlash(rel)), opts.MaxFileSize)
			}
		}
		if sensitive {
			findings = append(findings, a.newFinding(RuleSensitiveFileTracked, rel,
				fmt.Sprintf("Sensitive file %s is tracked by Git", rel)))
		}
	}
	return findings, nil
}

// modeFindings reports private key files readable or writable beyond their
// owner. It walks the tree itself, without .gitignore, because an ignored key
// with a loose mode is just as exposed.
func (a *Analyzer) modeFindings(ctx context.Context, opts rules.ScanOptions) ([]rules.Finding, error) {
	opts.UseGitignore = false
	candidates, summary, err := walker.Walk(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("walk for key file modes: %w", err)
	}
	defer summary() // let the walker goroutine finish

	var findings []rules.Finding
	for c := range candidates {
		class := classifyKeyName(strings.ToLower(path.Base(c.RelPath)))
		if class == notKey {
			continue
		}
		info, err := os.Stat(c.Path)
		if err != nil || !permissive(info.Mode()) {
			continue
		}
		if class == keyIfHeader && !hasKeyHeader(ctx, c.Path, opts.MaxFileSize) {
			continue
		}
		findings = append(findings, a.newFinding(RuleKeyFileMode, c.RelPath,
			fmt.Sprintf("Private key file has permissive mode %04o (expected 0600)", info.Mode().Perm())))
	}
	return findings, ctx.Err()
}

// permissive reports whether group or other users have any access.
func permissive(mode fs.FileMode) bool {
	return mode.Perm()&0o077 != 0
}

// isEnvFile reports whether a lower-cased base name is a real environment
// file: ".env" or ".env.*", except template variants.
func isEnvFile(base string) bool {
	if base != ".env" && !strings.HasPrefix(base, ".env.") {
		return false
	}
	for _, suffix := range [...]string{".example", ".sample", ".template", ".dist"} {
		if strings.HasSuffix(base, suffix) {
			return false
		}
	}
	return true
}

// classifyKeyName maps a lower-cased base name to its key class.
func classifyKeyName(base string) keyClass {
	switch base {
	case "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
		return keyAlways
	}
	switch path.Ext(base) {
	case ".key", ".p12", ".pfx":
		return keyAlways
	case ".pem":
		return keyIfHeader
	}
	return notKey
}

// hasKeyHeader reports whether the regular file at p holds a private key
// header. Symbolic links and unreadable or oversized files report false.
func hasKeyHeader(ctx context.Context, p string, limit int64) bool {
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := walker.ReadBounded(ctx, p, max(limit, 1))
	return err == nil && secrets.HasPrivateKeyHeader(data)
}

func (a *Analyzer) newFinding(ruleID, relPath, message string) rules.Finding {
	return rules.Finding{
		RuleID:      ruleID,
		Severity:    a.severity[ruleID],
		Message:     message,
		Location:    rules.Location{Path: relPath, StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 1},
		Fingerprint: secrets.Fingerprint(ruleID, relPath, ""),
	}
}
