// Package sshd implements the SG-SSH rules on a parser for sshd_config that
// follows OpenSSH's first-match-wins semantics.
package sshd

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/rulekit"
)

// Rule IDs owned by this package.
const (
	RuleRootLogin     = "SG-SSH-001"
	RulePasswordAuth  = "SG-SSH-002"
	RuleEmptyPassword = "SG-SSH-003"
)

// checks maps a lower-cased keyword to the rule that flags its "yes" value.
var checks = map[string]struct {
	keyword string // canonical spelling for messages
	ruleID  string
}{
	"permitrootlogin":        {"PermitRootLogin", RuleRootLogin},
	"passwordauthentication": {"PasswordAuthentication", RulePasswordAuth},
	"permitemptypasswords":   {"PermitEmptyPasswords", RuleEmptyPassword},
}

// Analyzer reports insecure sshd_config settings (SG-SSH-001 to SG-SSH-003).
// Only explicit insecure values are reported; implicit defaults are not.
type Analyzer struct {
	set *rulekit.Set
}

// NewAnalyzer returns an Analyzer for the SSH rules.
func NewAnalyzer() *Analyzer {
	return &Analyzer{set: rulekit.NewSet([]rules.RuleMetadata{
		{
			ID: RuleRootLogin, Name: "RootLoginPermitted", Title: "Root login permitted",
			Description: "sshd allows direct root login, which removes accountability and exposes the most targeted account.",
			Remediation: "PermitRootLogin no",
			HelpURI:     "https://cwe.mitre.org/data/definitions/250.html",
			Severity:    rules.SeverityHigh, CWE: []string{"CWE-250"}, Category: "ssh", Precision: "high",
		},
		{
			ID: RulePasswordAuth, Name: "PasswordAuthenticationEnabled", Title: "Password authentication enabled",
			Description: "sshd accepts passwords, which are exposed to guessing and credential-stuffing attacks.",
			Remediation: "PasswordAuthentication no, with public key authentication.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/309.html",
			Severity:    rules.SeverityMedium, CWE: []string{"CWE-309"}, Category: "ssh", Precision: "high",
		},
		{
			ID: RuleEmptyPassword, Name: "EmptyPasswordsPermitted", Title: "Empty passwords permitted",
			Description: "sshd accepts accounts with empty passwords, allowing login without any secret.",
			Remediation: "PermitEmptyPasswords no",
			HelpURI:     "https://cwe.mitre.org/data/definitions/258.html",
			Severity:    rules.SeverityCritical, CWE: []string{"CWE-258"}, Category: "ssh", Precision: "very-high",
		},
	})}
}

// Rules returns the metadata of the rules this analyzer owns.
func (a *Analyzer) Rules() []rules.RuleMetadata { return a.set.Rules() }

// Applies matches sshd_config and sshd_config.d/*.conf, never ssh_config.
func (a *Analyzer) Applies(relPath string) bool {
	base := strings.ToLower(path.Base(relPath))
	if base == "sshd_config" {
		return true
	}
	return strings.HasSuffix(base, ".conf") && strings.EqualFold(path.Base(path.Dir(relPath)), "sshd_config.d")
}

// directive is one parsed configuration line.
type directive struct {
	Keyword string // as written
	Args    string // the rest of the line after the separator, trimmed
	Line    int
	Start   int // byte offset of the keyword
	End     int // byte offset just past the trimmed line
	Text    string
}

// parseLine splits a line into keyword and arguments. Keywords and arguments
// may be separated by whitespace, "=", or both.
func parseLine(l rules.Line) (directive, bool) {
	text := l.Text
	start := len(text) - len(strings.TrimLeft(text, " \t"))
	body := strings.TrimRight(text[start:], " \t")
	if body == "" || strings.HasPrefix(body, "#") {
		return directive{}, false
	}
	i := strings.IndexAny(body, " \t=")
	keyword, rest := body, ""
	if i >= 0 {
		keyword, rest = body[:i], body[i:]
	}
	rest = strings.TrimLeft(rest, " \t")
	rest = strings.TrimLeft(strings.TrimPrefix(rest, "="), " \t")
	return directive{Keyword: keyword, Args: rest, Line: l.Number, Start: start, End: start + len(body), Text: text}, true
}

// firstValue returns the first argument without surrounding quotes.
func firstValue(args string) string {
	word := args
	if i := strings.IndexAny(args, " \t"); i >= 0 {
		word = args[:i]
	}
	return strings.Trim(word, `"'`)
}

// Analyze checks file. Malformed lines for the checked keywords are returned
// as an error together with the findings, so the engine reports a diagnostic.
func (a *Analyzer) Analyze(ctx context.Context, file *rules.SourceFile) ([]rules.Finding, error) {
	var (
		findings []rules.Finding
		problems []string
		seen     = map[string]bool{} // keywords already decided in the current scope
		scope    string              // "" for the global section, else "Match <criteria>"
	)
	for i, l := range file.Lines {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return findings, err
			}
		}
		d, ok := parseLine(l)
		if !ok {
			continue
		}
		key := strings.ToLower(d.Keyword)

		if key == "match" {
			if d.Args == "" {
				problems = append(problems, fmt.Sprintf("line %d: Match has no criteria", d.Line))
			}
			scope = "Match " + d.Args
			seen = map[string]bool{}
			continue
		}
		check, tracked := checks[key]
		if !tracked {
			continue
		}
		if d.Args == "" {
			problems = append(problems, fmt.Sprintf("line %d: %s has no value", d.Line, check.keyword))
			continue
		}
		if seen[key] {
			continue // first match wins within a scope
		}
		seen[key] = true

		if !strings.EqualFold(firstValue(d.Args), "yes") {
			continue
		}
		message := fmt.Sprintf("%s is set to yes", check.keyword)
		if scope != "" {
			message += fmt.Sprintf(" (conditional: %s)", scope)
		}
		findings = append(findings, a.set.Finding(check.ruleID, file.RelPath,
			rulekit.Span(d.Line, d.Text, d.Start, d.End), message, check.keyword+"|yes|"+scope))
	}
	return findings, rulekit.JoinProblems(problems)
}
