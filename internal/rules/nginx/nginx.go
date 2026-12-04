package nginx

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
	RuleServerTokens  = "SG-NGX-001"
	RuleAutoindex     = "SG-NGX-002"
	RuleDeprecatedTLS = "SG-NGX-003"
)

// deprecatedProtocols are matched as exact, case-sensitive tokens.
var deprecatedProtocols = map[string]bool{"SSLv2": true, "SSLv3": true, "TLSv1": true, "TLSv1.1": true}

// configDirs are directory names whose *.conf files are nginx configuration.
var configDirs = map[string]bool{"nginx": true, "conf.d": true, "sites-available": true, "sites-enabled": true}

// Analyzer reports nginx misconfigurations (SG-NGX-001 to SG-NGX-003).
type Analyzer struct {
	set *rulekit.Set
}

// NewAnalyzer returns an Analyzer for the nginx rules.
func NewAnalyzer() *Analyzer {
	return &Analyzer{set: rulekit.NewSet([]rules.RuleMetadata{
		{
			ID: RuleServerTokens, Name: "ServerVersionDisclosure", Title: "Server version disclosure",
			Description: "nginx reveals its version in headers and error pages, which helps attackers pick exploits.",
			Remediation: "server_tokens off; in the http block.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/200.html",
			Severity:    rules.SeverityLow, CWE: []string{"CWE-200"}, Category: "nginx", Precision: "high",
		},
		{
			ID: RuleAutoindex, Name: "DirectoryListingEnabled", Title: "Directory listing enabled",
			Description: "autoindex on exposes directory contents to anyone who can reach the location.",
			Remediation: "autoindex off;",
			HelpURI:     "https://cwe.mitre.org/data/definitions/548.html",
			Severity:    rules.SeverityMedium, CWE: []string{"CWE-548"}, Category: "nginx", Precision: "very-high",
		},
		{
			ID: RuleDeprecatedTLS, Name: "DeprecatedTLSProtocol", Title: "Deprecated TLS protocol enabled",
			Description: "ssl_protocols enables SSLv2, SSLv3, TLSv1 or TLSv1.1, which have known cryptographic weaknesses.",
			Remediation: "ssl_protocols TLSv1.2 TLSv1.3;",
			HelpURI:     "https://cwe.mitre.org/data/definitions/327.html",
			Severity:    rules.SeverityMedium, CWE: []string{"CWE-327"}, Category: "nginx", Precision: "very-high",
		},
	})}
}

// Rules returns the metadata of the rules this analyzer owns.
func (a *Analyzer) Rules() []rules.RuleMetadata { return a.set.Rules() }

// Applies matches nginx.conf and *.conf files under directories named nginx,
// conf.d, sites-available or sites-enabled.
func (a *Analyzer) Applies(relPath string) bool {
	lower := strings.ToLower(relPath)
	base := path.Base(lower)
	if base == "nginx.conf" {
		return true
	}
	if !strings.HasSuffix(base, ".conf") {
		return false
	}
	for dir := path.Dir(lower); dir != "." && dir != "/"; dir = path.Dir(dir) {
		if configDirs[path.Base(dir)] {
			return true
		}
	}
	return false
}

// Analyze checks file. Syntax problems are returned as an error together with
// the findings from the part that parsed, so the engine reports a diagnostic.
func (a *Analyzer) Analyze(ctx context.Context, file *rules.SourceFile) ([]rules.Finding, error) {
	tree, problems := parse(string(file.Content))
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var findings []rules.Finding
	add := func(ruleID string, d *directive, message, match string) {
		loc := rules.Location{StartLine: d.Line, StartColumn: d.Column, EndLine: d.EndLine, EndColumn: d.EndCol}
		findings = append(findings, a.set.Finding(ruleID, file.RelPath, loc, message, match))
	}

	walk(tree, func(d *directive) {
		switch strings.ToLower(d.Name) {
		case "server_tokens":
			if strings.EqualFold(d.arg(0), "on") {
				add(RuleServerTokens, d, "server_tokens is on, so the nginx version is disclosed", "explicit-on")
			}
		case "autoindex":
			if strings.EqualFold(d.arg(0), "on") {
				add(RuleAutoindex, d, "autoindex is on, so directory contents are listed", "autoindex-on")
			}
		case "ssl_protocols":
			var bad []string
			for _, arg := range d.Args {
				if deprecatedProtocols[arg.Text] {
					bad = append(bad, arg.Text)
				}
			}
			if len(bad) > 0 {
				add(RuleDeprecatedTLS, d, fmt.Sprintf("ssl_protocols enables deprecated %s", strings.Join(bad, ", ")), "tls|"+strings.Join(bad, ","))
			}
		case "http":
			if d.IsBlock && !definesServerTokens(d) {
				add(RuleServerTokens, d, "http block never sets server_tokens off; nginx defaults to disclosing its version", "http-default")
			}
		}
	})
	return findings, rulekit.JoinProblems(problems)
}

// definesServerTokens reports whether the http block's subtree contains
// "server_tokens off", or an explicit "server_tokens on" (reported separately).
func definesServerTokens(http *directive) bool {
	found := false
	walk(http.Children, func(d *directive) {
		if strings.EqualFold(d.Name, "server_tokens") && (strings.EqualFold(d.arg(0), "off") || strings.EqualFold(d.arg(0), "on")) {
			found = true
		}
	})
	return found
}
