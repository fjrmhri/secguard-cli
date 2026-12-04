package secrets

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// Rule IDs owned by this package.
const (
	RuleAWSAccessKey       = "SG-SEC-001"
	RuleGitToken           = "SG-SEC-002"
	RulePrivateKey         = "SG-SEC-003"
	RuleAPISecret          = "SG-SEC-004"
	RuleDatabaseCredential = "SG-SEC-005"
)

var (
	awsKeyIDRE = regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b`)
	// Group 1 is the candidate secret; its length is checked separately
	// because RE2 has no lookahead to reject a longer run.
	awsSecretRE = regexp.MustCompile(`(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]+)`)

	githubTokenRE = regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36}\b`)
	githubPATRE   = regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b`)
	gitlabTokenRE = regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`)

	privateKeyRE = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)

	serviceAccountRE  = regexp.MustCompile(`"type"\s*:\s*"service_account"`)
	privateKeyFieldRE = regexp.MustCompile(`"private_key"\s*:`)

	stripeKeyRE  = regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{24,}\b`)
	slackTokenRE = regexp.MustCompile(`\bxox[abposr]-[0-9A-Za-z-]{10,}\b`)

	// contextualRE finds values assigned to credential-like names. Group 4 is
	// the value. The user-name part may be empty so a password-only redis URI works
	// in dbURIRE below.
	contextualRE = regexp.MustCompile(`(?i)\b([\w.-]*(secret|token|api[_-]?key|passw(or)?d|private[_-]?key|credential|auth)[\w.-]*)["']?\s*[:=]\s*["']?([^\s"'#]+)`)

	dbURIRE = regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@]*:[^\s@]+@`)
)

// Analyzer detects hardcoded secrets (SG-SEC-001 to SG-SEC-005).
type Analyzer struct {
	meta     []rules.RuleMetadata
	severity map[string]rules.Severity
}

// NewAnalyzer returns an Analyzer for the secret rules.
func NewAnalyzer() *Analyzer {
	meta := []rules.RuleMetadata{
		{
			ID: RuleAWSAccessKey, Name: "AWSAccessKey", Title: "AWS access key",
			Description: "An AWS access key ID or secret access key is committed in plain text.",
			Remediation: "Deactivate the key in IAM, rotate it, and use roles or environment-based credentials (AWS_PROFILE, instance or IRSA roles).",
			HelpURI:     "https://cwe.mitre.org/data/definitions/798.html",
			Severity:    rules.SeverityCritical, CWE: []string{"CWE-798"}, Category: "secrets", Precision: "very-high",
		},
		{
			ID: RuleGitToken, Name: "GitHubOrGitLabToken", Title: "GitHub or GitLab token",
			Description: "A GitHub or GitLab access token is committed in plain text.",
			Remediation: "Revoke the token and read it from a secret store or GITHUB_TOKEN in CI.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/798.html",
			Severity:    rules.SeverityCritical, CWE: []string{"CWE-798"}, Category: "secrets", Precision: "very-high",
		},
		{
			ID: RulePrivateKey, Name: "PrivateKeyMaterial", Title: "Private key material",
			Description: "A private key or a GCP service account key is committed in plain text.",
			Remediation: "Remove the key, generate a new key pair, and mount it at runtime from a secret store.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/321.html",
			Severity:    rules.SeverityCritical, CWE: []string{"CWE-321"}, Category: "secrets", Precision: "high",
		},
		{
			ID: RuleAPISecret, Name: "HardcodedAPISecret", Title: "Hardcoded API secret or high-entropy credential",
			Description: "An API secret, or a high-entropy value assigned to a credential-like name, is committed in plain text.",
			Remediation: "Move the value to an environment variable or secret manager and rotate it.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/798.html",
			Severity:    rules.SeverityHigh, CWE: []string{"CWE-798"}, Category: "secrets", Precision: "medium",
		},
		{
			ID: RuleDatabaseCredential, Name: "DatabaseURICredentials", Title: "Credentials in database connection URI",
			Description: "A database connection URI embeds a password.",
			Remediation: "Use postgres://app@db:5432/app and supply the password via PGPASSWORD or a secret.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/798.html",
			Severity:    rules.SeverityHigh, CWE: []string{"CWE-798"}, Category: "secrets", Precision: "high",
		},
	}
	sev := make(map[string]rules.Severity, len(meta))
	for _, m := range meta {
		sev[m.ID] = m.Severity
	}
	return &Analyzer{meta: meta, severity: sev}
}

// Rules returns the metadata of the rules this analyzer owns.
func (a *Analyzer) Rules() []rules.RuleMetadata {
	return append([]rules.RuleMetadata(nil), a.meta...)
}

// Applies reports whether relPath may contain secrets worth scanning. Lockfiles
// and minified bundles are full of hashes and are skipped.
func (a *Analyzer) Applies(relPath string) bool {
	base := strings.ToLower(path.Base(relPath))
	switch base {
	case "go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock":
		return false
	}
	return !strings.HasSuffix(base, ".lock") && !strings.HasSuffix(base, ".min.js") && !strings.HasSuffix(base, ".min.css")
}

// Analyze scans file for secrets. Findings never contain a secret in full:
// snippets are redacted and fingerprints hash the match.
func (a *Analyzer) Analyze(ctx context.Context, file *rules.SourceFile) ([]rules.Finding, error) {
	var (
		findings []rules.Finding
		sa       saState
	)
	for i := range file.Lines {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return findings, err
			}
		}
		findings = a.scanLine(findings, file, i, &sa)
	}
	return a.addServiceAccount(findings, file, sa), nil
}

// saState tracks GCP service-account evidence across lines.
type saState struct {
	hasType   bool
	keyLine   int    // index into Lines of the first "private_key" field
	keyOffset int    // byte offset of the field name within that line
	keyRest   string // text of that line from the field name on (hashed, never emitted)
	seenKey   bool
}

type span struct{ start, end int }

func (s span) overlaps(o span) bool { return s.start < o.end && o.start < s.end }

func (a *Analyzer) scanLine(out []rules.Finding, file *rules.SourceFile, idx int, sa *saState) []rules.Finding {
	line := file.Lines[idx]
	text := line.Text
	var covered []span

	// SG-SEC-001
	for _, m := range awsKeyIDRE.FindAllStringIndex(text, -1) {
		covered = append(covered, span{m[0], m[1]})
		if token := text[m[0]:m[1]]; !IsPlaceholder(token) {
			out = append(out, a.newFinding(RuleAWSAccessKey, file.RelPath, line, m[0], m[1], token, Redact(token), "AWS access key ID found"))
		}
	}
	for _, m := range awsSecretRE.FindAllStringSubmatchIndex(text, -1) {
		s, e := m[2], m[3]
		covered = append(covered, span{s, e})
		if value := text[s:e]; len(value) == 40 && !IsPlaceholder(value) {
			out = append(out, a.newFinding(RuleAWSAccessKey, file.RelPath, line, s, e, value, Redact(value), "AWS secret access key found"))
		}
	}

	// SG-SEC-002
	for _, re := range [...]*regexp.Regexp{githubTokenRE, githubPATRE, gitlabTokenRE} {
		for _, m := range re.FindAllStringIndex(text, -1) {
			covered = append(covered, span{m[0], m[1]})
			if token := text[m[0]:m[1]]; !IsPlaceholder(token) {
				out = append(out, a.newFinding(RuleGitToken, file.RelPath, line, m[0], m[1], token, Redact(token), "GitHub or GitLab token found"))
			}
		}
	}

	// SG-SEC-003
	for _, m := range privateKeyRE.FindAllStringIndex(text, -1) {
		header := text[m[0]:m[1]]
		match := header
		if idx+1 < len(file.Lines) {
			// The first body line tells keys of the same type apart.
			match += "|" + strings.TrimSpace(file.Lines[idx+1].Text)
		}
		covered = append(covered, span{m[0], m[1]})
		out = append(out, a.newFinding(RulePrivateKey, file.RelPath, line, m[0], m[1], match, header, "Private key material found"))
	}
	if strings.Contains(text, "service_account") && serviceAccountRE.MatchString(text) {
		sa.hasType = true
	}
	if !sa.seenKey && strings.Contains(text, "private_key") {
		if m := privateKeyFieldRE.FindStringIndex(text); m != nil {
			sa.seenKey, sa.keyLine, sa.keyOffset, sa.keyRest = true, idx, m[0], text[m[0]:]
		}
	}

	// SG-SEC-004, layer 1
	for _, re := range [...]*regexp.Regexp{stripeKeyRE, slackTokenRE} {
		for _, m := range re.FindAllStringIndex(text, -1) {
			covered = append(covered, span{m[0], m[1]})
			if token := text[m[0]:m[1]]; !IsPlaceholder(token) {
				out = append(out, a.newFinding(RuleAPISecret, file.RelPath, line, m[0], m[1], token, Redact(token), "API secret found"))
			}
		}
	}

	// SG-SEC-005
	for _, m := range dbURIRE.FindAllStringIndex(text, -1) {
		token := text[m[0]:]
		if end := strings.IndexAny(token, " \t\"'`<>"); end >= 0 {
			token = token[:end]
		}
		covered = append(covered, span{m[0], m[0] + len(token)})
		u, err := url.Parse(token)
		if err != nil || u.User == nil {
			continue
		}
		password, ok := u.User.Password()
		if !ok || password == "" || IsPlaceholder(password) {
			continue
		}
		snippet := fmt.Sprintf("%s://%s:****@%s", u.Scheme, u.User.Username(), u.Host)
		out = append(out, a.newFinding(RuleDatabaseCredential, file.RelPath, line, m[0], m[0]+len(token), token, snippet, "Password embedded in database connection URI"))
	}

	// SG-SEC-004, layer 2: contextual entropy.
	for _, m := range contextualRE.FindAllStringSubmatchIndex(text, -1) {
		s, e := m[8], m[9]
		value := strings.TrimRight(text[s:e], ",;")
		e = s + len(value)
		if overlapsAny(span{s, e}, covered) || IsPlaceholder(value) || looksLikeNonSecret(value) || !isHighEntropySecret(value) {
			continue
		}
		out = append(out, a.newFinding(RuleAPISecret, file.RelPath, line, s, e, value, Redact(value), "High-entropy value assigned to a credential-like name"))
	}
	return out
}

// addServiceAccount reports a GCP service account key once its marker and
// private key field are both present, unless the line already produced a
// private-key finding.
func (a *Analyzer) addServiceAccount(out []rules.Finding, file *rules.SourceFile, sa saState) []rules.Finding {
	if !sa.hasType || !sa.seenKey {
		return out
	}
	line := file.Lines[sa.keyLine]

	// The key value is already covered by this finding; drop the contextual
	// entropy match the "private_key" field name would otherwise add.
	keyCol := columnOf(line.Text, sa.keyOffset)
	out = slices.DeleteFunc(out, func(f rules.Finding) bool {
		return f.RuleID == RuleAPISecret && f.Location.StartLine == line.Number && f.Location.StartColumn > keyCol
	})
	for _, f := range out {
		if f.RuleID == RulePrivateKey && f.Location.StartLine == line.Number {
			return out
		}
	}
	end := len(line.Text)
	return append(out, a.newFinding(RulePrivateKey, file.RelPath, line, sa.keyOffset, end,
		"service_account|"+sa.keyRest, `"private_key": <redacted>`, "GCP service account private key found"))
}

func overlapsAny(s span, list []span) bool {
	for _, o := range list {
		if s.overlaps(o) {
			return true
		}
	}
	return false
}

func (a *Analyzer) newFinding(ruleID, relPath string, line rules.Line, start, end int, secret, snippet, message string) rules.Finding {
	startCol := columnOf(line.Text, start)
	return rules.Finding{
		RuleID:   ruleID,
		Severity: a.severity[ruleID],
		Message:  message,
		Location: rules.Location{
			Path:        relPath,
			StartLine:   line.Number,
			StartColumn: startCol,
			EndLine:     line.Number,
			EndColumn:   startCol + len([]rune(line.Text[start:end])), // exclusive end
		},
		Snippet:     snippet,
		Fingerprint: Fingerprint(ruleID, relPath, secret),
	}
}

// HasPrivateKeyHeader reports whether data contains a PEM private key header.
// It is shared with the file-hygiene rules.
func HasPrivateKeyHeader(data []byte) bool {
	return privateKeyRE.Match(data)
}
