package secrets

import (
	"context"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

const (
	alnum     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	base32Set = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	hexSet    = "0123456789abcdef"
)

// gen returns n deterministic pseudo-random characters from alphabet. Token
// fixtures are built at runtime so that no token-shaped literal is committed.
func gen(alphabet string, n int, seed uint32) string {
	var b strings.Builder
	x := seed*2654435761 + 12345
	for range n {
		x = x*1664525 + 1013904223
		b.WriteByte(alphabet[int(x>>16)%len(alphabet)])
	}
	return b.String()
}

var (
	awsKeyID  = "AKIA" + gen(base32Set, 16, 1)
	awsSecret = gen(alnum+"/+", 40, 2)
	ghToken   = "gh" + "p_" + gen(alnum, 36, 3)
	ghPAT     = "github" + "_pat_" + gen(alnum, 22, 4) + "_" + gen(alnum, 59, 5)
	glToken   = "glp" + "at-" + gen(alnum+"_-", 20, 6)
	stripeKey = "sk_li" + "ve_" + gen(alnum, 24, 7)
	slackTok  = "xox" + "b-" + gen(alnum+"-", 24, 8)
	hexValue  = gen(hexSet, 32, 9)
	b64Value  = gen(alnum, 32, 10)
	dbPass    = gen(alnum, 12, 11)
)

func pemHeader(kind string) string { return "-----BEGIN " + kind + "PRIVATE KEY-----" }

func TestFixturesAreNotPlaceholders(t *testing.T) {
	t.Parallel()

	for name, v := range map[string]string{
		"awsKeyID": awsKeyID, "awsSecret": awsSecret, "ghToken": ghToken, "ghPAT": ghPAT,
		"glToken": glToken, "stripeKey": stripeKey, "slackTok": slackTok, "hexValue": hexValue,
		"b64Value": b64Value, "dbPass": dbPass,
	} {
		if IsPlaceholder(v) {
			t.Errorf("fixture %s is classified as a placeholder; pick another seed", name)
		}
	}
}

// splitLines mirrors the engine's CRLF-insensitive splitting.
func splitLines(content string) []rules.Line {
	if content == "" {
		return nil
	}
	parts := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	lines := make([]rules.Line, len(parts))
	for i, p := range parts {
		lines[i] = rules.Line{Number: i + 1, Text: strings.TrimSuffix(p, "\r")}
	}
	return lines
}

func analyze(t *testing.T, relPath, content string) []rules.Finding {
	t.Helper()
	file := &rules.SourceFile{RelPath: relPath, Content: []byte(content), Lines: splitLines(content)}
	findings, err := NewAnalyzer().Analyze(context.Background(), file)
	if err != nil {
		t.Fatalf("Analyze error: %v", err)
	}
	return findings
}

// want describes one expected finding.
type want struct {
	rule    string
	line    int
	at      string // substring whose first occurrence on the line gives the column
	snippet string
	leak    string // value that must never appear in any output field; "" skips the check
}

func secretWant(rule string, line int, secret string) want {
	return want{rule: rule, line: line, at: secret, snippet: Redact(secret), leak: secret}
}

func TestAnalyzeRules(t *testing.T) {
	t.Parallel()

	dbURI := func(scheme, user, pass, host string) string { return scheme + "://" + user + ":" + pass + "@" + host }

	tests := []struct {
		name    string
		content string
		want    []want
	}{
		// SG-SEC-001: true positives
		{
			name:    "aws access key id in an ini file",
			content: "[default]\naws_access_key_id = " + awsKeyID + "\n",
			want:    []want{secretWant(RuleAWSAccessKey, 2, awsKeyID)},
		},
		{
			name:    "aws secret access key in env style",
			content: "export AWS_SECRET_ACCESS_KEY=\"" + awsSecret + "\"\n",
			want:    []want{secretWant(RuleAWSAccessKey, 1, awsSecret)},
		},
		{
			name:    "aws secret access key in json",
			content: "{\n  \"aws_secret_access_key\": \"" + awsSecret + "\"\n}\n",
			want:    []want{secretWant(RuleAWSAccessKey, 2, awsSecret)},
		},
		{
			name:    "temporary session key prefix",
			content: "key: ASIA" + gen(base32Set, 16, 21) + "\n",
			want:    []want{secretWant(RuleAWSAccessKey, 1, "ASIA"+gen(base32Set, 16, 21))},
		},
		// SG-SEC-001: true negatives
		{name: "documented aws example key", content: "aws_access_key_id = AKIA" + "IOSFODNN7EXAMPLE\n"},
		{name: "aws secret with the wrong length", content: "aws_secret_access_key = " + awsSecret + "A\n"},
		{name: "aws secret as a variable reference", content: "aws_secret_access_key = ${AWS_SECRET_ACCESS_KEY}\n"},
		{name: "access key lookalike with invalid alphabet", content: "id = AKIA0000111122223333\n"},
		{name: "access key glued to a longer word", content: "id = XAKIA" + gen(base32Set, 16, 22) + "\n"},

		// SG-SEC-002: true positives (and no duplicate SG-SEC-004 on assignment)
		{
			name:    "github classic token assigned to a sensitive name reports once",
			content: "GITHUB_TOKEN: " + ghToken + "\n",
			want:    []want{secretWant(RuleGitToken, 1, ghToken)},
		},
		{
			name:    "github fine-grained token",
			content: "url = https://x:" + ghPAT + "@example.org\n",
			want:    []want{secretWant(RuleGitToken, 1, ghPAT)},
		},
		{
			name:    "gitlab personal access token",
			content: "CI_TOKEN=" + glToken + "\n",
			want:    []want{secretWant(RuleGitToken, 1, glToken)},
		},
		// SG-SEC-002: true negatives
		{name: "github token one character short", content: "t = " + ghToken[:len(ghToken)-1] + "\n"},
		{name: "github token that is a placeholder", content: "t = ghp_" + strings.Repeat("x", 36) + "\n"},
		{name: "unknown github prefix", content: "t = ghx_" + gen(alnum, 36, 31) + "\n"},
		{name: "token glued to a longer word", content: "t = zgh" + "p_" + gen(alnum, 36, 32) + "\n"},

		// SG-SEC-003: true positives
		{
			name:    "rsa private key block",
			content: "key:\n" + pemHeader("RSA ") + "\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
			want:    []want{{rule: RulePrivateKey, line: 2, at: pemHeader("RSA "), snippet: pemHeader("RSA ")}},
		},
		{
			name:    "openssh private key",
			content: pemHeader("OPENSSH ") + "\nb3BlbnNzaC1rZXktdjEAAAAA\n",
			want:    []want{{rule: RulePrivateKey, line: 1, at: pemHeader("OPENSSH "), snippet: pemHeader("OPENSSH ")}},
		},
		{
			name:    "pkcs8 key without an algorithm prefix",
			content: pemHeader("") + "\nMIIEvQIBADANBg\n",
			want:    []want{{rule: RulePrivateKey, line: 1, at: pemHeader(""), snippet: pemHeader("")}},
		},
		{
			name:    "pgp private key block",
			content: "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nlQdGBF\n",
			want:    []want{{rule: RulePrivateKey, line: 1, at: "-----BEGIN PGP", snippet: "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----"}},
		},
		{
			name:    "pretty printed gcp service account json",
			content: "{\n  \"type\": \"service_account\",\n  \"project_id\": \"demo\",\n  \"private_key\": \"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\"\n}\n",
			want:    []want{{rule: RulePrivateKey, line: 4, at: `"private_` + `key"`, snippet: `"private_` + `key": <redacted>`}},
		},
		{
			name:    "minified gcp service account json whose key embeds a pem header reports once",
			content: `{"type":"service_` + `account","private_` + `key":"` + pemHeader("") + `\nMIIE\n"}` + "\n",
			want:    []want{{rule: RulePrivateKey, line: 1, at: pemHeader(""), snippet: pemHeader("")}},
		},
		// SG-SEC-003: true negatives
		{name: "public key block", content: "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq\n"},
		{name: "certificate block", content: "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+g\n"},
		{name: "service account marker without a private key", content: "{\"type\": \"service_account\", \"client_email\": \"a@b.c\"}\n"},
		{name: "private key field without the service account marker", content: "{\"private_key\": \"abc\"}\n"},

		// SG-SEC-004: true positives
		{
			name:    "stripe live secret key",
			content: "stripe = \"" + stripeKey + "\"\n",
			want:    []want{secretWant(RuleAPISecret, 1, stripeKey)},
		},
		{
			name:    "slack token assigned to a sensitive name reports once",
			content: "SLACK_TOKEN=" + slackTok + "\n",
			want:    []want{secretWant(RuleAPISecret, 1, slackTok)},
		},
		{
			name:    "contextual base64 secret in yaml",
			content: "service:\n  api_key: " + b64Value + "\n",
			want:    []want{secretWant(RuleAPISecret, 2, b64Value)},
		},
		{
			name:    "contextual hex secret in env file",
			content: "DB_PASSWORD=" + hexValue + "\n",
			want:    []want{secretWant(RuleAPISecret, 1, hexValue)},
		},
		{
			name:    "contextual secret in quoted json with a trailing comma",
			content: "{\"client_secret\": \"" + b64Value + "\",}\n",
			want:    []want{secretWant(RuleAPISecret, 1, b64Value)},
		},
		// SG-SEC-004: true negatives
		{name: "stripe test key is not live", content: "k = " + "sk_te" + "st_" + gen(alnum, 24, 41) + "\n"},
		{name: "placeholder api key", content: "api_key: your_api_key_here_1234567\n"},
		{name: "changeme password", content: "password: changeme\n"},
		{name: "environment variable reference", content: "token: ${GITHUB_TOKEN}\n"},
		{name: "template expression", content: "password: {{ .Values.password }}\n"},
		{name: "env lookup call", content: "api_key = os.Getenv(\"API_KEY_VALUE_123\")\n"},
		{name: "short value", content: "secret: abc123\n"},
		{name: "url value", content: "auth_url: https://login.corp.io/oauth2/v1/authorize?client=abc123def456\n"},
		{name: "uuid value", content: "auth_id: 123e4567-e89b-12d3-a456-426614174000\n"}, // secguard:ignore SG-SEC-004 the escaped newline makes this look like a token
		{name: "kebab case name without digits", content: "secret_name: my-super-secret-name-value\n"},
		{name: "file path value", content: "private_key_path: /etc/ssl/private/server-key-2024.pem\n"},
		{name: "low entropy value", content: "token: abababab1212121212ababab\n"},

		// SG-SEC-005: true positives
		{
			name:    "postgres uri with password",
			content: "DATABASE_URL=" + dbURI("postgres", "app", dbPass, "db:5432/app") + "\n",
			want: []want{{
				rule: RuleDatabaseCredential, line: 1, at: "postgres://", leak: dbPass,
				snippet: "postgres://app:****@db:5432",
			}},
		},
		{
			name:    "mongodb srv uri",
			content: "uri: \"" + dbURI("mongodb+srv", "svc", dbPass, "cluster0.mongodb.net/prod") + "\"\n",
			want: []want{{
				rule: RuleDatabaseCredential, line: 1, at: "mongodb+srv://", leak: dbPass,
				snippet: "mongodb+srv://svc:****@cluster0.mongodb.net",
			}},
		},
		{
			name:    "redis uri with empty user name",
			content: "cache = " + dbURI("redis", "", dbPass, "cache:6379/0") + "\n",
			want: []want{{
				rule: RuleDatabaseCredential, line: 1, at: "redis://", leak: dbPass,
				snippet: "redis://:****@cache:6379",
			}},
		},
		{
			name:    "amqps uri",
			content: dbURI("amqps", "mq", dbPass, "broker:5671") + "\n",
			want: []want{{
				rule: RuleDatabaseCredential, line: 1, at: "amqps://", leak: dbPass,
				snippet: "amqps://mq:****@broker:5671",
			}},
		},
		// SG-SEC-005: true negatives
		{name: "uri without a password", content: "url: postgres://app@db:5432/app\n"},
		{name: "uri with an empty password", content: "url: postgres://app:@db:5432/app\n"},
		{name: "uri with a variable password", content: "url: postgres://app:$DB_PASS@db:5432/app\n"},
		{name: "uri with a braced variable password fails url validation", content: "url: postgres://app:${DB_PASS}@db:5432/app\n"},
		{name: "uri with a placeholder password", content: "url: postgres://app:changeme@db:5432/app\n"},
		{name: "uri with an angle bracket placeholder", content: "url: postgres://user:<password>@host/db\n"},
		{name: "unsupported scheme", content: "url: http://user:" + dbPass + "@host/\n"},

		// mixed content
		{name: "empty file", content: ""},
		{
			name:    "multiple findings across lines keep their own line numbers",
			content: "a = 1\n" + "t = " + ghToken + "\n\n" + "u = " + dbURI("mysql", "root", dbPass, "h/db") + "\n",
			want: []want{
				secretWant(RuleGitToken, 2, ghToken),
				{rule: RuleDatabaseCredential, line: 4, at: "mysql://", leak: dbPass, snippet: "mysql://root:****@h"},
			},
		},
		{
			name:    "non ascii text before the secret shifts the column by code points",
			content: "ключ → " + ghToken + "\n",
			want:    []want{secretWant(RuleGitToken, 1, ghToken)},
		},
	}

	for _, tt := range tests {
		for _, eol := range []struct{ name, sep string }{{"lf", "\n"}, {"crlf", "\r\n"}} {
			t.Run(tt.name+"/"+eol.name, func(t *testing.T) {
				t.Parallel()
				content := strings.ReplaceAll(tt.content, "\n", eol.sep)
				got := analyze(t, "dir/file.txt", content)
				assertFindings(t, content, got, tt.want)
			})
		}
	}
}

func assertFindings(t *testing.T, content string, got []rules.Finding, wants []want) {
	t.Helper()

	if len(got) != len(wants) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(wants), got)
	}
	lines := splitLines(content)
	for i, w := range wants {
		f := got[i]
		if f.RuleID != w.rule || f.Location.StartLine != w.line || f.Location.EndLine != w.line {
			t.Errorf("finding %d = %s at line %d-%d, want %s at line %d", i, f.RuleID, f.Location.StartLine, f.Location.EndLine, w.rule, w.line)
			continue
		}
		lineText := lines[w.line-1].Text
		idx := strings.Index(lineText, w.at)
		if idx < 0 {
			t.Fatalf("test bug: %q not found on line %d", w.at, w.line)
		}
		wantCol := utf8.RuneCountInString(lineText[:idx]) + 1
		if f.Location.StartColumn != wantCol {
			t.Errorf("finding %d column = %d, want %d", i, f.Location.StartColumn, wantCol)
		}
		if f.Location.EndColumn <= f.Location.StartColumn {
			t.Errorf("finding %d has an empty region: %+v", i, f.Location)
		}
		if f.Location.Path != "dir/file.txt" {
			t.Errorf("finding %d path = %q", i, f.Location.Path)
		}
		if f.Snippet != w.snippet {
			t.Errorf("finding %d snippet = %q, want %q", i, f.Snippet, w.snippet)
		}
		if f.Severity != NewAnalyzer().severity[w.rule] || !f.Severity.Valid() {
			t.Errorf("finding %d severity = %v", i, f.Severity)
		}
		if !fingerprintRE.MatchString(f.Fingerprint) {
			t.Errorf("finding %d fingerprint = %q, want 32 hex digits", i, f.Fingerprint)
		}
		if w.leak != "" {
			for field, text := range map[string]string{"snippet": f.Snippet, "message": f.Message, "fingerprint": f.Fingerprint} {
				if strings.Contains(text, w.leak) {
					t.Errorf("finding %d leaks the secret in %s: %q", i, field, text)
				}
			}
		}
	}
}

var fingerprintRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestAnalyzeMultiKeyFingerprintsDiffer(t *testing.T) {
	t.Parallel()

	content := pemHeader("RSA ") + "\nAAAA1111\n" + pemHeader("RSA ") + "\nBBBB2222\n"
	got := analyze(t, "keys.pem", content)
	if len(got) != 2 {
		t.Fatalf("findings = %d, want 2", len(got))
	}
	if got[0].Fingerprint == got[1].Fingerprint {
		t.Error("two different keys with the same header share a fingerprint")
	}
}

func TestFingerprintIsLineIndependent(t *testing.T) {
	t.Parallel()

	a := analyze(t, "f.txt", "t = "+ghToken+"\n")
	b := analyze(t, "f.txt", "\n\n\nt = "+ghToken+"\n")
	if len(a) != 1 || len(b) != 1 || a[0].Fingerprint != b[0].Fingerprint {
		t.Errorf("fingerprint changed when the line moved: %+v vs %+v", a, b)
	}
	c := analyze(t, "other.txt", "t = "+ghToken+"\n")
	if a[0].Fingerprint == c[0].Fingerprint {
		t.Error("fingerprint ignores the path")
	}
}

func TestAnalyzeStopsOnCanceledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	file := &rules.SourceFile{RelPath: "a.txt", Lines: splitLines("t = " + ghToken + "\n")}
	if _, err := NewAnalyzer().Analyze(ctx, file); err == nil {
		t.Error("Analyze ignored a canceled context")
	}
}

func TestApplies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "source file", path: "src/main.go", want: true},
		{name: "env file", path: ".env", want: true},
		{name: "go.sum", path: "go.sum", want: false},
		{name: "nested go.sum", path: "a/b/go.sum", want: false},
		{name: "package-lock", path: "web/package-lock.json", want: false},
		{name: "pnpm lock", path: "pnpm-lock.yaml", want: false},
		{name: "yarn lock", path: "yarn.lock", want: false},
		{name: "generic lock suffix", path: "Cargo.lock", want: false},
		{name: "minified js", path: "static/app.min.js", want: false},
		{name: "minified css", path: "static/site.min.css", want: false},
		{name: "case-insensitive lockfile", path: "Yarn.LOCK", want: false},
		{name: "ordinary js", path: "static/app.js", want: true},
		{name: "name containing min but not minified", path: "admin.js", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := NewAnalyzer().Applies(tt.path); got != tt.want {
				t.Errorf("Applies(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestRulesMetadata(t *testing.T) {
	t.Parallel()

	got := NewAnalyzer().Rules()
	var ids []string
	for _, m := range got {
		ids = append(ids, m.ID)
		if m.Name == "" || m.Title == "" || m.Description == "" || m.Remediation == "" || m.HelpURI == "" ||
			len(m.CWE) == 0 || m.Category != "secrets" || m.Precision == "" || !m.Severity.Valid() {
			t.Errorf("incomplete metadata: %+v", m)
		}
	}
	wantIDs := []string{"SG-SEC-001", "SG-SEC-002", "SG-SEC-003", "SG-SEC-004", "SG-SEC-005"}
	if !reflect.DeepEqual(ids, wantIDs) {
		t.Errorf("rule ids = %v, want %v", ids, wantIDs)
	}

	// Pinned to the PLAN.md catalog so drift fails the build.
	pinned := []struct {
		id, title, cwe, precision string
		severity                  rules.Severity
	}{
		{"SG-SEC-001", "AWS access key", "CWE-798", "very-high", rules.SeverityCritical},
		{"SG-SEC-002", "GitHub or GitLab token", "CWE-798", "very-high", rules.SeverityCritical},
		{"SG-SEC-003", "Private key material", "CWE-321", "high", rules.SeverityCritical},
		{"SG-SEC-004", "Hardcoded API secret or high-entropy credential", "CWE-798", "medium", rules.SeverityHigh},
		{"SG-SEC-005", "Credentials in database connection URI", "CWE-798", "high", rules.SeverityHigh},
	}
	for i, p := range pinned {
		m := got[i]
		if m.ID != p.id || m.Title != p.title || m.Severity != p.severity || m.Precision != p.precision ||
			!reflect.DeepEqual(m.CWE, []string{p.cwe}) {
			t.Errorf("metadata[%d] = %+v, want %+v", i, m, p)
		}
	}

	got[0].ID = "mutated"
	if NewAnalyzer().Rules()[0].ID == "mutated" {
		t.Error("Rules exposes internal state")
	}
}

func TestHasPrivateKeyHeader(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data string
		want bool
	}{
		{name: "rsa header", data: pemHeader("RSA ") + "\n", want: true},
		{name: "header after other text", data: "x\n" + pemHeader("EC ") + "\n", want: true},
		{name: "public key", data: "-----BEGIN PUBLIC KEY-----\n", want: false},
		{name: "empty", data: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := HasPrivateKeyHeader([]byte(tt.data)); got != tt.want {
				t.Errorf("HasPrivateKeyHeader = %v, want %v", got, tt.want)
			}
		})
	}
}
