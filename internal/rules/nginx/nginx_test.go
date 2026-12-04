package nginx

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/ruletest"
)

func analyze(t *testing.T, content string) ([]rules.Finding, error) {
	t.Helper()
	return NewAnalyzer().Analyze(context.Background(), ruletest.File("nginx.conf", content))
}

func lines(l ...string) string { return strings.Join(l, "\n") + "\n" }

func hits(findings []rules.Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, fmt.Sprintf("%s@%d:%d", f.RuleID, f.Location.StartLine, f.Location.StartColumn))
	}
	return out
}

func TestRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		want    []string
	}{
		// SG-NGX-001
		{name: "explicit server_tokens on", content: lines("server_tokens on;"), want: []string{"SG-NGX-001@1:1"}},
		{name: "explicit server_tokens on inside a server block", content: lines("http {", "  server_tokens off;", "  server {", "    server_tokens on;", "  }", "}"), want: []string{"SG-NGX-001@4:5"}},
		{name: "http block without server_tokens", content: lines("events {}", "http {", "  server {", "    listen 80;", "  }", "}"), want: []string{"SG-NGX-001@2:1"}},
		{name: "second http block without server_tokens", content: lines("http {", "  server_tokens off;", "}", "http {", "}"), want: []string{"SG-NGX-001@4:1"}},
		{name: "explicit on is not reported twice for the http block", content: lines("http {", "  server_tokens on;", "}"), want: []string{"SG-NGX-001@2:3"}},
		{name: "server_tokens off in http", content: lines("http {", "  server_tokens off;", "}")},
		{name: "server_tokens off nested in a server block", content: lines("http {", "  server {", "    server_tokens off;", "  }", "}")},
		{name: "snippet without an http block and no directive", content: lines("server {", "  listen 80;", "}")},
		{name: "server_tokens in a comment is ignored", content: lines("http {", "  # server_tokens off;", "}"), want: []string{"SG-NGX-001@1:1"}},
		{name: "server_tokens off inside a quoted string is ignored", content: lines("http {", `  add_header X-Note "server_tokens off;";`, "}"), want: []string{"SG-NGX-001@1:1"}},
		{name: "directive name is case-insensitive", content: lines("SERVER_TOKENS on;"), want: []string{"SG-NGX-001@1:1"}},
		{name: "flag value ON is case-insensitive", content: lines("server_tokens ON;"), want: []string{"SG-NGX-001@1:1"}},
		{name: "flag value OFF satisfies the http block", content: lines("http {", "  server_tokens OFF;", "}")},
		{name: "autoindex ON is case-insensitive", content: lines("autoindex ON;"), want: []string{"SG-NGX-002@1:1"}},

		// SG-NGX-002
		{name: "autoindex on in a location", content: lines("server {", "  location /files/ {", "    autoindex on;", "  }", "}"), want: []string{"SG-NGX-002@3:5"}},
		{name: "autoindex on at top level", content: lines("autoindex on;"), want: []string{"SG-NGX-002@1:1"}},
		{name: "autoindex off", content: lines("server {", "  autoindex off;", "}")},
		{name: "autoindex_exact_size is a different directive", content: lines("autoindex_exact_size on;")},
		{name: "autoindex on after a comment on the same line", content: lines("autoindex on; # listing for the mirror"), want: []string{"SG-NGX-002@1:1"}},
		{name: "commented autoindex", content: lines("# autoindex on;")},

		// SG-NGX-003
		{name: "TLSv1 enabled", content: lines("ssl_protocols TLSv1 TLSv1.2;"), want: []string{"SG-NGX-003@1:1"}},
		{name: "SSLv3 enabled", content: lines("server {", "  ssl_protocols SSLv3 TLSv1.2 TLSv1.3;", "}"), want: []string{"SG-NGX-003@2:3"}},
		{name: "TLSv1.1 enabled", content: lines("ssl_protocols TLSv1.1 TLSv1.2;"), want: []string{"SG-NGX-003@1:1"}},
		{name: "SSLv2 enabled", content: lines("ssl_protocols SSLv2;"), want: []string{"SG-NGX-003@1:1"}},
		{name: "directive spanning lines", content: lines("ssl_protocols", "  TLSv1.2", "  TLSv1;"), want: []string{"SG-NGX-003@1:1"}},
		{name: "modern protocols only", content: lines("ssl_protocols TLSv1.2 TLSv1.3;")},
		{name: "TLSv1.2 is not a prefix match for TLSv1", content: lines("ssl_protocols TLSv1.2;")},
		{name: "lower-case token is not an exact match", content: lines("ssl_protocols tlsv1;")},
		{name: "ssl_protocols in a comment", content: lines("# ssl_protocols TLSv1;")},

		// combined
		{name: "several rules in one file", content: lines("http {", "  autoindex on;", "  ssl_protocols TLSv1;", "}"), want: []string{"SG-NGX-001@1:1", "SG-NGX-002@2:3", "SG-NGX-003@3:3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, eol := range []string{"\n", "\r\n"} {
				got, err := analyze(t, strings.ReplaceAll(tt.content, "\n", eol))
				if err != nil {
					t.Fatalf("Analyze error: %v", err)
				}
				sortHits(got)
				if !reflect.DeepEqual(hits(got), tt.want) {
					t.Errorf("eol %q: findings = %v, want %v", eol, hits(got), tt.want)
				}
			}
		})
	}
}

// sortHits orders findings by position, matching the engine's output order.
func sortHits(f []rules.Finding) {
	for i := 1; i < len(f); i++ {
		for j := i; j > 0 && f[j].Location.StartLine < f[j-1].Location.StartLine; j-- {
			f[j], f[j-1] = f[j-1], f[j]
		}
	}
}

func TestParserHandlesQuotingAndNesting(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		want    []string
	}{
		{
			name:    "braces and semicolons inside quotes are not structure",
			content: lines(`add_header X-Test "a { b; c }";`, "autoindex on;"),
			want:    []string{"SG-NGX-002@2:1"},
		},
		{
			name:    "single quoted string with an escaped quote",
			content: lines(`log_format main 'it\'s; fine {';`, "autoindex on;"),
			want:    []string{"SG-NGX-002@2:1"},
		},
		{
			name:    "double quoted string with an escaped quote",
			content: lines(`return 200 "say \"hi\"; {";`, "autoindex on;"),
			want:    []string{"SG-NGX-002@2:1"},
		},
		{
			name:    "quoted directive name arguments keep their text",
			content: lines(`ssl_protocols "TLSv1" "TLSv1.2";`),
			want:    []string{"SG-NGX-003@1:1"},
		},
		{
			name:    "variable with braces is part of the word",
			content: lines(`set $x ${host}suffix;`, "autoindex on;"),
			want:    []string{"SG-NGX-002@2:1"},
		},
		{
			name:    "comments between tokens and at end of line",
			content: lines("server # trailing", "{ # open", "  autoindex # why", "    on; # done", "}"),
			want:    []string{"SG-NGX-002@3:3"},
		},
		{
			name:    "deeply nested blocks",
			content: lines("http {", "  server {", "    location / {", "      if ($x) {", "        autoindex on;", "      }", "    }", "  }", "}"),
			want:    []string{"SG-NGX-001@1:1", "SG-NGX-002@5:9"},
		},
		{
			name:    "empty blocks and stray semicolon-free blocks",
			content: lines("events {}", "map $a $b {", "  default 1;", "}", "autoindex on;"),
			want:    []string{"SG-NGX-002@5:1"},
		},
		{
			name:    "unicode before the directive shifts the column by code points",
			content: "set $x \"ключ\"; autoindex on;\n",
			want:    []string{"SG-NGX-002@1:16"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := analyze(t, tt.content)
			if err != nil {
				t.Fatalf("Analyze error: %v", err)
			}
			sortHits(got)
			if !reflect.DeepEqual(hits(got), tt.want) {
				t.Errorf("findings = %v, want %v", hits(got), tt.want)
			}
		})
	}
}

func TestFindingSpan(t *testing.T) {
	t.Parallel()

	got, err := analyze(t, lines("server {", "  ssl_protocols TLSv1 TLSv1.2;", "}"))
	if err != nil || len(got) != 1 {
		t.Fatalf("findings = %+v, err = %v", got, err)
	}
	want := rules.Location{Path: "nginx.conf", StartLine: 2, StartColumn: 3, EndLine: 2, EndColumn: 30}
	if got[0].Location != want {
		t.Errorf("location = %+v, want %+v", got[0].Location, want)
	}
	if got[0].Message != "ssl_protocols enables deprecated TLSv1" || len(got[0].Fingerprint) != 32 {
		t.Errorf("finding = %+v", got[0])
	}
}

func TestMalformedInputProducesDiagnostics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		wantErr string
		want    []string
	}{
		{name: "unterminated string", content: lines("autoindex on;", `add_header X "oops;`), wantErr: "line 2: unterminated quoted string", want: []string{"SG-NGX-002@1:1"}},
		{name: "missing closing brace", content: lines("server {", "  autoindex on;"), wantErr: `expecting "}"`, want: []string{"SG-NGX-002@2:3"}},
		{name: "stray closing brace", content: lines("autoindex on;", "}"), wantErr: `line 2: unexpected "}"`, want: []string{"SG-NGX-002@1:1"}},
		{name: "missing semicolon before a brace", content: lines("server {", "  autoindex on", "}"), wantErr: `line 2: directive "autoindex" is missing a semicolon`, want: []string{"SG-NGX-002@2:3"}},
		{name: "missing final semicolon", content: lines("autoindex on"), wantErr: `directive "autoindex" is not terminated`, want: []string{"SG-NGX-002@1:1"}},
		{name: "stray semicolon", content: lines(";", "autoindex on;"), wantErr: `line 1: unexpected ";"`, want: []string{"SG-NGX-002@2:1"}},
		{name: "stray opening brace", content: lines("{", "}"), wantErr: `line 1: unexpected "{"`},
		{name: "nesting beyond the limit", content: strings.Repeat("a {", maxDepth+5), wantErr: "nested too deeply"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := analyze(t, tt.content)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), "\n") {
				t.Errorf("diagnostic spans several lines: %q", err)
			}
			sortHits(got)
			if !reflect.DeepEqual(hits(got), tt.want) {
				t.Errorf("findings = %v, want %v", hits(got), tt.want)
			}
		})
	}
}

func TestEmptyAndCommentOnlyFiles(t *testing.T) {
	t.Parallel()

	for _, content := range []string{"", "\n", "# nothing here\n", "   \n\t\n"} {
		got, err := analyze(t, content)
		if err != nil || len(got) != 0 {
			t.Errorf("content %q: findings = %v, err = %v", content, hits(got), err)
		}
	}
}

func TestApplies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want bool
	}{
		{"nginx.conf", true}, {"etc/nginx/nginx.conf", true}, {"NGINX.CONF", true},
		{"conf.d/default.conf", true}, {"etc/nginx/conf.d/app.conf", true},
		{"sites-available/site.conf", true}, {"sites-enabled/site.conf", true},
		{"nginx/snippets/ssl.conf", true}, {"deploy/nginx/deep/er/x.conf", true},
		{"conf.d/default", false}, {"sites-enabled/site", false}, {"other/app.conf", false},
		{"app.conf", false}, {"nginx/readme.md", false}, {"conf.d.bak/app.conf", false},
	}
	for _, tt := range tests {
		if got := NewAnalyzer().Applies(tt.path); got != tt.want {
			t.Errorf("Applies(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestRulesMetadata(t *testing.T) {
	t.Parallel()

	pinned := []struct {
		id, title, cwe string
		severity       rules.Severity
	}{
		{"SG-NGX-001", "Server version disclosure", "CWE-200", rules.SeverityLow},
		{"SG-NGX-002", "Directory listing enabled", "CWE-548", rules.SeverityMedium},
		{"SG-NGX-003", "Deprecated TLS protocol enabled", "CWE-327", rules.SeverityMedium},
	}
	got := NewAnalyzer().Rules()
	if len(got) != len(pinned) {
		t.Fatalf("got %d rules, want %d", len(got), len(pinned))
	}
	for i, p := range pinned {
		m := got[i]
		if m.ID != p.id || m.Title != p.title || m.Severity != p.severity || m.Category != "nginx" ||
			!reflect.DeepEqual(m.CWE, []string{p.cwe}) || m.Name == "" || m.Description == "" || m.Remediation == "" ||
			m.HelpURI == "" || m.Precision == "" {
			t.Errorf("metadata[%d] = %+v, want %+v", i, m, p)
		}
	}
}

func TestAnalyzeStopsOnCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewAnalyzer().Analyze(ctx, ruletest.File("nginx.conf", "autoindex on;\n")); err == nil {
		t.Error("Analyze ignored a canceled context")
	}
}
