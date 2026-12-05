package ignore

import (
	"reflect"
	"strings"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

func toLines(text string) []rules.Line {
	parts := strings.Split(text, "\n")
	lines := make([]rules.Line, len(parts))
	for i, p := range parts {
		lines[i] = rules.Line{Number: i + 1, Text: strings.TrimSuffix(p, "\r")}
	}
	return lines
}

func TestIsBuiltinExcludedDir(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		dir  string
		want bool
	}{
		{name: "git", dir: ".git", want: true},
		{name: "node_modules", dir: "node_modules", want: true},
		{name: "vendor", dir: "vendor", want: true},
		{name: "dist", dir: "dist", want: true},
		{name: "idea", dir: ".idea", want: true},
		{name: "vscode", dir: ".vscode", want: true},
		{name: "pycache", dir: "__pycache__", want: true},
		{name: "case-insensitive match", dir: "Node_Modules", want: true},
		{name: "ordinary directory", dir: "src", want: false},
		{name: "name that merely contains a built-in", dir: "vendors", want: false},
		{name: "empty name", dir: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsBuiltinExcludedDir(tt.dir); got != tt.want {
				t.Errorf("IsBuiltinExcludedDir(%q) = %v, want %v", tt.dir, got, tt.want)
			}
		})
	}
}

func TestParseSuppressions(t *testing.T) {
	t.Parallel()

	known := func(id string) bool { return strings.HasPrefix(id, "SG-SEC-00") }
	all := []string{}

	tests := []struct {
		name      string
		text      string
		want      map[int][]string
		wantDiags int
	}{
		{
			name: "inline directive suppresses all rules on its line",
			text: "token = abc # secguard:ignore",
			want: map[int][]string{1: all},
		},
		{
			name: "inline directive with specific rule ids",
			text: "token = abc # secguard:ignore SG-SEC-004,SG-SEC-005",
			want: map[int][]string{1: {"SG-SEC-004", "SG-SEC-005"}},
		},
		{
			name: "spaces around commas are tolerated",
			text: "x # secguard:ignore SG-SEC-004 , SG-SEC-005",
			want: map[int][]string{1: {"SG-SEC-004", "SG-SEC-005"}},
		},
		{
			name: "rule ids are normalized to upper case",
			text: "x # secguard:ignore sg-sec-004",
			want: map[int][]string{1: {"SG-SEC-004"}},
		},
		{
			name: "justification text after the marker suppresses all rules",
			text: "x # secguard:ignore test fixture only",
			want: map[int][]string{1: all},
		},
		{
			name: "justification after an id list is not read as ids",
			text: "x # secguard:ignore SG-SEC-004 because this is a fixture",
			want: map[int][]string{1: {"SG-SEC-004"}},
		},
		{
			name: "directive-only line applies to the next non-empty line",
			text: "# secguard:ignore SG-SEC-004\n\n   \nsecret = abc\nother",
			want: map[int][]string{4: {"SG-SEC-004"}},
		},
		{
			name: "directive-only line without rules applies to all on the next line",
			text: "// secguard:ignore\ncode()",
			want: map[int][]string{2: all},
		},
		{
			name: "directive-only line at end of file applies to nothing",
			text: "code()\n# secguard:ignore\n\n",
			want: nil,
		},
		{
			name: "double dash leader",
			text: "SELECT 1 -- secguard:ignore",
			want: map[int][]string{1: all},
		},
		{
			name: "semicolon leader",
			text: "key=value ; secguard:ignore",
			want: map[int][]string{1: all},
		},
		{
			name: "c block comment leader",
			text: "int x; /* secguard:ignore SG-SEC-004 */",
			want: map[int][]string{1: {"SG-SEC-004"}},
		},
		{
			name: "html comment leader closed without a space",
			text: "<p>x</p> <!-- secguard:ignore SG-SEC-004-->",
			want: map[int][]string{1: {"SG-SEC-004"}},
		},
		{
			name: "marker without a comment leader is not a directive",
			text: "the word secguard:ignore appears in prose",
			want: nil,
		},
		{
			name:      "unknown rule id produces a diagnostic and no suppression",
			text:      "x # secguard:ignore SG-SEC-099",
			want:      nil,
			wantDiags: 1,
		},
		{
			name:      "mistyped id with underscores is reported, not treated as suppress-all",
			text:      "x # secguard:ignore SG_SEC_004",
			want:      nil,
			wantDiags: 1,
		},
		{
			name:      "known ids survive next to an unknown one",
			text:      "x # secguard:ignore SG-SEC-004,SG-SEC-099",
			want:      map[int][]string{1: {"SG-SEC-004"}},
			wantDiags: 1,
		},
		{
			name: "inline and next-line directives on one target merge ids",
			text: "# secguard:ignore SG-SEC-004\nx # secguard:ignore SG-SEC-005",
			want: map[int][]string{2: {"SG-SEC-004", "SG-SEC-005"}},
		},
		{
			name: "a suppress-all directive wins over specific ids on the same line",
			text: "# secguard:ignore\nx # secguard:ignore SG-SEC-004",
			want: map[int][]string{2: all},
		},
		{
			name: "specific ids after suppress-all keep suppress-all",
			text: "# secguard:ignore SG-SEC-004\nx # secguard:ignore",
			want: map[int][]string{2: all},
		},
		{
			name: "crlf line endings give the same result",
			text: "# secguard:ignore SG-SEC-004\r\nsecret = abc\r\n",
			want: map[int][]string{2: {"SG-SEC-004"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, diags := ParseSuppressions("a/file.txt", toLines(tt.text), known)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("suppressions = %#v, want %#v", got, tt.want)
			}
			if len(diags) != tt.wantDiags {
				t.Fatalf("diagnostics = %v, want %d", diags, tt.wantDiags)
			}
			for _, d := range diags {
				if d.Path != "a/file.txt" || d.Level != "warning" || !strings.Contains(d.Message, "unknown rule id") {
					t.Errorf("unexpected diagnostic: %+v", d)
				}
			}
		})
	}
}

func TestParseSuppressionsNilKnownAcceptsAnyID(t *testing.T) {
	t.Parallel()

	got, diags := ParseSuppressions("f", toLines("x # secguard:ignore SG-ANY-123"), nil)
	if len(diags) != 0 {
		t.Fatalf("diagnostics = %v, want none", diags)
	}
	if want := map[int][]string{1: {"SG-ANY-123"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("suppressions = %#v, want %#v", got, want)
	}
}

func TestSuppressed(t *testing.T) {
	t.Parallel()

	supp := map[int][]string{
		1: {},
		2: {"SG-SEC-004"},
	}
	tests := []struct {
		name string
		supp map[int][]string
		line int
		rule string
		want bool
	}{
		{name: "empty list suppresses every rule", supp: supp, line: 1, rule: "SG-DCK-001", want: true},
		{name: "listed rule is suppressed", supp: supp, line: 2, rule: "SG-SEC-004", want: true},
		{name: "match ignores case", supp: supp, line: 2, rule: "sg-sec-004", want: true},
		{name: "unlisted rule is not suppressed", supp: supp, line: 2, rule: "SG-SEC-005", want: false},
		{name: "line without directive", supp: supp, line: 3, rule: "SG-SEC-004", want: false},
		{name: "nil map", supp: nil, line: 1, rule: "SG-SEC-004", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Suppressed(tt.supp, tt.line, tt.rule); got != tt.want {
				t.Errorf("Suppressed(line %d, %s) = %v, want %v", tt.line, tt.rule, got, tt.want)
			}
		})
	}
}
