package rulekit

import (
	"errors"
	"reflect"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

func TestColumn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		text   string
		offset int
		want   int
	}{
		{name: "start of line", text: "abc", offset: 0, want: 1},
		{name: "ascii offset", text: "abc", offset: 2, want: 3},
		{name: "counts code points not bytes", text: "ключ=1", offset: len("ключ="), want: 6},
		{name: "offset past the end is clamped", text: "ab", offset: 99, want: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Column(tt.text, tt.offset); got != tt.want {
				t.Errorf("Column(%q, %d) = %d, want %d", tt.text, tt.offset, got, tt.want)
			}
		})
	}
}

func TestSpan(t *testing.T) {
	t.Parallel()

	got := Span(7, "ключ = 1", len("ключ = "), len("ключ = 1"))
	want := rules.Location{StartLine: 7, StartColumn: 8, EndLine: 7, EndColumn: 9}
	if got != want {
		t.Errorf("Span = %+v, want %+v", got, want)
	}
}

func TestJoinProblems(t *testing.T) {
	t.Parallel()

	if err := JoinProblems(nil); err != nil {
		t.Errorf("JoinProblems(nil) = %v, want nil", err)
	}
	err := JoinProblems([]string{"a", "b"})
	if err == nil || err.Error() != "a; b" {
		t.Errorf("JoinProblems = %v, want %q", err, "a; b")
	}
	if errors.Unwrap(err) != nil {
		t.Errorf("JoinProblems wraps another error")
	}
}

func TestSet(t *testing.T) {
	t.Parallel()

	set := NewSet([]rules.RuleMetadata{
		{ID: "SG-TST-001", Severity: rules.SeverityHigh},
		{ID: "SG-TST-002", Severity: rules.SeverityLow},
	})

	got := set.Rules()
	if len(got) != 2 || got[0].ID != "SG-TST-001" {
		t.Fatalf("Rules = %+v", got)
	}
	got[0].ID = "mutated"
	if set.Rules()[0].ID != "SG-TST-001" {
		t.Error("Rules exposes internal state")
	}

	loc := rules.Location{StartLine: 3, StartColumn: 1, EndLine: 3, EndColumn: 5}
	f := set.Finding("SG-TST-002", "dir/file.conf", loc, "message", "match")
	if f.RuleID != "SG-TST-002" || f.Severity != rules.SeverityLow || f.Message != "message" || f.Snippet != "" {
		t.Errorf("finding = %+v", f)
	}
	if f.Location.Path != "dir/file.conf" || f.Location.StartLine != 3 || f.Location.EndColumn != 5 {
		t.Errorf("location = %+v", f.Location)
	}
	if len(f.Fingerprint) != 32 {
		t.Errorf("fingerprint = %q", f.Fingerprint)
	}
	other := set.Finding("SG-TST-002", "dir/file.conf", loc, "message", "other match")
	moved := set.Finding("SG-TST-002", "dir/file.conf", rules.Location{StartLine: 90}, "message", "match")
	if other.Fingerprint == f.Fingerprint || !reflect.DeepEqual(moved.Fingerprint, f.Fingerprint) {
		t.Error("fingerprint must depend on the match and not on the line")
	}
}
