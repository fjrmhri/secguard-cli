// Package rulekit holds the small helpers shared by the configuration-file
// rule packages: rule metadata lookup, locations and finding construction.
package rulekit

import (
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/secrets"
)

// Set is the metadata of the rules an analyzer owns.
type Set struct {
	meta     []rules.RuleMetadata
	severity map[string]rules.Severity
}

// NewSet returns a Set for meta.
func NewSet(meta []rules.RuleMetadata) *Set {
	sev := make(map[string]rules.Severity, len(meta))
	for _, m := range meta {
		sev[m.ID] = m.Severity
	}
	return &Set{meta: meta, severity: sev}
}

// Rules returns a copy of the metadata, in registration order.
func (s *Set) Rules() []rules.RuleMetadata {
	return append([]rules.RuleMetadata(nil), s.meta...)
}

// Finding builds a finding for ruleID. match identifies the finding for its
// fingerprint and is hashed, never emitted.
func (s *Set) Finding(ruleID, relPath string, loc rules.Location, message, match string) rules.Finding {
	loc.Path = relPath
	return rules.Finding{
		RuleID:      ruleID,
		Severity:    s.severity[ruleID],
		Message:     message,
		Location:    loc,
		Fingerprint: secrets.Fingerprint(ruleID, relPath, match),
	}
}

// Column converts a byte offset within text to a 1-based column counted in
// Unicode code points.
func Column(text string, byteOffset int) int {
	return utf8.RuneCountInString(text[:min(byteOffset, len(text))]) + 1
}

// Span returns the location of text[start:end] on a single line.
func Span(line int, text string, start, end int) rules.Location {
	return rules.Location{StartLine: line, StartColumn: Column(text, start), EndLine: line, EndColumn: Column(text, end)}
}

// JoinProblems merges parse problems into one error whose message stays on a
// single line, or returns nil when there are none.
func JoinProblems(problems []string) error {
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}
