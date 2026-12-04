package ignore

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// directiveRE finds "secguard:ignore" after a comment leader. Group 2 holds a
// rule-ID list. Only a first token that starts with "SG-" or "SG_" counts as
// an ID, so free-text justification after the marker is never mistaken for
// one; a mistyped ID such as "SG_SEC_004" is reported instead of silently
// suppressing every rule.
var directiveRE = regexp.MustCompile(
	`(?i)(#|//|--|;|/\*|<!--)[ \t]*secguard:ignore(?:[ \t]+(sg[-_][\w-]*(?:[ \t]*,[ \t]*sg[-_][\w-]*)*))?`)

// ParseSuppressions extracts secguard:ignore directives from lines.
//
// The result maps a line number to the rule IDs suppressed there; an empty,
// non-nil slice suppresses every rule. A directive that shares a line with
// code applies to that line; a line holding only the directive applies to the
// next non-empty line. known reports whether a rule ID exists; unknown IDs
// produce a diagnostic and are not suppressed. A nil known accepts all IDs.
func ParseSuppressions(relPath string, lines []rules.Line, known func(id string) bool) (map[int][]string, []rules.Diagnostic) {
	var (
		out   map[int][]string
		diags []rules.Diagnostic
	)

	for idx, line := range lines {
		m := directiveRE.FindStringSubmatchIndex(line.Text)
		if m == nil {
			continue
		}

		var ids []string
		if m[4] >= 0 {
			for _, token := range strings.Split(line.Text[m[4]:m[5]], ",") {
				id := strings.ToUpper(strings.Trim(strings.TrimSpace(token), "-"))
				if known != nil && !known(id) {
					diags = append(diags, rules.Diagnostic{
						Path:    relPath,
						Level:   "warning",
						Message: fmt.Sprintf("line %d: unknown rule id %q in secguard:ignore directive", line.Number, id),
					})
					continue
				}
				ids = append(ids, id)
			}
			if len(ids) == 0 {
				continue
			}
		}

		target := line.Number
		if strings.TrimSpace(line.Text[:m[0]]) == "" {
			target = nextNonEmpty(lines[idx+1:])
			if target == 0 {
				continue
			}
		}

		if out == nil {
			out = make(map[int][]string)
		}
		out[target] = mergeIDs(out, target, ids)
	}
	return out, diags
}

func nextNonEmpty(lines []rules.Line) int {
	for _, l := range lines {
		if strings.TrimSpace(l.Text) != "" {
			return l.Number
		}
	}
	return 0
}

// mergeIDs combines a new directive with any existing one on the same line.
// A directive without IDs (ids == nil) suppresses everything and wins.
func mergeIDs(existing map[int][]string, line int, ids []string) []string {
	cur, found := existing[line]
	switch {
	case ids == nil:
		return []string{}
	case found && len(cur) == 0:
		return cur
	default:
		return append(cur, ids...)
	}
}

// Suppressed reports whether ruleID is suppressed on line.
func Suppressed(suppressions map[int][]string, line int, ruleID string) bool {
	ids, ok := suppressions[line]
	if !ok {
		return false
	}
	if len(ids) == 0 {
		return true
	}
	for _, id := range ids {
		if strings.EqualFold(id, ruleID) {
			return true
		}
	}
	return false
}
