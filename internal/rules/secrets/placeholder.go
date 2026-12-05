package secrets

import (
	"regexp"
	"strings"
)

// placeholderWords mark values that are documentation or template filler.
var placeholderWords = [...]string{
	"example", "changeme", "dummy", "placeholder", "your_", "xxx", "redacted", "sample",
}

var (
	// sensitiveNameRE matches key names that usually hold credentials.
	sensitiveNameRE = regexp.MustCompile(`(?i)(secret|token|api[_-]?key|passw(or)?d|private[_-]?key|credential|auth)`)

	numberRE = regexp.MustCompile(`^[+-]?[0-9]+([.,][0-9]+)?$`)
	uuidRE   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

	// templateRE matches "{{ x }}" style template expressions.
	templateRE = regexp.MustCompile(`\{\{[^}]*\}\}`)
	// percentVarRE matches "%NAME%" style references.
	percentVarRE = regexp.MustCompile(`^%[^%\s]+%$`)
)

// IsSensitiveName reports whether a key name (an environment variable,
// YAML key or similar) suggests that its value is a credential.
func IsSensitiveName(name string) bool {
	return sensitiveNameRE.MatchString(name)
}

// IsPlaceholder reports whether value is filler rather than a real secret:
// documentation words, repeated characters, variable references, booleans,
// pure numbers, or the documented AWS example key.
func IsPlaceholder(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return true
	}
	lower := strings.ToLower(v)

	for _, word := range placeholderWords {
		if strings.Contains(lower, word) {
			return true
		}
	}
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	if isRepetitive(v) {
		return true
	}
	if isVariableReference(v, lower) {
		return true
	}
	if lower == "true" || lower == "false" || numberRE.MatchString(v) {
		return true
	}
	return v == "AKIA"+"IOSFODNN7EXAMPLE"
}

// isRepetitive reports whether v is dominated by repeated characters: a
// unique-character ratio of at most 0.2, or a run of four identical characters.
func isRepetitive(v string) bool {
	runes := []rune(v)
	unique := make(map[rune]struct{}, len(runes))
	run := 0
	var prev rune
	for i, r := range runes {
		unique[r] = struct{}{}
		if i > 0 && r == prev {
			run++
		} else {
			run = 1
		}
		if run >= 4 {
			return true
		}
		prev = r
	}
	return float64(len(unique))/float64(len(runes)) <= 0.2
}

// isVariableReference recognizes values that name a variable instead of
// holding a secret: ${X}, $X, %X%, {{ x }}, process.env.X and os.Getenv(...).
func isVariableReference(v, lower string) bool {
	switch {
	case strings.HasPrefix(v, "${"), strings.HasPrefix(v, "$("):
		return true
	case len(v) > 1 && v[0] == '$' && (isIdentStart(v[1]) || v[1] == '{'):
		return true
	case percentVarRE.MatchString(v):
		return true
	case templateRE.MatchString(v):
		return true
	case strings.HasPrefix(lower, "process.env."), strings.HasPrefix(lower, "os.getenv("),
		strings.HasPrefix(lower, "os.environ"), strings.HasPrefix(lower, "getenv("):
		return true
	}
	return false
}

func isIdentStart(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// looksLikeNonSecret filters values that pass the entropy test but are
// structurally something else: UUIDs, URLs and file system paths.
func looksLikeNonSecret(v string) bool {
	lower := strings.ToLower(v)
	switch {
	case uuidRE.MatchString(v):
		return true
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return true
	case strings.HasPrefix(v, "/"), strings.HasPrefix(v, "./"), strings.HasPrefix(v, "../"), strings.HasPrefix(v, "~/"):
		return true
	case strings.ContainsAny(v, "(){}[]<>$"):
		return true
	}
	return false
}
