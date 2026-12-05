// Package ignore decides which paths a scan skips: built-in excluded
// directories, gitignore-syntax pattern files, --exclude patterns and inline
// secguard:ignore suppression directives.
package ignore

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// rule is one compiled gitignore pattern.
type rule struct {
	re      *regexp.Regexp
	base    string // slash-separated directory holding the pattern file; "" for the scan root
	negate  bool
	dirOnly bool
}

func (r rule) matches(rel string, isDir bool) bool {
	if r.dirOnly && !isDir {
		return false
	}
	sub := rel
	if r.base != "" {
		prefix := r.base + "/"
		if !strings.HasPrefix(rel, prefix) {
			return false
		}
		sub = rel[len(prefix):]
	}
	return r.re.MatchString(sub)
}

// parsePattern compiles one pattern line. ok is false for blank lines,
// comments and patterns that can never match.
func parsePattern(line string) (r rule, ok bool, err error) {
	line = trimTrailingSpaces(strings.TrimSuffix(line, "\r"))
	if line == "" || line[0] == '#' {
		return rule{}, false, nil
	}
	if line[0] == '!' {
		r.negate = true
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		r.dirOnly = true
		line = strings.TrimSuffix(line, "/")
	}
	anchored := strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")
	if line == "" {
		return rule{}, false, nil
	}

	expr := translate([]rune(line), anchored)
	re, err := regexp.Compile(expr)
	if err != nil {
		return rule{}, false, fmt.Errorf("pattern %q: %w", line, err)
	}
	r.re = re
	return r, true, nil
}

// trimTrailingSpaces removes unescaped trailing spaces, as gitignore does.
func trimTrailingSpaces(s string) string {
	end := len(s)
	for end > 0 && s[end-1] == ' ' {
		if end >= 2 && s[end-2] == '\\' {
			break
		}
		end--
	}
	return s[:end]
}

// translate converts gitignore glob syntax to an anchored RE2 expression.
// Wildcards never match "/", except "**" used as a whole path component.
func translate(p []rune, anchored bool) string {
	var b strings.Builder
	b.WriteString("^")
	if !anchored {
		b.WriteString("(?:.*/)?")
	}

	n := len(p)
	for i := 0; i < n; {
		switch c := p[i]; c {
		case '\\':
			if i+1 < n {
				b.WriteString(regexp.QuoteMeta(string(p[i+1])))
				i += 2
			} else {
				b.WriteString(`\\`)
				i++
			}
		case '*':
			j := i
			for j < n && p[j] == '*' {
				j++
			}
			stars := j - i
			atStart := i == 0 || p[i-1] == '/'
			atEnd := j == n || p[j] == '/'
			switch {
			case stars >= 2 && atStart && atEnd && j == n:
				b.WriteString(".*")
				i = j
			case stars >= 2 && atStart && atEnd:
				b.WriteString("(?:.*/)?")
				i = j + 1 // consume the slash that follows
			default:
				b.WriteString("[^/]*")
				i = j
			}
		case '?':
			b.WriteString("[^/]")
			i++
		case '[':
			if class, next, ok := translateClass(p, i); ok {
				b.WriteString(class)
				i = next
			} else {
				b.WriteString(`\[`)
				i++
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
			i++
		}
	}
	b.WriteString("$")
	return b.String()
}

// translateClass converts the bracket expression starting at p[start] and
// returns the index after its closing bracket. ok is false when the bracket
// is never closed, in which case the caller treats "[" literally.
func translateClass(p []rune, start int) (class string, next int, ok bool) {
	n := len(p)
	i := start + 1
	negate := false
	if i < n && (p[i] == '!' || p[i] == '^') {
		negate = true
		i++
	}

	var body strings.Builder
	first := true
	for i < n {
		c := p[i]
		switch {
		case c == ']' && !first:
			prefix := "["
			if negate {
				prefix = "[^/"
			}
			return prefix + body.String() + "]", i + 1, true
		case c == ']':
			body.WriteString(`\]`)
			i++
		case c == '\\' && i+1 < n:
			body.WriteString(regexp.QuoteMeta(string(p[i+1])))
			i += 2
		case c == '[' && i+1 < n && p[i+1] == ':':
			end := indexRunes(p, i+2, ":]")
			if end < 0 {
				body.WriteString(`\[`)
				i++
				break
			}
			body.WriteString(string(p[i : end+2]))
			i = end + 2
		case c == '[':
			body.WriteString(`\[`)
			i++
		default:
			body.WriteRune(c)
			i++
		}
		first = false
	}
	return "", 0, false
}

func indexRunes(p []rune, from int, sub string) int {
	idx := strings.Index(string(p[from:]), sub)
	if idx < 0 {
		return -1
	}
	return from + len([]rune(string(p[from:])[:idx]))
}

// Layer orders pattern sources by precedence; a later layer overrides an
// earlier one.
type Layer int

// Pattern layers, lowest precedence first.
const (
	// LayerGitignore holds patterns from .gitignore files.
	LayerGitignore Layer = iota
	// LayerIgnoreFile holds patterns from .secguardignore.
	LayerIgnoreFile
	// LayerExclude holds patterns from --exclude flags and configuration.
	LayerExclude

	layerCount
)

// Matcher evaluates gitignore-style patterns from several sources.
// It is not safe for concurrent use; the walker owns it.
type Matcher struct {
	layers [layerCount][]rule
}

// NewMatcher returns an empty Matcher.
func NewMatcher() *Matcher {
	return &Matcher{}
}

// Add parses pattern-file content (LF or CRLF) and appends its patterns to
// layer. base is the slash-separated directory that contains the file, or ""
// for the scan root; patterns apply only below base. Malformed patterns are
// skipped and reported together in the returned error.
func (m *Matcher) Add(layer Layer, base string, content []byte) error {
	return m.AddPatterns(layer, base, strings.Split(string(content), "\n"))
}

// AddPatterns appends one pattern per element, with the semantics of Add.
func (m *Matcher) AddPatterns(layer Layer, base string, patterns []string) error {
	if layer < 0 || layer >= layerCount {
		return fmt.Errorf("add patterns: invalid layer %d", int(layer))
	}
	base = strings.Trim(base, "/")

	var errs []error
	for i, line := range patterns {
		r, ok, err := parsePattern(line)
		if err != nil {
			errs = append(errs, fmt.Errorf("line %d: %w", i+1, err))
			continue
		}
		if !ok {
			continue
		}
		r.base = base
		m.layers[layer] = append(m.layers[layer], r)
	}
	return errors.Join(errs...)
}

// Match reports whether rel itself is ignored. rel is slash-separated and
// relative to the scan root. Parent directories are not consulted: a walker
// that skips ignored directories never reaches their children.
func (m *Matcher) Match(rel string, isDir bool) bool {
	ignored := false
	for _, layer := range m.layers {
		for i := len(layer) - 1; i >= 0; i-- {
			if r := layer[i]; r.matches(rel, isDir) {
				ignored = !r.negate
				break
			}
		}
	}
	return ignored
}

// Ignored is like Match but also reports true when any parent directory of
// rel is ignored, because gitignore cannot re-include files under an
// excluded directory.
func (m *Matcher) Ignored(rel string, isDir bool) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if m.Match(strings.Join(parts[:i], "/"), true) {
			return true
		}
	}
	return m.Match(rel, isDir)
}
