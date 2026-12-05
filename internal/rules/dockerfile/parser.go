// Package dockerfile implements the SG-DCK rules on a small Dockerfile parser
// that handles parser directives, line continuations, heredocs and stages.
package dockerfile

import (
	"regexp"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

var (
	directiveRE = regexp.MustCompile(`^#\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(.*?)\s*$`)
	heredocRE   = regexp.MustCompile(`<<(-?)\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)
)

// instruction is one logical Dockerfile instruction.
type instruction struct {
	Keyword string // upper-case
	Args    string // continuation lines joined; heredoc bodies appended after "\n"
	Line    int    // first physical line
	Column  int    // column of the keyword, 1-based code points
	EndLine int
	EndCol  int // column just past the last physical line's text
}

func (in instruction) location() rules.Location {
	return rules.Location{StartLine: in.Line, StartColumn: in.Column, EndLine: in.EndLine, EndColumn: in.EndCol}
}

// parse splits lines into instructions. It honors "# escape=" and skips
// comments and blank lines, including those inside continuations.
func parse(lines []rules.Line) []instruction {
	escape := escapeDirective(lines)

	var out []instruction
	for i := 0; i < len(lines); i++ {
		text := lines[i].Text
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		in := instruction{Line: lines[i].Number, Column: runeColumn(text, len(text)-len(strings.TrimLeft(text, " \t")))}
		var body strings.Builder
		for {
			piece := strings.TrimRight(text, " \t")
			continued := strings.HasSuffix(piece, escape)
			if continued {
				piece = strings.TrimSuffix(piece, escape)
			}
			body.WriteString(piece)
			in.EndLine, in.EndCol = lines[i].Number, runeColumn(text, len(strings.TrimRight(text, " \t")))
			if !continued {
				break
			}
			// A continuation may be followed by comments and blank lines.
			for i+1 < len(lines) && isSkippable(lines[i+1].Text) {
				i++
			}
			if i+1 >= len(lines) {
				break
			}
			i++
			text = lines[i].Text
		}

		keyword, args, _ := strings.Cut(strings.TrimSpace(body.String()), " ")
		if k2, a2, ok := strings.Cut(keyword, "\t"); ok {
			keyword, args = k2, a2+" "+args
		}
		in.Keyword = strings.ToUpper(keyword)
		in.Args = strings.TrimSpace(args)

		if in.Keyword == "RUN" || in.Keyword == "COPY" || in.Keyword == "ADD" {
			i = readHeredocs(lines, i, &in)
		}
		out = append(out, in)
	}
	return out
}

func isSkippable(text string) bool {
	t := strings.TrimSpace(text)
	return t == "" || strings.HasPrefix(t, "#")
}

// escapeDirective returns the escape character set by a leading parser
// directive, defaulting to a backslash.
func escapeDirective(lines []rules.Line) string {
	for _, l := range lines {
		m := directiveRE.FindStringSubmatch(strings.TrimSpace(l.Text))
		if m == nil {
			return `\`
		}
		if strings.EqualFold(m[1], "escape") && (m[2] == `\` || m[2] == "`") {
			return m[2]
		}
	}
	return `\`
}

// readHeredocs appends the bodies of heredocs opened on in's line and returns
// the index of the last line consumed.
func readHeredocs(lines []rules.Line, last int, in *instruction) int {
	matches := heredocRE.FindAllStringSubmatch(in.Args, -1)
	for _, m := range matches {
		stripTabs := m[1] == "-"
		for last+1 < len(lines) {
			last++
			text := lines[last].Text
			in.EndLine, in.EndCol = lines[last].Number, runeColumn(text, len(text))
			check := text
			if stripTabs {
				check = strings.TrimLeft(check, "\t")
			}
			if strings.TrimRight(check, " \t") == m[2] {
				break
			}
			in.Args += "\n" + text
		}
	}
	return last
}

func runeColumn(text string, byteOffset int) int {
	return len([]rune(text[:byteOffset])) + 1
}

// stage is one build stage opened by FROM.
type stage struct {
	From   instruction
	Image  string // reference after the optional --platform flag, unexpanded
	Name   string // lower-cased alias, empty when unnamed
	Instrs []instruction
}

// parsed is a Dockerfile split into global ARGs and stages.
type parsed struct {
	GlobalArgs map[string]string // ARG defaults before the first FROM
	Stages     []stage
}

func build(instrs []instruction) parsed {
	p := parsed{GlobalArgs: map[string]string{}}
	for _, in := range instrs {
		switch {
		case in.Keyword == "FROM":
			s := stage{From: in}
			words := splitWords(in.Args)
			for len(words) > 0 && strings.HasPrefix(words[0], "--") {
				words = words[1:]
			}
			if len(words) > 0 {
				s.Image = words[0]
			}
			if len(words) >= 3 && strings.EqualFold(words[1], "as") {
				s.Name = strings.ToLower(words[2])
			}
			p.Stages = append(p.Stages, s)
		case len(p.Stages) == 0 && in.Keyword == "ARG":
			for _, kv := range keyValues(in.Args, false) {
				if kv.HasValue {
					p.GlobalArgs[kv.Key] = kv.Value
				}
			}
		case len(p.Stages) > 0:
			last := &p.Stages[len(p.Stages)-1]
			last.Instrs = append(last.Instrs, in)
		}
	}
	return p
}

// keyValue is one KEY=value pair of an ENV or ARG instruction.
type keyValue struct {
	Key      string
	Value    string
	HasValue bool
}

// keyValues parses the arguments of ENV (legacy "KEY value" form allowed when
// legacy is true) or ARG.
func keyValues(args string, legacy bool) []keyValue {
	words := splitWords(args)
	if len(words) == 0 {
		return nil
	}
	if legacy && !strings.Contains(words[0], "=") {
		rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(args), words[0]))
		return []keyValue{{Key: words[0], Value: unquote(rest), HasValue: len(words) > 1}}
	}
	var out []keyValue
	for _, w := range words {
		k, v, ok := strings.Cut(w, "=")
		out = append(out, keyValue{Key: k, Value: v, HasValue: ok})
	}
	return out
}

// splitWords splits on whitespace, keeping quoted sections together and
// removing the quotes. Backslash escapes the next character outside single
// quotes.
func splitWords(s string) []string {
	var (
		words []string
		cur   strings.Builder
		quote rune
		has   bool
	)
	flush := func() {
		if has {
			words = append(words, cur.String())
			cur.Reset()
			has = false
		}
	}
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else if r == '\\' && quote == '"' && i+1 < len(runes) {
				i++
				cur.WriteRune(runes[i])
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, has = r, true
		case r == '\\' && i+1 < len(runes):
			i++
			cur.WriteRune(runes[i])
			has = true
		case r == ' ' || r == '\t' || r == '\n':
			flush()
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	flush()
	return words
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
