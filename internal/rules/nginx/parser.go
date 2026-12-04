// Package nginx implements the SG-NGX rules on a small nginx configuration
// parser: a lexer for words, quoted strings, comments and braces, and a block
// tree builder.
package nginx

import (
	"fmt"
	"strings"
)

// maxDepth bounds block nesting so hostile input cannot exhaust the stack.
const maxDepth = 128

type tokenKind int

const (
	tokWord tokenKind = iota
	tokOpen
	tokClose
	tokSemicolon
)

type token struct {
	Kind   tokenKind
	Text   string // decoded value for words
	Line   int
	Column int // 1-based, code points
	EndCol int // column just past the token on its last line
}

// directive is a simple directive or a block.
type directive struct {
	Name     string
	Args     []token
	Line     int
	Column   int
	EndLine  int
	EndCol   int
	Children []*directive
	IsBlock  bool
}

// lex tokenizes src. An unterminated quoted string is reported as a problem
// and ends tokenization.
func lex(src string) (tokens []token, problems []string) {
	line, col := 1, 1
	rs := []rune(src)
	for i := 0; i < len(rs); {
		r := rs[i]
		advance := func() {
			if rs[i] == '\n' {
				line++
				col = 1
			} else {
				col++
			}
			i++
		}
		switch {
		case r == '\n' || r == ' ' || r == '\t' || r == '\r' || r == '\f' || r == '\v':
			advance()
		case r == '#':
			for i < len(rs) && rs[i] != '\n' {
				advance()
			}
		case r == '{' || r == '}' || r == ';':
			kind := map[rune]tokenKind{'{': tokOpen, '}': tokClose, ';': tokSemicolon}[r]
			tokens = append(tokens, token{Kind: kind, Text: string(r), Line: line, Column: col, EndCol: col + 1})
			advance()
		case r == '"' || r == '\'':
			startLine, startCol := line, col
			quote := r
			advance()
			var b strings.Builder
			closed := false
			for i < len(rs) {
				c := rs[i]
				if c == '\\' && i+1 < len(rs) {
					advance()
					b.WriteRune(rs[i])
					advance()
					continue
				}
				advance()
				if c == quote {
					closed = true
					break
				}
				b.WriteRune(c)
			}
			if !closed {
				problems = append(problems, fmt.Sprintf("line %d: unterminated quoted string", startLine))
				return tokens, problems
			}
			tokens = append(tokens, token{Kind: tokWord, Text: b.String(), Line: startLine, Column: startCol, EndCol: col})
		default:
			startLine, startCol := line, col
			var b strings.Builder
			for i < len(rs) {
				c := rs[i]
				if c == '$' && i+1 < len(rs) && rs[i+1] == '{' { // ${var} is part of the word
					for i < len(rs) && rs[i] != '}' && rs[i] != '\n' {
						b.WriteRune(rs[i])
						advance()
					}
					if i < len(rs) && rs[i] == '}' {
						b.WriteRune('}')
						advance()
					}
					continue
				}
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '{' || c == '}' {
					break
				}
				b.WriteRune(c)
				advance()
			}
			tokens = append(tokens, token{Kind: tokWord, Text: b.String(), Line: startLine, Column: startCol, EndCol: col})
		}
	}
	return tokens, problems
}

// parse builds the directive tree. Structural problems (missing semicolons,
// unbalanced braces) are returned alongside the partial tree.
func parse(src string) (root []*directive, problems []string) {
	tokens, problems := lex(src)
	p := &parser{tokens: tokens}
	root = p.block(0, true)
	problems = append(problems, p.problems...)
	if p.pos < len(p.tokens) { // a stray "}" ended the top level early
		problems = append(problems, fmt.Sprintf("line %d: unexpected \"}\"", p.tokens[p.pos].Line))
	}
	return root, problems
}

type parser struct {
	tokens   []token
	pos      int
	problems []string
}

// block parses directives until a closing brace (or end of input at the top).
func (p *parser) block(depth int, top bool) []*directive {
	var out []*directive
	for p.pos < len(p.tokens) {
		t := p.tokens[p.pos]
		switch t.Kind {
		case tokClose:
			if top {
				return out
			}
			p.pos++
			return out
		case tokSemicolon, tokOpen:
			p.problems = append(p.problems, fmt.Sprintf("line %d: unexpected %q", t.Line, t.Text))
			p.pos++
			continue
		}

		d := &directive{Name: t.Text, Line: t.Line, Column: t.Column, EndLine: t.Line, EndCol: t.EndCol}
		p.pos++
		terminated := false
		for p.pos < len(p.tokens) && !terminated {
			a := p.tokens[p.pos]
			switch a.Kind {
			case tokWord:
				d.Args = append(d.Args, a)
				d.EndLine, d.EndCol = a.Line, a.EndCol
				p.pos++
			case tokSemicolon:
				p.pos++
				terminated = true
			case tokOpen:
				p.pos++
				d.IsBlock = true
				if depth+1 > maxDepth {
					p.problems = append(p.problems, fmt.Sprintf("line %d: blocks are nested too deeply", a.Line))
					p.pos = len(p.tokens)
				} else {
					d.Children = p.block(depth+1, false)
				}
				terminated = true
			case tokClose:
				p.problems = append(p.problems, fmt.Sprintf("line %d: directive %q is missing a semicolon", d.Line, d.Name))
				terminated = true // leave the brace for the enclosing block
			}
		}
		if !terminated {
			p.problems = append(p.problems, fmt.Sprintf("line %d: directive %q is not terminated", d.Line, d.Name))
		}
		out = append(out, d)
	}
	if !top {
		p.problems = append(p.problems, "unexpected end of file, expecting \"}\"")
	}
	return out
}

// walk calls fn for every directive in the tree, depth first, in source order.
func walk(ds []*directive, fn func(*directive)) {
	for _, d := range ds {
		fn(d)
		walk(d.Children, fn)
	}
}

func (d *directive) arg(i int) string {
	if i < len(d.Args) {
		return d.Args[i].Text
	}
	return ""
}
