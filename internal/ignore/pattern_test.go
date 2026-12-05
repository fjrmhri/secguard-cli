package ignore

import (
	"strings"
	"testing"
)

func TestMatcherMatch(t *testing.T) {
	t.Parallel()

	type probe struct {
		path  string
		isDir bool
		want  bool
	}
	tests := []struct {
		name     string
		patterns string
		probes   []probe
	}{
		{
			name:     "blank lines and comments are ignored",
			patterns: "# comment\n\n   \n*.log\n",
			probes: []probe{
				{"a.log", false, true},
				{"# comment", false, false},
				{"a.txt", false, false},
			},
		},
		{
			name:     "escaped hash matches a literal hash",
			patterns: "\\#file\n",
			probes:   []probe{{"#file", false, true}, {"file", false, false}},
		},
		{
			name:     "escaped bang matches a literal bang",
			patterns: "\\!important\n",
			probes:   []probe{{"!important", false, true}, {"important", false, false}},
		},
		{
			name:     "unanchored pattern matches at any depth",
			patterns: "*.log\n",
			probes: []probe{
				{"x.log", false, true},
				{"a/b/x.log", false, true},
				{"x.log.txt", false, false},
				{"logs", true, false},
			},
		},
		{
			name:     "leading slash anchors to the root",
			patterns: "/build\n",
			probes: []probe{
				{"build", true, true},
				{"src/build", true, false},
			},
		},
		{
			name:     "middle slash anchors to the root",
			patterns: "doc/frotz\n",
			probes: []probe{
				{"doc/frotz", false, true},
				{"a/doc/frotz", false, false},
			},
		},
		{
			name:     "trailing slash matches directories only",
			patterns: "cache/\n",
			probes: []probe{
				{"cache", true, true},
				{"cache", false, false},
				{"a/cache", true, true},
			},
		},
		{
			name:     "star does not cross a slash",
			patterns: "a/*.txt\n",
			probes: []probe{
				{"a/x.txt", false, true},
				{"a/b/x.txt", false, false},
			},
		},
		{
			name:     "question mark matches exactly one character",
			patterns: "file?.txt\n",
			probes: []probe{
				{"file1.txt", false, true},
				{"file.txt", false, false},
				{"file12.txt", false, false},
				{"file/.txt", false, false},
			},
		},
		{
			name:     "character class and range",
			patterns: "[abc].txt\n[0-9]x\n",
			probes: []probe{
				{"a.txt", false, true},
				{"d.txt", false, false},
				{"5x", false, true},
				{"ax", false, false},
			},
		},
		{
			name:     "negated class never matches a slash",
			patterns: "[!a]b\n",
			probes: []probe{
				{"xb", false, true},
				{"ab", false, false},
			},
		},
		{
			name:     "caret negates a class too",
			patterns: "[^a]c\n",
			probes:   []probe{{"bc", false, true}, {"ac", false, false}},
		},
		{
			name:     "posix class",
			patterns: "[[:digit:]]z\n",
			probes:   []probe{{"1z", false, true}, {"az", false, false}},
		},
		{
			name:     "closing bracket first is literal",
			patterns: "[]]q\n",
			probes:   []probe{{"]q", false, true}, {"aq", false, false}},
		},
		{
			name:     "escape inside a class",
			patterns: "[\\]]r\n",
			probes:   []probe{{"]r", false, true}, {"ar", false, false}},
		},
		{
			name:     "unterminated bracket is literal",
			patterns: "[abc\n",
			probes:   []probe{{"[abc", false, true}, {"a", false, false}},
		},
		{
			name:     "leading double star matches at any depth",
			patterns: "**/foo\n",
			probes: []probe{
				{"foo", false, true},
				{"a/foo", false, true},
				{"a/b/foo", true, true},
				{"foobar", false, false},
			},
		},
		{
			name:     "leading double star with a following path",
			patterns: "**/foo/bar\n",
			probes: []probe{
				{"foo/bar", false, true},
				{"x/foo/bar", false, true},
				{"x/foo/baz", false, false},
			},
		},
		{
			name:     "trailing double star matches everything inside",
			patterns: "abc/**\n",
			probes: []probe{
				{"abc/x", false, true},
				{"abc/x/y", false, true},
				{"abc", true, false},
			},
		},
		{
			name:     "middle double star matches zero or more directories",
			patterns: "a/**/b\n",
			probes: []probe{
				{"a/b", false, true},
				{"a/x/b", false, true},
				{"a/x/y/b", false, true},
				{"a/xb", false, false},
				{"c/a/b", false, false},
			},
		},
		{
			name:     "double star glued to text acts like a single star",
			patterns: "foo**bar\n",
			probes: []probe{
				{"fooxbar", false, true},
				{"foo/bar", false, false},
			},
		},
		{
			name:     "lone double star matches everything",
			patterns: "**\n",
			probes:   []probe{{"a", false, true}, {"a/b", false, true}},
		},
		{
			name:     "negation re-includes a file",
			patterns: "*.log\n!keep.log\n",
			probes: []probe{
				{"a.log", false, true},
				{"keep.log", false, false},
				{"sub/keep.log", false, false},
			},
		},
		{
			name:     "last matching pattern wins",
			patterns: "!a\na\n",
			probes:   []probe{{"a", false, true}},
		},
		{
			name:     "trailing spaces are trimmed unless escaped",
			patterns: "trim  \nkeep\\ \n",
			probes: []probe{
				{"trim", false, true},
				{"keep ", false, true},
				{"keep", false, false},
			},
		},
		{
			name:     "crlf line endings behave like lf",
			patterns: "*.tmp\r\n!ok.tmp\r\n",
			probes: []probe{
				{"x.tmp", false, true},
				{"ok.tmp", false, false},
			},
		},
		{
			name:     "backslash escapes a wildcard",
			patterns: "a\\*b\n",
			probes:   []probe{{"a*b", false, true}, {"axb", false, false}},
		},
		{
			name:     "trailing lone backslash is literal",
			patterns: "end\\\n",
			probes:   []probe{{"end\\", false, true}},
		},
		{
			name:     "non-ascii names match question mark as one character",
			patterns: "caf?.txt\n",
			probes:   []probe{{"café.txt", false, true}},
		},
		{
			name:     "slash only and bang only patterns match nothing",
			patterns: "/\n!\n",
			probes:   []probe{{"a", false, false}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := NewMatcher()
			if err := m.Add(LayerGitignore, "", []byte(tt.patterns)); err != nil {
				t.Fatalf("Add error: %v", err)
			}
			for _, p := range tt.probes {
				if got := m.Match(p.path, p.isDir); got != p.want {
					t.Errorf("Match(%q, dir=%v) = %v, want %v", p.path, p.isDir, got, p.want)
				}
			}
		})
	}
}

func TestMatcherNestedBase(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		base     string
		patterns string
		path     string
		isDir    bool
		want     bool
	}{
		{name: "unanchored pattern applies below base", base: "sub", patterns: "*.tmp", path: "sub/x.tmp", want: true},
		{name: "unanchored pattern applies deep below base", base: "sub", patterns: "*.tmp", path: "sub/deep/x.tmp", want: true},
		{name: "pattern does not leak to the root", base: "sub", patterns: "*.tmp", path: "x.tmp", want: false},
		{name: "pattern does not leak to a sibling", base: "sub", patterns: "*.tmp", path: "other/x.tmp", want: false},
		{name: "anchored pattern is relative to base", base: "sub", patterns: "/x", path: "sub/x", want: true},
		{name: "anchored pattern does not match deeper", base: "sub", patterns: "/x", path: "sub/deep/x", want: false},
		{name: "base directory itself is not matched", base: "sub", patterns: "*", path: "sub", isDir: true, want: false},
		{name: "prefix lookalike directory is not below base", base: "sub", patterns: "*.tmp", path: "subx/y.tmp", want: false},
		{name: "base with surrounding slashes is normalized", base: "/sub/", patterns: "*.tmp", path: "sub/x.tmp", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := NewMatcher()
			if err := m.Add(LayerGitignore, tt.base, []byte(tt.patterns)); err != nil {
				t.Fatalf("Add error: %v", err)
			}
			if got := m.Match(tt.path, tt.isDir); got != tt.want {
				t.Errorf("Match(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestMatcherDeeperFileOverridesParent(t *testing.T) {
	t.Parallel()

	m := NewMatcher()
	if err := m.Add(LayerGitignore, "", []byte("*.gen\n")); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(LayerGitignore, "sub", []byte("!keep.gen\n")); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		path string
		want bool
	}{
		{"a.gen", true},
		{"sub/a.gen", true},
		{"sub/keep.gen", false},
		{"keep.gen", true},
	}
	for _, tt := range tests {
		if got := m.Match(tt.path, false); got != tt.want {
			t.Errorf("Match(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestMatcherLayerPrecedence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		gitignore string
		ignoreFil string
		exclude   []string
		path      string
		want      bool
	}{
		{name: "gitignore alone ignores", gitignore: "*.log", path: "a.log", want: true},
		{name: "ignore file re-includes", gitignore: "*.log", ignoreFil: "!important.log", path: "important.log", want: false},
		{name: "exclude beats ignore file", gitignore: "*.log", ignoreFil: "!important.log", exclude: []string{"important.log"}, path: "important.log", want: true},
		{name: "exclude negation re-includes", gitignore: "*.log", exclude: []string{"!a.log"}, path: "a.log", want: false},
		{name: "unmatched layers leave the path included", gitignore: "*.log", ignoreFil: "*.tmp", exclude: []string{"build/"}, path: "src/main.go", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := NewMatcher()
			mustAdd(t, m, LayerGitignore, tt.gitignore)
			mustAdd(t, m, LayerIgnoreFile, tt.ignoreFil)
			if err := m.AddPatterns(LayerExclude, "", tt.exclude); err != nil {
				t.Fatal(err)
			}
			if got := m.Match(tt.path, false); got != tt.want {
				t.Errorf("Match(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestMatcherIgnoredChecksParents(t *testing.T) {
	t.Parallel()

	m := NewMatcher()
	mustAdd(t, m, LayerGitignore, "build/\n!build/keep.txt\n*.log\n")

	tests := []struct {
		name  string
		path  string
		isDir bool
		want  bool
	}{
		{name: "file under ignored directory stays ignored despite negation", path: "build/keep.txt", want: true},
		{name: "deep file under ignored directory", path: "a/build/x/y.txt", want: true},
		{name: "ignored directory itself", path: "build", isDir: true, want: true},
		{name: "unrelated file", path: "src/main.go", want: false},
		{name: "file matched directly", path: "src/x.log", want: true},
		{name: "Match alone does not consult parents", path: "build/keep.txt", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := m.Ignored(tt.path, tt.isDir); got != tt.want {
				t.Errorf("Ignored(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}

	if m.Match("build/keep.txt", false) {
		t.Error("Match(build/keep.txt) = true, want false: negation applies without parent context")
	}
}

func TestMatcherMalformedPatterns(t *testing.T) {
	t.Parallel()

	m := NewMatcher()
	err := m.Add(LayerGitignore, "", []byte("*.log\n[z-a]\n*.tmp\n"))
	if err == nil {
		t.Fatal("Add succeeded, want error for [z-a]")
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error = %q, want it to name line 2", err)
	}
	for _, path := range []string{"a.log", "a.tmp"} {
		if !m.Match(path, false) {
			t.Errorf("valid pattern before/after the bad one was dropped: %s", path)
		}
	}
}

func TestMatcherInvalidLayer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		layer Layer
	}{
		{name: "negative layer", layer: -1},
		{name: "layer past the end", layer: layerCount},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := NewMatcher().AddPatterns(tt.layer, "", []string{"x"}); err == nil {
				t.Error("AddPatterns succeeded, want error")
			}
		})
	}
}

func TestMatcherRegexIsLinearTime(t *testing.T) {
	t.Parallel()

	m := NewMatcher()
	mustAdd(t, m, LayerGitignore, strings.Repeat("*a", 40)+"\n")
	// A backtracking engine would take exponential time on this input.
	if m.Match(strings.Repeat("a", 5000)+"b", false) {
		t.Error("unexpected match")
	}
}

func mustAdd(t *testing.T, m *Matcher, layer Layer, content string) {
	t.Helper()
	if err := m.Add(layer, "", []byte(content)); err != nil {
		t.Fatalf("Add: %v", err)
	}
}
