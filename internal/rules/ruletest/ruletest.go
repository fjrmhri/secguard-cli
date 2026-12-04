// Package ruletest builds in-memory source files for analyzer tests.
package ruletest

import (
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// File returns a SourceFile for content, split into lines the way the engine
// does: "\n" and "\r\n" both end a line.
func File(relPath, content string) *rules.SourceFile {
	f := &rules.SourceFile{RelPath: relPath, Content: []byte(content)}
	if content != "" {
		for i, p := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			f.Lines = append(f.Lines, rules.Line{Number: i + 1, Text: strings.TrimSuffix(p, "\r")})
		}
	}
	return f
}
