// Package secrets implements the SG-SEC rules: provider token patterns,
// private key material, contextual high-entropy credentials and database
// URIs with embedded passwords. It also exports the shared helpers other rule
// packages need to handle secret values safely.
package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"unicode/utf8"
)

// maxVisiblePrefix is the most characters of a secret that may appear in output.
const maxVisiblePrefix = 4

// Redact returns a safe description of a secret value: at most its first four
// characters, a mask, and its length, for example "ghp_****... (40 chars)".
// Short values reveal proportionally less: never more than a quarter of the
// value is shown.
func Redact(value string) string {
	runes := []rune(value)
	visible := min(maxVisiblePrefix, len(runes)/4)
	return fmt.Sprintf("%s****... (%d chars)", string(runes[:visible]), len(runes))
}

// Fingerprint returns the stable, line-independent identity of a finding:
// the first 32 hex digits of sha256(ruleID + "|" + path + "|" + match). Only
// the hash of the match is kept, never the match itself.
func Fingerprint(ruleID, path, match string) string {
	sum := sha256.Sum256([]byte(ruleID + "|" + path + "|" + match))
	return hex.EncodeToString(sum[:])[:32]
}

// columnOf converts a byte offset within line to a 1-based column counted in
// Unicode code points.
func columnOf(line string, byteOffset int) int {
	return utf8.RuneCountInString(line[:byteOffset]) + 1
}
