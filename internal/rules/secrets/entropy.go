package secrets

import (
	"math"
	"regexp"
	"unicode"
)

// Contextual entropy thresholds. They are deliberately conservative: a
// missed weak secret is cheaper than a tool that cries wolf.
const (
	minSecretLength = 16
	generalEntropy  = 3.5 // base64 and general character sets, bits per character
	hexEntropy      = 3.0 // hexadecimal values, bits per character
)

var hexRE = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// shannon returns the Shannon entropy of s in bits per character:
// H(X) = -sum(p_i * log2(p_i)) over the characters of s.
func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

// isHighEntropySecret reports whether value, assigned to a sensitive key,
// looks like a generated credential. Real secrets mix letters and digits, so
// pure-letter values (identifiers, kebab-case names) are rejected.
func isHighEntropySecret(value string) bool {
	if len([]rune(value)) < minSecretLength {
		return false
	}
	var hasDigit, hasLetter bool
	for _, r := range value {
		switch {
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsLetter(r):
			hasLetter = true
		}
	}
	if !hasDigit || !hasLetter {
		return false
	}

	threshold := generalEntropy
	if hexRE.MatchString(value) {
		threshold = hexEntropy
	}
	return shannon(value) >= threshold
}
