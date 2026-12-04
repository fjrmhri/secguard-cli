package rules

import (
	"errors"
	"fmt"
	"strings"
)

// Severity ranks the impact of a finding. Higher values are more severe.
// The zero value is invalid so that an unset severity is never mistaken
// for a real one.
type Severity int

// Severity levels, ordered from least to most severe.
const (
	SeverityLow Severity = iota + 1
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// ErrInvalidSeverity is returned when a severity cannot be parsed or encoded.
var ErrInvalidSeverity = errors.New("invalid severity")

// Valid reports whether s is one of the defined severity levels.
func (s Severity) Valid() bool {
	return s >= SeverityLow && s <= SeverityCritical
}

// String returns the lowercase name of s, or "unknown" for an invalid value.
func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// AtLeast reports whether s is at least as severe as threshold.
func (s Severity) AtLeast(threshold Severity) bool {
	return s >= threshold
}

// MarshalText implements encoding.TextMarshaler. It rejects invalid values
// instead of emitting "unknown", so a corrupt report fails loudly.
func (s Severity) MarshalText() ([]byte, error) {
	if !s.Valid() {
		return nil, fmt.Errorf("%w: %d", ErrInvalidSeverity, int(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(text []byte) error {
	parsed, err := ParseSeverity(string(text))
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// ParseSeverity converts "low", "medium", "high" or "critical" to a Severity.
// Matching ignores case and surrounding whitespace.
func ParseSeverity(value string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "low":
		return SeverityLow, nil
	case "medium":
		return SeverityMedium, nil
	case "high":
		return SeverityHigh, nil
	case "critical":
		return SeverityCritical, nil
	default:
		return 0, fmt.Errorf("%w: %q (want low, medium, high or critical)", ErrInvalidSeverity, value)
	}
}
