// Package reporter renders scan reports as plain text, JSON or SARIF 2.1.0.
// Output is deterministic: the same report always produces the same bytes.
package reporter

import (
	"errors"
	"fmt"
	"io"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// Format names an output format.
type Format string

// Supported output formats.
const (
	FormatText  Format = "text"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
)

// ErrUnknownFormat is returned for an unsupported format name.
var ErrUnknownFormat = errors.New("unknown format")

// ParseFormat converts a flag value to a Format.
func ParseFormat(value string) (Format, error) {
	switch f := Format(value); f {
	case FormatText, FormatJSON, FormatSARIF:
		return f, nil
	default:
		return "", fmt.Errorf("%w: %q (want text, json or sarif)", ErrUnknownFormat, value)
	}
}

// Write renders report to w in the given format.
func Write(w io.Writer, format Format, report rules.ScanReport) error {
	switch format {
	case FormatText:
		return WriteText(w, report)
	case FormatJSON:
		return WriteJSON(w, report)
	case FormatSARIF:
		return WriteSARIF(w, report)
	default:
		return fmt.Errorf("%w: %q", ErrUnknownFormat, string(format))
	}
}

// severityOrder lists severities from most to least severe.
var severityOrder = [...]rules.Severity{
	rules.SeverityCritical, rules.SeverityHigh, rules.SeverityMedium, rules.SeverityLow,
}
