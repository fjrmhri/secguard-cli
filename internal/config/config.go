// Package config builds the effective scan options from built-in defaults,
// an optional .secguard.yml file and command-line flags, in that order of
// increasing precedence.
package config

import (
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// DefaultMaxFileSize is the default per-file read limit (1 MiB).
const DefaultMaxFileSize int64 = 1 << 20

// ErrInvalidSize is returned when a size string cannot be parsed.
var ErrInvalidSize = errors.New("invalid size")

// Defaults returns the scan options used when neither a configuration file
// nor a flag sets a value.
func Defaults() rules.ScanOptions {
	return rules.ScanOptions{
		MinSeverity:  rules.SeverityLow,
		MaxFileSize:  DefaultMaxFileSize,
		Workers:      runtime.NumCPU(),
		UseGitignore: true,
		Clock:        time.Now,
	}
}

// Flags carries the command-line values that override the configuration file.
// A nil pointer or nil slice means the flag was not set.
type Flags struct {
	MinSeverity    *rules.Severity
	MaxFileSize    *int64
	Workers        *int
	FollowSymlinks *bool
	UseGitignore   *bool
	Excludes       []string
	DisabledRules  []string
}

// Resolve merges defaults, file and flags into the effective options for root.
// A value set in a later layer replaces the earlier one entirely; list
// values (excludes, disabled rules) are replaced, not concatenated.
func Resolve(root string, file File, flags Flags) (rules.ScanOptions, error) {
	opts := Defaults()
	opts.Root = root

	if err := file.apply(&opts); err != nil {
		return rules.ScanOptions{}, err
	}

	if flags.MinSeverity != nil {
		if !flags.MinSeverity.Valid() {
			return rules.ScanOptions{}, fmt.Errorf("min severity: %w: %d", rules.ErrInvalidSeverity, int(*flags.MinSeverity))
		}
		opts.MinSeverity = *flags.MinSeverity
	}
	if flags.MaxFileSize != nil {
		if *flags.MaxFileSize <= 0 {
			return rules.ScanOptions{}, fmt.Errorf("max file size: %w: must be positive, got %d", ErrInvalidSize, *flags.MaxFileSize)
		}
		opts.MaxFileSize = *flags.MaxFileSize
	}
	if flags.Workers != nil {
		if *flags.Workers < 1 {
			return rules.ScanOptions{}, fmt.Errorf("workers: must be at least 1, got %d", *flags.Workers)
		}
		opts.Workers = *flags.Workers
	}
	if flags.FollowSymlinks != nil {
		opts.FollowSymlinks = *flags.FollowSymlinks
	}
	if flags.UseGitignore != nil {
		opts.UseGitignore = *flags.UseGitignore
	}
	if flags.Excludes != nil {
		opts.Excludes = append([]string(nil), flags.Excludes...)
	}
	if flags.DisabledRules != nil {
		opts.DisabledRules = append([]string(nil), flags.DisabledRules...)
	}
	return opts, nil
}

// ParseSize converts a human-readable size such as "1MB", "512KB" or "2048"
// to bytes. Units are B, KB and MB (case-insensitive, 1024-based); a bare
// number is a byte count. The result must be positive.
func ParseSize(value string) (int64, error) {
	s := strings.ToUpper(strings.TrimSpace(value))

	multiplier := int64(1)
	switch {
	case strings.HasSuffix(s, "KB"):
		multiplier, s = 1<<10, strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "MB"):
		multiplier, s = 1<<20, strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}

	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %q (want a number with optional B, KB or MB unit)", ErrInvalidSize, value)
	}
	if n <= 0 {
		return 0, fmt.Errorf("%w: %q must be positive", ErrInvalidSize, value)
	}
	if n > (1<<63-1)/multiplier {
		return 0, fmt.Errorf("%w: %q is too large", ErrInvalidSize, value)
	}
	return n * multiplier, nil
}
