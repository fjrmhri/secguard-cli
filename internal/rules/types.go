// Package rules defines the shared contracts between the scan engine,
// the analyzers and the reporters: severities, findings, reports,
// analyzer interfaces and the analyzer registry.
package rules

import (
	"context"
	"time"
)

// RuleMetadata describes a detection rule.
type RuleMetadata struct {
	ID          string // for example "SG-SEC-001"
	Name        string // PascalCase, for example "AWSAccessKey"; used as SARIF rules[].name
	Title       string
	Description string
	Remediation string
	HelpURI     string
	Severity    Severity
	CWE         []string // for example []string{"CWE-798"}
	Category    string   // secrets | dockerfile | compose | ssh | nginx | filesystem
	Precision   string   // SARIF precision: very-high | high | medium | low
}

// Location identifies a region in a scanned file.
type Location struct {
	Path        string // slash-separated, relative to the scan root
	StartLine   int    // 1-based
	StartColumn int    // 1-based, Unicode code points
	EndLine     int
	EndColumn   int
}

// Finding is a single rule violation.
type Finding struct {
	RuleID      string
	Severity    Severity
	Message     string
	Location    Location
	Snippet     string // always redacted for secret rules
	Fingerprint string // hex(sha256(ruleID + "|" + path + "|" + normalizedMatch))[:32]
}

// Diagnostic reports a non-fatal problem such as a parse error or an
// unreadable file. Diagnostics never change the exit code.
type Diagnostic struct {
	Path    string
	Level   string // warning | error
	Message string
}

// ScanSummary aggregates scan statistics.
type ScanSummary struct {
	FilesScanned       int
	FilesSkipped       int
	FindingsBySeverity map[Severity]int
	Duration           time.Duration
}

// ScanReport is the complete, deterministic result of a scan.
type ScanReport struct {
	SchemaVersion string // "1"
	ToolName      string
	ToolVersion   string
	Target        string
	StartedAt     time.Time
	Summary       ScanSummary
	Rules         []RuleMetadata // enabled rules, sorted by ID
	Findings      []Finding      // sorted by Path, StartLine, StartColumn, RuleID, Fingerprint
	Diagnostics   []Diagnostic   // sorted by Path, Message
}

// ScanOptions configures a scan.
type ScanOptions struct {
	Root           string
	MinSeverity    Severity         // default SeverityLow
	MaxFileSize    int64            // default 1 MiB
	Workers        int              // default runtime.NumCPU()
	FollowSymlinks bool             // default false
	UseGitignore   bool             // default true
	Excludes       []string         // additional gitignore-style patterns
	DisabledRules  []string         // rule IDs to skip
	Clock          func() time.Time // injectable for deterministic tests
}

// Line is one logical line of a file without its trailing "\n" or "\r\n".
type Line struct {
	Number int // 1-based
	Text   string
}

// SourceFile is a candidate file loaded into memory.
type SourceFile struct {
	Path         string // OS path
	RelPath      string // slash-separated path relative to the root
	Content      []byte
	Lines        []Line
	Suppressions map[int][]string // line -> rule IDs; an empty slice suppresses all rules
}

// RuleAnalyzer inspects individual files. One analyzer may own several rule
// IDs so that a file is parsed only once per format.
type RuleAnalyzer interface {
	Rules() []RuleMetadata
	Applies(relPath string) bool // cheap, name-based dispatch
	Analyze(ctx context.Context, file *SourceFile) ([]Finding, error)
}

// RepositoryAnalyzer runs once per scan against the repository as a whole.
type RepositoryAnalyzer interface {
	Rules() []RuleMetadata
	AnalyzeRepository(ctx context.Context, opts ScanOptions) ([]Finding, error)
}
