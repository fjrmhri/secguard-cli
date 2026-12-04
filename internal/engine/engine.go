// Package engine runs a scan: it feeds walker candidates to a bounded worker
// pool, runs the registered analyzers with panic isolation, and aggregates
// the results into a deterministic report.
package engine

import (
	"cmp"
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fjrmhri/secguard-cli/internal/config"
	"github.com/fjrmhri/secguard-cli/internal/ignore"
	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/walker"
)

// SchemaVersion is the report schema version stamped on every ScanReport.
const SchemaVersion = "1"

// Info identifies the tool in the report.
type Info struct {
	ToolName    string
	ToolVersion string
}

// Engine executes scans against a fixed analyzer registry.
type Engine struct {
	registry *rules.Registry
	info     Info
}

// New returns an Engine that runs the analyzers in registry.
func New(registry *rules.Registry, info Info) *Engine {
	return &Engine{registry: registry, info: info}
}

// fileResult is what a worker reports for one candidate file.
type fileResult struct {
	findings []rules.Finding
	diags    []rules.Diagnostic
	scanned  bool
	skipped  bool
}

// scan holds the read-only state shared by the workers of one run.
type scan struct {
	opts      rules.ScanOptions
	registry  *rules.Registry
	analyzers []rules.RuleAnalyzer
	disabled  map[string]struct{}
}

// Run scans opts.Root and returns the report. Analyzer errors and panics
// become diagnostics and never abort the scan. Run fails only when the rule
// configuration or scan root is invalid, or when ctx is canceled; a canceled
// scan returns no partial report.
func (e *Engine) Run(ctx context.Context, opts rules.ScanOptions) (rules.ScanReport, error) {
	opts = normalize(opts)
	started := opts.Clock()

	enabled, err := e.registry.EnabledRules(opts.DisabledRules)
	if err != nil {
		return rules.ScanReport{}, fmt.Errorf("resolve rules: %w", err)
	}

	candidates, walkSummary, err := walker.Walk(ctx, opts)
	if err != nil {
		return rules.ScanReport{}, fmt.Errorf("walk %s: %w", opts.Root, err)
	}

	s := &scan{
		opts:      opts,
		registry:  e.registry,
		analyzers: e.registry.FileAnalyzers(),
		disabled:  toSet(opts.DisabledRules),
	}
	collected := s.runWorkers(ctx, candidates)
	walked := walkSummary() // waits for the walker goroutine to exit

	if err := ctx.Err(); err != nil {
		return rules.ScanReport{}, fmt.Errorf("scan canceled: %w", err)
	}

	findings := collected.findings
	diags := append(collected.diags, walked.Diagnostics...)

	for _, a := range e.registry.RepositoryAnalyzers() {
		if err := ctx.Err(); err != nil {
			return rules.ScanReport{}, fmt.Errorf("scan canceled: %w", err)
		}
		found, diag := runRepositoryAnalyzer(ctx, a, opts)
		for _, f := range found {
			f = s.normalize(f)
			if !s.isDisabled(f.RuleID) {
				findings = append(findings, f)
			}
		}
		if diag != nil {
			diags = append(diags, *diag)
		}
	}

	findings = slices.DeleteFunc(findings, func(f rules.Finding) bool {
		return !f.Severity.AtLeast(opts.MinSeverity)
	})
	sortFindings(findings)
	sortDiagnostics(diags)

	counts := map[rules.Severity]int{
		rules.SeverityLow: 0, rules.SeverityMedium: 0, rules.SeverityHigh: 0, rules.SeverityCritical: 0,
	}
	for _, f := range findings {
		counts[f.Severity]++
	}

	return rules.ScanReport{
		SchemaVersion: SchemaVersion,
		ToolName:      e.info.ToolName,
		ToolVersion:   e.info.ToolVersion,
		Target:        opts.Root,
		StartedAt:     started,
		Summary: rules.ScanSummary{
			FilesScanned:       collected.scanned,
			FilesSkipped:       collected.skipped + walked.Skipped,
			FindingsBySeverity: counts,
			Duration:           opts.Clock().Sub(started),
		},
		Rules:       enabled,
		Findings:    nonNil(findings),
		Diagnostics: nonNil(diags),
	}, nil
}

// collected is the aggregator's output.
type collected struct {
	findings []rules.Finding
	diags    []rules.Diagnostic
	scanned  int
	skipped  int
}

// runWorkers starts the worker pool and a single aggregator goroutine, and
// returns once every candidate has been processed. After cancellation the
// workers keep draining the channel without processing so the walker can
// never block on a send.
func (s *scan) runWorkers(ctx context.Context, candidates <-chan walker.Candidate) collected {
	results := make(chan fileResult, s.opts.Workers)

	var wg sync.WaitGroup
	for range s.opts.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range candidates {
				if ctx.Err() != nil {
					continue
				}
				results <- s.process(ctx, c)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	done := make(chan collected)
	go func() {
		var c collected
		for r := range results {
			c.findings = append(c.findings, r.findings...)
			c.diags = append(c.diags, r.diags...)
			if r.scanned {
				c.scanned++
			}
			if r.skipped {
				c.skipped++
			}
		}
		done <- c
	}()
	return <-done
}

// process reads one file and runs every applicable analyzer on it.
func (s *scan) process(ctx context.Context, c walker.Candidate) fileResult {
	data, err := walker.ReadBounded(ctx, c.Path, s.opts.MaxFileSize)
	if err != nil {
		return fileResult{
			skipped: true,
			diags:   []rules.Diagnostic{{Path: c.RelPath, Level: "warning", Message: fmt.Sprintf("cannot read file: %v", err)}},
		}
	}
	if walker.IsBinaryContent(data) {
		return fileResult{skipped: true}
	}

	file := &rules.SourceFile{
		Path:    c.Path,
		RelPath: c.RelPath,
		Content: data,
		Lines:   splitLines(data),
	}
	var diags []rules.Diagnostic
	file.Suppressions, diags = ignore.ParseSuppressions(c.RelPath, file.Lines, s.knownRule)

	var findings []rules.Finding
	for _, a := range s.analyzers {
		if ctx.Err() != nil {
			break
		}
		found, diag := runFileAnalyzer(ctx, a, file)
		for _, f := range found {
			f = s.normalize(f)
			if f.Location.Path == "" {
				f.Location.Path = c.RelPath
			}
			if s.isDisabled(f.RuleID) || ignore.Suppressed(file.Suppressions, f.Location.StartLine, f.RuleID) {
				continue
			}
			findings = append(findings, f)
		}
		if diag != nil {
			diags = append(diags, *diag)
		}
	}
	return fileResult{findings: findings, diags: diags, scanned: true}
}

func (s *scan) knownRule(id string) bool {
	_, ok := s.registry.Rule(id)
	return ok
}

func (s *scan) isDisabled(ruleID string) bool {
	_, off := s.disabled[ruleID]
	return off
}

// normalize fills in a severity an analyzer left unset from the rule metadata.
func (s *scan) normalize(f rules.Finding) rules.Finding {
	if !f.Severity.Valid() {
		if m, ok := s.registry.Rule(f.RuleID); ok {
			f.Severity = m.Severity
		}
	}
	return f
}

// runFileAnalyzer calls a, converting an error or panic into a diagnostic.
// Findings returned alongside an error are kept.
func runFileAnalyzer(ctx context.Context, a rules.RuleAnalyzer, file *rules.SourceFile) (found []rules.Finding, diag *rules.Diagnostic) {
	defer func() {
		if r := recover(); r != nil {
			found = nil
			diag = &rules.Diagnostic{Path: file.RelPath, Level: "error", Message: fmt.Sprintf("analyzer panic: %v", r)}
		}
	}()
	if !a.Applies(file.RelPath) {
		return nil, nil
	}
	found, err := a.Analyze(ctx, file)
	if err != nil {
		return found, &rules.Diagnostic{Path: file.RelPath, Level: "warning", Message: fmt.Sprintf("analysis failed: %v", err)}
	}
	return found, nil
}

// runRepositoryAnalyzer is the repository-level counterpart of runFileAnalyzer.
func runRepositoryAnalyzer(ctx context.Context, a rules.RepositoryAnalyzer, opts rules.ScanOptions) (found []rules.Finding, diag *rules.Diagnostic) {
	defer func() {
		if r := recover(); r != nil {
			found = nil
			diag = &rules.Diagnostic{Level: "error", Message: fmt.Sprintf("repository analyzer panic: %v", r)}
		}
	}()
	found, err := a.AnalyzeRepository(ctx, opts)
	if err != nil {
		return found, &rules.Diagnostic{Level: "warning", Message: fmt.Sprintf("repository analysis failed: %v", err)}
	}
	return found, nil
}

// splitLines splits content on "\n" and strips a trailing "\r", so CRLF and
// LF files produce identical line numbers. A final newline does not create an
// extra empty line.
func splitLines(content []byte) []rules.Line {
	if len(content) == 0 {
		return nil
	}
	parts := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	lines := make([]rules.Line, len(parts))
	for i, p := range parts {
		lines[i] = rules.Line{Number: i + 1, Text: strings.TrimSuffix(p, "\r")}
	}
	return lines
}

func normalize(opts rules.ScanOptions) rules.ScanOptions {
	if opts.Workers < 1 {
		opts.Workers = max(runtime.NumCPU(), 1)
	}
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = config.DefaultMaxFileSize
	}
	if !opts.MinSeverity.Valid() {
		opts.MinSeverity = rules.SeverityLow
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	return opts
}

func toSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, item := range items {
		set[item] = struct{}{}
	}
	return set
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func sortFindings(findings []rules.Finding) {
	slices.SortFunc(findings, func(a, b rules.Finding) int {
		return cmp.Or(
			cmp.Compare(a.Location.Path, b.Location.Path),
			cmp.Compare(a.Location.StartLine, b.Location.StartLine),
			cmp.Compare(a.Location.StartColumn, b.Location.StartColumn),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Fingerprint, b.Fingerprint),
			cmp.Compare(a.Message, b.Message),
		)
	})
}

func sortDiagnostics(diags []rules.Diagnostic) {
	slices.SortFunc(diags, func(a, b rules.Diagnostic) int {
		return cmp.Or(
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Message, b.Message),
			cmp.Compare(a.Level, b.Level),
		)
	})
}
