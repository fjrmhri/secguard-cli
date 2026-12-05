package reporter

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// WriteText renders report as plain text without colors. Findings are grouped
// by file in report order; diagnostics and a summary follow.
func WriteText(w io.Writer, report rules.ScanReport) error {
	bw := bufio.NewWriter(w)

	fmt.Fprintf(bw, "%s %s: scanning %s\n\n", report.ToolName, report.ToolVersion, report.Target)

	if len(report.Findings) == 0 {
		fmt.Fprintln(bw, "No findings.")
	}
	currentPath := ""
	for i, f := range report.Findings {
		if i == 0 || f.Location.Path != currentPath {
			if i > 0 {
				fmt.Fprintln(bw)
			}
			currentPath = f.Location.Path
			fmt.Fprintln(bw, currentPath)
		}
		position := fmt.Sprintf("%d:%d", f.Location.StartLine, f.Location.StartColumn)
		fmt.Fprintf(bw, "  %-7s  %-8s  %s  %s\n", position, f.Severity, f.RuleID, f.Message)
		if f.Snippet != "" {
			fmt.Fprintf(bw, "           > %s\n", f.Snippet)
		}
	}

	if len(report.Diagnostics) > 0 {
		fmt.Fprintf(bw, "\nDiagnostics (%d):\n", len(report.Diagnostics))
		for _, d := range report.Diagnostics {
			if d.Path != "" {
				fmt.Fprintf(bw, "  %s: %s: %s\n", d.Level, d.Path, d.Message)
			} else {
				fmt.Fprintf(bw, "  %s: %s\n", d.Level, d.Message)
			}
		}
	}

	var counts []string
	for _, sev := range severityOrder {
		counts = append(counts, fmt.Sprintf("%s %d", sev, report.Summary.FindingsBySeverity[sev]))
	}
	fmt.Fprintf(bw, "\nFindings: %d (%s)\n", len(report.Findings), strings.Join(counts, ", "))
	fmt.Fprintf(bw, "Scanned %d files, skipped %d, in %dms\n",
		report.Summary.FilesScanned, report.Summary.FilesSkipped, report.Summary.Duration.Milliseconds())
	return bw.Flush()
}

// WriteRulesText renders the rule catalog as an aligned plain-text table.
func WriteRulesText(w io.Writer, metas []rules.RuleMetadata) error {
	bw := bufio.NewWriter(w)
	fmt.Fprintf(bw, "%-11s  %-8s  %-10s  %s\n", "ID", "SEVERITY", "CATEGORY", "TITLE")
	for _, m := range metas {
		fmt.Fprintf(bw, "%-11s  %-8s  %-10s  %s\n", m.ID, m.Severity, m.Category, m.Title)
	}
	return bw.Flush()
}
