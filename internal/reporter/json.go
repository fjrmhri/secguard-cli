package reporter

import (
	"encoding/json"
	"io"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// schemaVersion is the version of the JSON report layout.
const schemaVersion = "1"

type jsonReport struct {
	SchemaVersion string           `json:"schema_version"`
	ToolName      string           `json:"tool_name"`
	ToolVersion   string           `json:"tool_version"`
	Target        string           `json:"target"`
	StartedAt     string           `json:"started_at"`
	Summary       jsonSummary      `json:"summary"`
	Rules         []jsonRule       `json:"rules"`
	Findings      []jsonFinding    `json:"findings"`
	Diagnostics   []jsonDiagnostic `json:"diagnostics"`
}

type jsonSummary struct {
	FilesScanned       int            `json:"files_scanned"`
	FilesSkipped       int            `json:"files_skipped"`
	FindingsBySeverity map[string]int `json:"findings_by_severity"`
	DurationMS         int64          `json:"duration_ms"`
}

type jsonRule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	HelpURI     string   `json:"help_uri"`
	Severity    string   `json:"severity"`
	CWE         []string `json:"cwe"`
	Category    string   `json:"category"`
	Precision   string   `json:"precision"`
}

type jsonFinding struct {
	RuleID      string       `json:"rule_id"`
	Severity    string       `json:"severity"`
	Message     string       `json:"message"`
	Location    jsonLocation `json:"location"`
	Snippet     string       `json:"snippet,omitempty"`
	Fingerprint string       `json:"fingerprint"`
}

type jsonLocation struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line"`
	StartColumn int    `json:"start_column"`
	EndLine     int    `json:"end_line"`
	EndColumn   int    `json:"end_column"`
}

type jsonDiagnostic struct {
	Path    string `json:"path"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// WriteJSON renders report as indented JSON with snake_case keys. Times are
// RFC 3339 in UTC and durations are integer milliseconds.
func WriteJSON(w io.Writer, report rules.ScanReport) error {
	out := jsonReport{
		SchemaVersion: schemaVersion,
		ToolName:      report.ToolName,
		ToolVersion:   report.ToolVersion,
		Target:        report.Target,
		StartedAt:     report.StartedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		Summary: jsonSummary{
			FilesScanned:       report.Summary.FilesScanned,
			FilesSkipped:       report.Summary.FilesSkipped,
			FindingsBySeverity: severityCounts(report.Summary.FindingsBySeverity),
			DurationMS:         report.Summary.Duration.Milliseconds(),
		},
		Rules:       toJSONRules(report.Rules),
		Findings:    make([]jsonFinding, 0, len(report.Findings)),
		Diagnostics: make([]jsonDiagnostic, 0, len(report.Diagnostics)),
	}
	for _, f := range report.Findings {
		out.Findings = append(out.Findings, jsonFinding{
			RuleID: f.RuleID, Severity: f.Severity.String(), Message: f.Message,
			Location: jsonLocation{
				Path: f.Location.Path, StartLine: f.Location.StartLine, StartColumn: f.Location.StartColumn,
				EndLine: f.Location.EndLine, EndColumn: f.Location.EndColumn,
			},
			Snippet: f.Snippet, Fingerprint: f.Fingerprint,
		})
	}
	for _, d := range report.Diagnostics {
		out.Diagnostics = append(out.Diagnostics, jsonDiagnostic{Path: d.Path, Level: d.Level, Message: d.Message})
	}
	return encode(w, out)
}

// WriteRulesJSON renders the rule catalog as JSON.
func WriteRulesJSON(w io.Writer, metas []rules.RuleMetadata) error {
	return encode(w, struct {
		SchemaVersion string     `json:"schema_version"`
		Rules         []jsonRule `json:"rules"`
	}{schemaVersion, toJSONRules(metas)})
}

func encode(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func toJSONRules(metas []rules.RuleMetadata) []jsonRule {
	out := make([]jsonRule, 0, len(metas))
	for _, m := range metas {
		cwe := m.CWE
		if cwe == nil {
			cwe = []string{}
		}
		out = append(out, jsonRule{
			ID: m.ID, Name: m.Name, Title: m.Title, Description: m.Description, Remediation: m.Remediation,
			HelpURI: m.HelpURI, Severity: m.Severity.String(), CWE: cwe, Category: m.Category, Precision: m.Precision,
		})
	}
	return out
}

// severityCounts returns a count for every severity, including zeros.
func severityCounts(counts map[rules.Severity]int) map[string]int {
	out := make(map[string]int, len(severityOrder))
	for _, sev := range severityOrder {
		out[sev.String()] = counts[sev]
	}
	return out
}
