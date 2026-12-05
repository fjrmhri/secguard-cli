package reporter

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/golden")

const goldenDir = "../../testdata/golden"

// syntheticReport covers every severity, a snippet, a path that needs URI
// escaping, a Unicode message, and diagnostics with and without a path.
func syntheticReport() rules.ScanReport {
	meta := []rules.RuleMetadata{
		{ID: "SG-AAA-001", Name: "CriticalRule", Title: "Critical rule", Description: "Critical description.", Remediation: "Fix critical.", HelpURI: "https://example.org/critical", Severity: rules.SeverityCritical, CWE: []string{"CWE-798"}, Category: "secrets", Precision: "very-high"},
		{ID: "SG-AAA-002", Name: "HighRule", Title: "High rule", Description: "High description.", Remediation: "Fix high.", HelpURI: "https://example.org/high", Severity: rules.SeverityHigh, CWE: []string{"CWE-250", "CWE-668"}, Category: "dockerfile", Precision: "high"},
		{ID: "SG-AAA-003", Name: "MediumRule", Title: "Medium rule", Description: "Medium description.", Remediation: "Fix medium.", HelpURI: "https://example.org/medium", Severity: rules.SeverityMedium, CWE: []string{"CWE-327"}, Category: "nginx", Precision: "medium"},
		{ID: "SG-AAA-004", Name: "LowRule", Title: "Low rule", Description: "Low description.", Remediation: "Fix low.", HelpURI: "https://example.org/low", Severity: rules.SeverityLow, CWE: []string{"CWE-200"}, Category: "ssh", Precision: "low"},
	}
	return rules.ScanReport{
		SchemaVersion: "1",
		ToolName:      "secguard",
		ToolVersion:   "0.1.0",
		Target:        "testdata/synthetic",
		StartedAt:     time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Summary: rules.ScanSummary{
			FilesScanned: 12, FilesSkipped: 3, Duration: 1500 * time.Millisecond,
			FindingsBySeverity: map[rules.Severity]int{rules.SeverityCritical: 1, rules.SeverityHigh: 2, rules.SeverityMedium: 1, rules.SeverityLow: 1},
		},
		Rules: meta,
		Findings: []rules.Finding{
			{RuleID: "SG-AAA-001", Severity: rules.SeverityCritical, Message: "Secret found: ключ", Snippet: "ghp_****... (40 chars)", Fingerprint: "00112233445566778899aabbccddeeff",
				Location: rules.Location{Path: "dir with space/a.env", StartLine: 3, StartColumn: 9, EndLine: 3, EndColumn: 49}},
			{RuleID: "SG-AAA-002", Severity: rules.SeverityHigh, Message: "High finding", Fingerprint: "ffeeddccbbaa99887766554433221100",
				Location: rules.Location{Path: "Dockerfile", StartLine: 1, StartColumn: 1, EndLine: 2, EndColumn: 10}},
			{RuleID: "SG-AAA-002", Severity: rules.SeverityHigh, Message: "Second high finding", Fingerprint: "0123456789abcdef0123456789abcdef",
				Location: rules.Location{Path: "Dockerfile", StartLine: 7, StartColumn: 1, EndLine: 7, EndColumn: 20}},
			{RuleID: "SG-AAA-003", Severity: rules.SeverityMedium, Message: "Medium finding", Fingerprint: "abcdefabcdefabcdefabcdefabcdefab",
				Location: rules.Location{Path: "nginx/nginx.conf", StartLine: 12, StartColumn: 5, EndLine: 12, EndColumn: 30}},
			{RuleID: "SG-AAA-004", Severity: rules.SeverityLow, Message: "Low finding", Fingerprint: "11111111222222223333333344444444",
				Location: rules.Location{Path: "sshd_config", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 20}},
		},
		Diagnostics: []rules.Diagnostic{
			{Path: "broken/docker-compose.yml", Level: "warning", Message: "analysis failed: parse compose file: yaml: line 2"},
			{Level: "error", Message: "analyzer panic: boom"},
		},
	}
}

// checkGolden compares got with the golden file, or rewrites it with -update.
// Line endings in the file are normalized so a checkout with CRLF still matches.
func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join(goldenDir, name)
	if *update {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden file (regenerate with: go test ./internal/reporter -update): %v", err)
	}
	if w := strings.ReplaceAll(string(want), "\r\n", "\n"); w != string(got) {
		t.Errorf("output differs from %s; review and regenerate with: go test ./internal/reporter -update\n--- got ---\n%s", path, got)
	}
}

func render(t *testing.T, format Format, report rules.ScanReport) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, format, report); err != nil {
		t.Fatalf("Write(%s): %v", format, err)
	}
	return buf.Bytes()
}

func TestGoldenFiles(t *testing.T) {
	t.Parallel()

	report := syntheticReport()
	checkGolden(t, "synthetic.txt", render(t, FormatText, report))
	checkGolden(t, "synthetic.json", render(t, FormatJSON, report))
	checkGolden(t, "synthetic.sarif", render(t, FormatSARIF, report))
}

func TestOutputIsDeterministic(t *testing.T) {
	t.Parallel()

	report := syntheticReport()
	for _, format := range []Format{FormatText, FormatJSON, FormatSARIF} {
		first := render(t, format, report)
		for range 20 {
			if got := render(t, format, report); !bytes.Equal(got, first) {
				t.Fatalf("%s output changed between runs", format)
			}
		}
	}
}

func TestParseFormat(t *testing.T) {
	t.Parallel()

	for _, ok := range []string{"text", "json", "sarif"} {
		if got, err := ParseFormat(ok); err != nil || string(got) != ok {
			t.Errorf("ParseFormat(%q) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"", "xml", "JSON", "Text"} {
		if _, err := ParseFormat(bad); !errors.Is(err, ErrUnknownFormat) {
			t.Errorf("ParseFormat(%q) error = %v, want ErrUnknownFormat", bad, err)
		}
	}
	if err := Write(&bytes.Buffer{}, Format("xml"), syntheticReport()); !errors.Is(err, ErrUnknownFormat) {
		t.Errorf("Write with an unknown format: %v", err)
	}
}

func TestJSONReportShape(t *testing.T) {
	t.Parallel()

	var doc map[string]any
	if err := json.Unmarshal(render(t, FormatJSON, syntheticReport()), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc["schema_version"] != "1" || doc["tool_name"] != "secguard" || doc["started_at"] != "2026-01-02T03:04:05Z" {
		t.Errorf("header fields = %v", doc)
	}
	summary := doc["summary"].(map[string]any)
	if summary["duration_ms"] != float64(1500) || summary["files_scanned"] != float64(12) {
		t.Errorf("summary = %v", summary)
	}
	by := summary["findings_by_severity"].(map[string]any)
	if by["critical"] != float64(1) || by["high"] != float64(2) || by["medium"] != float64(1) || by["low"] != float64(1) {
		t.Errorf("findings_by_severity = %v", by)
	}
	first := doc["findings"].([]any)[0].(map[string]any)
	if first["rule_id"] != "SG-AAA-001" || first["severity"] != "critical" || first["snippet"] != "ghp_****... (40 chars)" {
		t.Errorf("first finding = %v", first)
	}
	if loc := first["location"].(map[string]any); loc["start_line"] != float64(3) || loc["end_column"] != float64(49) {
		t.Errorf("location = %v", loc)
	}
	if _, has := doc["findings"].([]any)[1].(map[string]any)["snippet"]; has {
		t.Error("empty snippet must be omitted")
	}
	for key := range doc {
		if key != strings.ToLower(key) || strings.ContainsAny(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			t.Errorf("key %q is not snake_case", key)
		}
	}
	if strings.Contains(string(render(t, FormatJSON, syntheticReport())), `\u043a`) {
		t.Error("non-ASCII text must not be escaped")
	}
}

func TestEmptyReportUsesEmptyArrays(t *testing.T) {
	t.Parallel()

	empty := rules.ScanReport{SchemaVersion: "1", ToolName: "secguard", ToolVersion: "0.1.0", Target: "."}
	for _, format := range []Format{FormatJSON, FormatSARIF} {
		out := string(render(t, format, empty))
		if strings.Contains(out, "null") {
			t.Errorf("%s output contains null: %s", format, out)
		}
	}
	text := string(render(t, FormatText, empty))
	if !strings.Contains(text, "No findings.") || !strings.Contains(text, "Findings: 0 (critical 0, high 0, medium 0, low 0)") {
		t.Errorf("text output = %q", text)
	}
}

func TestSARIFMapping(t *testing.T) {
	t.Parallel()

	var log map[string]any
	if err := json.Unmarshal(render(t, FormatSARIF, syntheticReport()), &log); err != nil {
		t.Fatal(err)
	}
	if log["version"] != "2.1.0" || log["$schema"] != sarifSchema {
		t.Errorf("header = %v / %v", log["version"], log["$schema"])
	}
	run := log["runs"].([]any)[0].(map[string]any)
	if run["columnKind"] != "unicodeCodePoints" {
		t.Errorf("columnKind = %v", run["columnKind"])
	}
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "secguard" || driver["version"] != "0.1.0" || driver["semanticVersion"] != "0.1.0" || driver["informationUri"] == "" {
		t.Errorf("driver = %v", driver)
	}

	wantLevels := map[string]string{"SG-AAA-001": "error", "SG-AAA-002": "error", "SG-AAA-003": "warning", "SG-AAA-004": "note"}
	wantScores := map[string]string{"SG-AAA-001": "9.5", "SG-AAA-002": "8.0", "SG-AAA-003": "5.5", "SG-AAA-004": "3.0"}
	for i, r := range driver["rules"].([]any) {
		rule := r.(map[string]any)
		id := rule["id"].(string)
		if rule["defaultConfiguration"].(map[string]any)["level"] != wantLevels[id] {
			t.Errorf("%s default level = %v", id, rule["defaultConfiguration"])
		}
		props := rule["properties"].(map[string]any)
		if props["security-severity"] != wantScores[id] {
			t.Errorf("%s security-severity = %v", id, props["security-severity"])
		}
		tags := props["tags"].([]any)
		if tags[0] != "security" || len(tags) < 3 {
			t.Errorf("%s tags = %v", id, tags)
		}
		if rule["help"].(map[string]any)["text"] == "" || rule["helpUri"] == "" {
			t.Errorf("%s help = %v", id, rule)
		}
		if i == 1 && len(tags) != 4 { // security, category and two CWE ids
			t.Errorf("%s tags = %v", id, tags)
		}
	}

	results := run["results"].([]any)
	if len(results) != 5 {
		t.Fatalf("got %d results", len(results))
	}
	first := results[0].(map[string]any)
	if first["ruleId"] != "SG-AAA-001" || first["ruleIndex"] != float64(0) || first["level"] != "error" {
		t.Errorf("first result = %v", first)
	}
	phys := first["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
	art := phys["artifactLocation"].(map[string]any)
	if art["uri"] != "dir%20with%20space/a.env" || art["uriBaseId"] != "%SRCROOT%" {
		t.Errorf("artifactLocation = %v", art)
	}
	region := phys["region"].(map[string]any)
	if region["startLine"] != float64(3) || region["startColumn"] != float64(9) || region["endLine"] != float64(3) || region["endColumn"] != float64(49) {
		t.Errorf("region = %v", region)
	}
	if fp := first["partialFingerprints"].(map[string]any); fp["secguardFindingHash/v1"] != "00112233445566778899aabbccddeeff" {
		t.Errorf("partialFingerprints = %v", fp)
	}
	if results[4].(map[string]any)["level"] != "note" || results[3].(map[string]any)["level"] != "warning" {
		t.Errorf("levels = %v / %v", results[3], results[4])
	}

	inv := run["invocations"].([]any)[0].(map[string]any)
	notes := inv["toolExecutionNotifications"].([]any)
	if inv["executionSuccessful"] != true || len(notes) != 2 {
		t.Fatalf("invocation = %v", inv)
	}
	if n := notes[0].(map[string]any); n["level"] != "warning" || n["locations"] == nil {
		t.Errorf("first notification = %v", n)
	}
	if n := notes[1].(map[string]any); n["level"] != "error" || n["locations"] != nil {
		t.Errorf("second notification = %v", n)
	}
}

func TestSARIFNeverIncludesSnippets(t *testing.T) {
	t.Parallel()

	out := string(render(t, FormatSARIF, syntheticReport()))
	for _, leak := range []string{"ghp_", "chars)", "snippet"} {
		if strings.Contains(out, leak) {
			t.Errorf("SARIF output contains %q", leak)
		}
	}
}

func TestSARIFEdgeCases(t *testing.T) {
	t.Parallel()

	report := rules.ScanReport{
		ToolName: "secguard", ToolVersion: "dev", Target: ".",
		Rules: []rules.RuleMetadata{{ID: "SG-X-001", Name: "X", Title: "X", Description: "d", Remediation: "r", HelpURI: "https://example.org", Severity: rules.SeverityLow, Category: "c", Precision: "low"}},
		Findings: []rules.Finding{
			{RuleID: "SG-X-001", Severity: rules.SeverityLow, Message: "no region", Location: rules.Location{Path: "/abs/leading.txt"}, Fingerprint: "f"},
			{RuleID: "SG-UNKNOWN", Severity: rules.SeverityLow, Message: "unlisted rule", Location: rules.Location{Path: "a.txt", StartLine: 1}, Fingerprint: "g"},
		},
	}
	var log map[string]any
	if err := json.Unmarshal(render(t, FormatSARIF, report), &log); err != nil {
		t.Fatal(err)
	}
	run := log["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if _, has := driver["semanticVersion"]; has {
		t.Errorf("a non-semver version %q must not become semanticVersion", "dev")
	}
	results := run["results"].([]any)
	first := results[0].(map[string]any)["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
	if _, has := first["region"]; has {
		t.Errorf("a location without a line must omit region: %v", first)
	}
	if uri := first["artifactLocation"].(map[string]any)["uri"]; uri != "abs/leading.txt" {
		t.Errorf("uri = %v, want a relative reference", uri)
	}
	if results[1].(map[string]any)["ruleIndex"] != float64(-1) {
		t.Errorf("unlisted rule index = %v, want -1", results[1])
	}
}

func TestSARIFValidatesAgainstSchema(t *testing.T) {
	t.Parallel()

	schemaBytes, err := os.ReadFile("../../testdata/schema/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatalf("read SARIF schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		t.Fatal(err)
	}
	validator := newSchemaValidator(schema)

	docs := map[string][]byte{
		"synthetic":   render(t, FormatSARIF, syntheticReport()),
		"empty":       render(t, FormatSARIF, rules.ScanReport{ToolName: "secguard", ToolVersion: "dev", Target: "."}),
		"golden file": readFileOrFail(t, filepath.Join(goldenDir, "synthetic.sarif")),
	}
	for name, raw := range docs {
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: invalid JSON: %v", name, err)
		}
		if errs := validator.validate(doc); len(errs) > 0 {
			t.Errorf("%s does not validate against the SARIF 2.1.0 schema:\n%s", name, strings.Join(errs, "\n"))
		}
	}

	t.Run("the validator rejects broken documents", func(t *testing.T) {
		t.Parallel()
		broken := map[string]string{
			"missing version":          `{"runs": []}`,
			"wrong version":            `{"version": "2.0.0", "runs": []}`,
			"extra top-level property": `{"version": "2.1.0", "runs": [], "bogus": 1}`,
			"result without message":   `{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [{"ruleId": "a"}]}]}`,
			"bad level":                `{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [{"message": {"text": "m"}, "level": "fatal"}]}]}`,
			"zero start line":          `{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [{"message": {"text": "m"}, "locations": [{"physicalLocation": {"region": {"startLine": 0}}}]}]}]}`,
			"tool without driver":      `{"version": "2.1.0", "runs": [{"tool": {}}]}`,
		}
		for name, raw := range broken {
			var doc any
			if err := json.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if errs := validator.validate(doc); len(errs) == 0 {
				t.Errorf("%s: validator accepted an invalid SARIF document", name)
			}
		}
	})
}

func readFileOrFail(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func TestTextOutput(t *testing.T) {
	t.Parallel()

	out := string(render(t, FormatText, syntheticReport()))
	for _, want := range []string{
		"secguard 0.1.0: scanning testdata/synthetic",
		"Dockerfile\n  1:1      high      SG-AAA-002  High finding\n  7:1      high      SG-AAA-002  Second high finding\n",
		"           > ghp_****... (40 chars)",
		"Diagnostics (2):\n  warning: broken/docker-compose.yml: analysis failed",
		"  error: analyzer panic: boom",
		"Findings: 5 (critical 1, high 2, medium 1, low 1)",
		"Scanned 12 files, skipped 3, in 1500ms",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "Dockerfile\n") != 1 {
		t.Errorf("a file header must appear once per file:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("text output must not contain color escapes")
	}
}

func TestRulesOutput(t *testing.T) {
	t.Parallel()

	metas := syntheticReport().Rules

	var text bytes.Buffer
	if err := WriteRulesText(&text, metas); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(text.String()), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "ID") || !strings.Contains(lines[1], "critical") || !strings.Contains(lines[4], "Low rule") {
		t.Errorf("rules text = %q", text.String())
	}

	var js bytes.Buffer
	if err := WriteRulesJSON(&js, append(metas, rules.RuleMetadata{ID: "SG-NOCWE", Severity: rules.SeverityLow})); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SchemaVersion string `json:"schema_version"`
		Rules         []struct {
			ID  string   `json:"id"`
			CWE []string `json:"cwe"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(js.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != "1" || len(doc.Rules) != 5 || doc.Rules[4].CWE == nil || len(doc.Rules[4].CWE) != 0 {
		t.Errorf("rules json = %s", js.String())
	}
}

// failingWriter fails every write after the first n bytes.
type failingWriter struct{ left int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if len(p) > w.left {
		return 0, errors.New("disk full")
	}
	w.left -= len(p)
	return len(p), nil
}

func TestWriteErrorsArePropagated(t *testing.T) {
	t.Parallel()

	for _, format := range []Format{FormatText, FormatJSON, FormatSARIF} {
		if err := Write(&failingWriter{}, format, syntheticReport()); err == nil {
			t.Errorf("%s: write error was swallowed", format)
		}
	}
	if err := WriteRulesText(&failingWriter{}, syntheticReport().Rules); err == nil {
		t.Error("rules text: write error was swallowed")
	}
	if err := WriteRulesJSON(&failingWriter{}, syntheticReport().Rules); err == nil {
		t.Error("rules json: write error was swallowed")
	}
}

func TestSARIFHelpMarkdownEscapesPlaceholders(t *testing.T) {
	t.Parallel()

	report := syntheticReport()
	report.Rules[0].Remediation = "chmod 600 <file> && ADD --checksum=sha256:<hash> <url>"

	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						Help struct {
							Text     string `json:"text"`
							Markdown string `json:"markdown"`
						} `json:"help"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(render(t, FormatSARIF, report), &log); err != nil {
		t.Fatal(err)
	}
	help := log.Runs[0].Tool.Driver.Rules[0].Help
	if help.Text != "chmod 600 <file> && ADD --checksum=sha256:<hash> <url>" {
		t.Errorf("help.text must stay raw, got %q", help.Text)
	}
	if want := "chmod 600 &lt;file&gt; && ADD --checksum=sha256:&lt;hash&gt; &lt;url&gt;"; help.Markdown != want {
		t.Errorf("help.markdown = %q, want %q", help.Markdown, want)
	}
}
