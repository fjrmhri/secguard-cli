package reporter

import (
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

const (
	sarifSchema    = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	sarifVersion   = "2.1.0"
	informationURI = "https://github.com/fjrmhri/secguard-cli"
	fingerprintKey = "secguardFindingHash/v1"
)

var semverRE = regexp.MustCompile(`^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$`)

// securitySeverity maps a severity to the GitHub "security-severity" score.
var securitySeverity = map[rules.Severity]string{
	rules.SeverityCritical: "9.5",
	rules.SeverityHigh:     "8.0",
	rules.SeverityMedium:   "5.5",
	rules.SeverityLow:      "3.0",
}

// sarifLevel maps a severity to a SARIF result level.
func sarifLevel(s rules.Severity) string {
	switch s {
	case rules.SeverityCritical, rules.SeverityHigh:
		return "error"
	case rules.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool        sarifTool         `json:"tool"`
		ColumnKind  string            `json:"columnKind"`
		Invocations []sarifInvocation `json:"invocations"`
		Results     []sarifResult     `json:"results"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name            string      `json:"name"`
		Version         string      `json:"version"`
		SemanticVersion string      `json:"semanticVersion,omitempty"`
		InformationURI  string      `json:"informationUri"`
		Rules           []sarifRule `json:"rules"`
	}
	sarifRule struct {
		ID                   string         `json:"id"`
		Name                 string         `json:"name"`
		ShortDescription     sarifText      `json:"shortDescription"`
		FullDescription      sarifText      `json:"fullDescription"`
		Help                 sarifHelp      `json:"help"`
		HelpURI              string         `json:"helpUri"`
		DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
		Properties           sarifRuleProps `json:"properties"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
	sarifHelp struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown"`
	}
	sarifConfig struct {
		Level string `json:"level"`
	}
	sarifRuleProps struct {
		Tags             []string `json:"tags"`
		Precision        string   `json:"precision"`
		SecuritySeverity string   `json:"security-severity"`
	}
	sarifResult struct {
		RuleID              string            `json:"ruleId"`
		RuleIndex           int               `json:"ruleIndex"`
		Level               string            `json:"level"`
		Message             sarifText         `json:"message"`
		Locations           []sarifLocation   `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
	}
	sarifLocation struct {
		PhysicalLocation sarifPhysical `json:"physicalLocation"`
	}
	sarifPhysical struct {
		ArtifactLocation sarifArtifact `json:"artifactLocation"`
		Region           *sarifRegion  `json:"region,omitempty"`
	}
	sarifArtifact struct {
		URI       string `json:"uri"`
		URIBaseID string `json:"uriBaseId"`
	}
	sarifRegion struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn,omitempty"`
		EndLine     int `json:"endLine,omitempty"`
		EndColumn   int `json:"endColumn,omitempty"`
	}
	sarifInvocation struct {
		ExecutionSuccessful        bool                `json:"executionSuccessful"`
		ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications"`
	}
	sarifNotification struct {
		Level     string          `json:"level"`
		Message   sarifText       `json:"message"`
		Locations []sarifLocation `json:"locations,omitempty"`
	}
)

// WriteSARIF renders report as a SARIF 2.1.0 log. Snippets are never included.
func WriteSARIF(w io.Writer, report rules.ScanReport) error {
	driver := sarifDriver{
		Name:           report.ToolName,
		Version:        report.ToolVersion,
		InformationURI: informationURI,
		Rules:          make([]sarifRule, 0, len(report.Rules)),
	}
	if m := semverRE.FindStringSubmatch(report.ToolVersion); m != nil {
		driver.SemanticVersion = m[1]
	}
	index := make(map[string]int, len(report.Rules))
	for i, m := range report.Rules {
		index[m.ID] = i
		tags := append([]string{"security", m.Category}, m.CWE...)
		driver.Rules = append(driver.Rules, sarifRule{
			ID:                   m.ID,
			Name:                 m.Name,
			ShortDescription:     sarifText{m.Title},
			FullDescription:      sarifText{m.Description},
			Help:                 sarifHelp{Text: m.Remediation, Markdown: markdownEscape(m.Remediation)},
			HelpURI:              m.HelpURI,
			DefaultConfiguration: sarifConfig{Level: sarifLevel(m.Severity)},
			Properties:           sarifRuleProps{Tags: tags, Precision: m.Precision, SecuritySeverity: securitySeverity[m.Severity]},
		})
	}

	results := make([]sarifResult, 0, len(report.Findings))
	for _, f := range report.Findings {
		idx, ok := index[f.RuleID]
		if !ok {
			idx = -1
		}
		results = append(results, sarifResult{
			RuleID:              f.RuleID,
			RuleIndex:           idx,
			Level:               sarifLevel(f.Severity),
			Message:             sarifText{f.Message},
			Locations:           []sarifLocation{{PhysicalLocation: physical(f.Location)}},
			PartialFingerprints: map[string]string{fingerprintKey: f.Fingerprint},
		})
	}

	notes := make([]sarifNotification, 0, len(report.Diagnostics))
	for _, d := range report.Diagnostics {
		n := sarifNotification{Level: d.Level, Message: sarifText{d.Message}}
		if d.Path != "" {
			n.Locations = []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: artifact(d.Path)}}}
		}
		notes = append(notes, n)
	}

	return encode(w, sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool:        sarifTool{Driver: driver},
			ColumnKind:  "unicodeCodePoints",
			Invocations: []sarifInvocation{{ExecutionSuccessful: true, ToolExecutionNotifications: notes}},
			Results:     results,
		}},
	})
}

func artifact(path string) sarifArtifact {
	u := url.URL{Path: strings.TrimPrefix(path, "/")}
	return sarifArtifact{URI: u.EscapedPath(), URIBaseID: "%SRCROOT%"}
}

func physical(loc rules.Location) sarifPhysical {
	p := sarifPhysical{ArtifactLocation: artifact(loc.Path)}
	if loc.StartLine > 0 {
		p.Region = &sarifRegion{StartLine: loc.StartLine, StartColumn: loc.StartColumn, EndLine: loc.EndLine, EndColumn: loc.EndColumn}
	}
	return p
}

// markdownEscape keeps placeholders such as <file> visible: GitHub renders the
// markdown field as HTML-capable markdown and would drop them as unknown tags.
func markdownEscape(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(s)
}
