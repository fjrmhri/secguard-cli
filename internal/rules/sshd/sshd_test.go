package sshd

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/ruletest"
)

func analyze(t *testing.T, content string) ([]rules.Finding, error) {
	t.Helper()
	return NewAnalyzer().Analyze(context.Background(), ruletest.File("sshd_config", content))
}

func lines(l ...string) string { return strings.Join(l, "\n") + "\n" }

func hits(findings []rules.Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, fmt.Sprintf("%s@%d", f.RuleID, f.Location.StartLine))
	}
	return out
}

func TestRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		want    []string
	}{
		// SG-SSH-001
		{name: "root login yes", content: lines("Port 22", "PermitRootLogin yes"), want: []string{"SG-SSH-001@2"}},
		{name: "root login keyword is case-insensitive", content: lines("permitrootlogin YES"), want: []string{"SG-SSH-001@1"}},
		{name: "root login with equals separator", content: lines("PermitRootLogin=yes"), want: []string{"SG-SSH-001@1"}},
		{name: "root login with spaced equals", content: lines("PermitRootLogin = yes"), want: []string{"SG-SSH-001@1"}},
		{name: "root login quoted value", content: lines(`PermitRootLogin "yes"`), want: []string{"SG-SSH-001@1"}},
		{name: "root login indented", content: lines("\tPermitRootLogin yes"), want: []string{"SG-SSH-001@1"}},
		{name: "root login no", content: lines("PermitRootLogin no")},
		{name: "root login prohibit-password", content: lines("PermitRootLogin prohibit-password")},
		{name: "root login forced-commands-only", content: lines("PermitRootLogin forced-commands-only")},
		{name: "root login commented out", content: lines("#PermitRootLogin yes")},
		{name: "root login absent", content: lines("Port 22", "Protocol 2")},

		// SG-SSH-002
		{name: "password auth yes", content: lines("PasswordAuthentication yes"), want: []string{"SG-SSH-002@1"}},
		{name: "password auth mixed case", content: lines("passwordAuthentication Yes"), want: []string{"SG-SSH-002@1"}},
		{name: "password auth no", content: lines("PasswordAuthentication no")},
		{name: "keyboard-interactive is a different keyword", content: lines("KbdInteractiveAuthentication yes")},

		// SG-SSH-003
		{name: "empty passwords yes", content: lines("PermitEmptyPasswords yes"), want: []string{"SG-SSH-003@1"}},
		{name: "empty passwords with equals", content: lines("PermitEmptyPasswords=yes"), want: []string{"SG-SSH-003@1"}},
		{name: "empty passwords no", content: lines("PermitEmptyPasswords no")},
		{name: "empty passwords commented", content: lines("  # PermitEmptyPasswords yes")},

		// first-match-wins
		{name: "first global value wins when secure", content: lines("PermitRootLogin no", "PermitRootLogin yes")},
		{name: "first global value wins when insecure", content: lines("PermitRootLogin yes", "PermitRootLogin no"), want: []string{"SG-SSH-001@1"}},
		{name: "later duplicate does not add a second finding", content: lines("PasswordAuthentication yes", "PasswordAuthentication yes"), want: []string{"SG-SSH-002@1"}},
		{name: "keywords are decided independently", content: lines("PermitRootLogin no", "PasswordAuthentication yes"), want: []string{"SG-SSH-002@2"}},

		// Match blocks
		{name: "insecure value inside a match block", content: lines("PermitRootLogin no", "Match User deploy", "    PermitRootLogin yes"), want: []string{"SG-SSH-001@3"}},
		{name: "match block does not override the global effective value", content: lines("PasswordAuthentication no", "Match Address 10.0.0.0/8", "    PasswordAuthentication no")},
		{name: "global insecure and match insecure are both reported", content: lines("PasswordAuthentication yes", "Match User bob", "PasswordAuthentication yes"), want: []string{"SG-SSH-002@1", "SG-SSH-002@3"}},
		{name: "first value within a match block wins", content: lines("Match User bob", "PermitRootLogin no", "PermitRootLogin yes")},
		{name: "each match block has its own scope", content: lines("Match User a", "PermitRootLogin yes", "Match User b", "PermitRootLogin yes"), want: []string{"SG-SSH-001@2", "SG-SSH-001@4"}},
		{name: "settings after match belong to it", content: lines("Match Group sftp", "ForceCommand internal-sftp", "PermitEmptyPasswords yes"), want: []string{"SG-SSH-003@3"}},
		{name: "match all is still conditional", content: lines("Match all", "PermitRootLogin yes"), want: []string{"SG-SSH-001@2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, eol := range []string{"\n", "\r\n"} {
				got, err := analyze(t, strings.ReplaceAll(tt.content, "\n", eol))
				if err != nil {
					t.Fatalf("Analyze error: %v", err)
				}
				if !reflect.DeepEqual(hits(got), tt.want) {
					t.Errorf("eol %q: findings = %v, want %v", eol, hits(got), tt.want)
				}
			}
		})
	}
}

func TestMessagesAndSpans(t *testing.T) {
	t.Parallel()

	got, err := analyze(t, lines("  PermitRootLogin yes", "Match User deploy Address 10.0.0.0/8", "PasswordAuthentication=yes"))
	if err != nil || len(got) != 2 {
		t.Fatalf("findings = %+v, err = %v", got, err)
	}
	if got[0].Message != "PermitRootLogin is set to yes" {
		t.Errorf("global message = %q", got[0].Message)
	}
	wantLoc := rules.Location{Path: "sshd_config", StartLine: 1, StartColumn: 3, EndLine: 1, EndColumn: 22}
	if got[0].Location != wantLoc {
		t.Errorf("location = %+v, want %+v", got[0].Location, wantLoc)
	}
	wantMsg := "PasswordAuthentication is set to yes (conditional: Match User deploy Address 10.0.0.0/8)"
	if got[1].Message != wantMsg {
		t.Errorf("conditional message = %q, want %q", got[1].Message, wantMsg)
	}
	if got[0].Fingerprint == got[1].Fingerprint || len(got[0].Fingerprint) != 32 {
		t.Errorf("fingerprints = %q, %q", got[0].Fingerprint, got[1].Fingerprint)
	}
}

func TestSameSettingInDifferentScopesHasDifferentFingerprints(t *testing.T) {
	t.Parallel()

	got, err := analyze(t, lines("PermitRootLogin yes", "Match User a", "PermitRootLogin yes"))
	if err != nil || len(got) != 2 || got[0].Fingerprint == got[1].Fingerprint {
		t.Errorf("findings = %+v, err = %v", got, err)
	}
}

func TestMalformedLinesProduceDiagnostics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		wantErr string
		want    []string
	}{
		{name: "keyword without value", content: lines("PermitRootLogin"), wantErr: "line 1: PermitRootLogin has no value"},
		{name: "keyword with only an equals sign", content: lines("PasswordAuthentication ="), wantErr: "line 1: PasswordAuthentication has no value"},
		{name: "match without criteria", content: lines("Match"), wantErr: "line 1: Match has no criteria"},
		{name: "valid findings survive a malformed line", content: lines("PermitEmptyPasswords", "PermitRootLogin yes"), wantErr: "PermitEmptyPasswords has no value", want: []string{"SG-SSH-001@2"}},
		{name: "several problems are joined on one line", content: lines("PermitRootLogin", "Match"), wantErr: "line 1: PermitRootLogin has no value; line 2: Match has no criteria"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := analyze(t, tt.content)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || strings.Contains(err.Error(), "\n") {
				t.Fatalf("error = %v, want one line containing %q", err, tt.wantErr)
			}
			if !reflect.DeepEqual(hits(got), tt.want) {
				t.Errorf("findings = %v, want %v", hits(got), tt.want)
			}
		})
	}
}

func TestUnrelatedKeywordsAndBlankLinesAreIgnored(t *testing.T) {
	t.Parallel()

	got, err := analyze(t, lines("", "   ", "# comment", "Include /etc/ssh/sshd_config.d/*.conf", "Subsystem sftp /usr/lib/sftp-server", "AcceptEnv LANG LC_*"))
	if err != nil || len(got) != 0 {
		t.Errorf("findings = %v, err = %v", hits(got), err)
	}
}

func TestApplies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want bool
	}{
		{"sshd_config", true}, {"etc/ssh/sshd_config", true}, {"SSHD_CONFIG", true},
		{"sshd_config.d/10-hardening.conf", true}, {"etc/ssh/sshd_config.d/50-cloud-init.conf", true},
		{"ssh_config", false}, {"etc/ssh/ssh_config", false}, {"sshd_config.d/readme.txt", false},
		{"other/10-hardening.conf", false}, {"sshd_config.bak", false},
	}
	for _, tt := range tests {
		if got := NewAnalyzer().Applies(tt.path); got != tt.want {
			t.Errorf("Applies(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestRulesMetadata(t *testing.T) {
	t.Parallel()

	pinned := []struct {
		id, title, cwe string
		severity       rules.Severity
	}{
		{"SG-SSH-001", "Root login permitted", "CWE-250", rules.SeverityHigh},
		{"SG-SSH-002", "Password authentication enabled", "CWE-309", rules.SeverityMedium},
		{"SG-SSH-003", "Empty passwords permitted", "CWE-258", rules.SeverityCritical},
	}
	got := NewAnalyzer().Rules()
	if len(got) != len(pinned) {
		t.Fatalf("got %d rules, want %d", len(got), len(pinned))
	}
	for i, p := range pinned {
		m := got[i]
		if m.ID != p.id || m.Title != p.title || m.Severity != p.severity || m.Category != "ssh" ||
			!reflect.DeepEqual(m.CWE, []string{p.cwe}) || m.Name == "" || m.Description == "" || m.Remediation == "" ||
			m.HelpURI == "" || m.Precision == "" {
			t.Errorf("metadata[%d] = %+v, want %+v", i, m, p)
		}
	}
}

func TestAnalyzeStopsOnCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewAnalyzer().Analyze(ctx, ruletest.File("sshd_config", "Port 22\n")); err == nil {
		t.Error("Analyze ignored a canceled context")
	}
}
