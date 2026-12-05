package dockerfile

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/ruletest"
)

// secretValue is a realistic, non-placeholder value built at runtime.
var secretValue = "k8Qz2" + "LmV7xRt4WpN"

func analyze(t *testing.T, relPath, content string) ([]rules.Finding, error) {
	t.Helper()
	return NewAnalyzer().Analyze(context.Background(), ruletest.File(relPath, content))
}

// hits renders findings as "RULE@line" for compact table comparison.
func hits(findings []rules.Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, fmt.Sprintf("%s@%d", f.RuleID, f.Location.StartLine))
	}
	return out
}

func lines(l ...string) string { return strings.Join(l, "\n") + "\n" }

func TestRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		want    []string
	}{
		// SG-DCK-001
		{name: "root: no USER in final stage", content: lines("FROM alpine:3.21", "RUN true"), want: []string{"SG-DCK-001@1"}},
		{name: "root: explicit USER root", content: lines("FROM alpine:3.21", "USER app", "USER root"), want: []string{"SG-DCK-001@3"}},
		{name: "root: numeric zero", content: lines("FROM alpine:3.21", "USER 0"), want: []string{"SG-DCK-001@2"}},
		{name: "root: zero with group", content: lines("FROM alpine:3.21", "USER 0:0"), want: []string{"SG-DCK-001@2"}},
		{name: "root: user names are case-sensitive", content: lines("FROM alpine:3.21", "USER ROOT")},
		{name: "root: unprivileged user", content: lines("FROM alpine:3.21", "USER 10001")},
		{name: "root: named user with group", content: lines("FROM alpine:3.21", "USER app:app")},
		{name: "root: last USER wins", content: lines("FROM alpine:3.21", "USER root", "RUN true", "USER 10001")},
		{name: "root: nonroot base image tag", content: lines("FROM gcr.io/distroless/static:nonroot", "COPY a /a")},
		{name: "root: only the final stage counts", content: lines("FROM golang:1.23 AS build", "RUN go build", "FROM alpine:3.21", "USER 10001")},
		{name: "root: final stage inherits USER from parent stage", content: lines("FROM alpine:3.21 AS base", "USER 10001", "FROM base", "RUN true")},
		{name: "root: inherited root user is reported at the USER line", content: lines("FROM alpine:3.21 AS base", "USER root", "FROM base", "RUN true"), want: []string{"SG-DCK-001@2"}},
		{name: "root: variable user is not guessed", content: lines("FROM alpine:3.21", "USER ${APP_USER}")},
		{name: "root: no FROM means no stage", content: lines("RUN true")},

		// SG-DCK-002
		{name: "env: sensitive name with literal", content: lines("FROM alpine:3.21", "USER 1", "ENV API_TOKEN="+secretValue), want: []string{"SG-DCK-002@3"}},
		{name: "arg: sensitive name with default", content: lines("FROM alpine:3.21", "USER 1", "ARG DB_PASSWORD="+secretValue), want: []string{"SG-DCK-002@3"}},
		{name: "env: legacy space form", content: lines("FROM alpine:3.21", "USER 1", "ENV CLIENT_SECRET "+secretValue), want: []string{"SG-DCK-002@3"}},
		{name: "env: second pair on the line", content: lines("FROM alpine:3.21", "USER 1", "ENV A=1 AUTH_TOKEN="+secretValue), want: []string{"SG-DCK-002@3"}},
		{name: "env: quoted value", content: lines("FROM alpine:3.21", "USER 1", `ENV API_KEY="`+secretValue+`"`), want: []string{"SG-DCK-002@3"}},
		{name: "arg: before FROM", content: lines("ARG REGISTRY_PASSWORD="+secretValue, "FROM alpine:3.21", "USER 1"), want: []string{"SG-DCK-002@1"}},
		{name: "arg: no default is not reported", content: lines("FROM alpine:3.21", "USER 1", "ARG API_TOKEN")},
		{name: "env: variable reference", content: lines("FROM alpine:3.21", "USER 1", "ENV API_TOKEN=${TOKEN}")},
		{name: "env: placeholder value", content: lines("FROM alpine:3.21", "USER 1", "ENV API_TOKEN=changeme")},
		{name: "env: non-sensitive name", content: lines("FROM alpine:3.21", "USER 1", "ENV APP_MODE="+secretValue)},
		{name: "env: empty value", content: lines("FROM alpine:3.21", "USER 1", "ENV DB_PASSWORD=")},

		// SG-DCK-003
		{name: "pin: no tag", content: lines("FROM alpine", "USER 1"), want: []string{"SG-DCK-003@1"}},
		{name: "pin: latest tag", content: lines("FROM alpine:latest", "USER 1"), want: []string{"SG-DCK-003@1"}},
		{name: "pin: registry port without tag", content: lines("FROM localhost:5000/team/app", "USER 1"), want: []string{"SG-DCK-003@1"}},
		{name: "pin: platform flag is skipped", content: lines("FROM --platform=linux/amd64 alpine", "USER 1"), want: []string{"SG-DCK-003@1"}},
		{name: "pin: ARG default resolves to latest", content: lines("ARG BASE=alpine:latest", "FROM ${BASE}", "USER 1"), want: []string{"SG-DCK-003@2"}},
		{name: "pin: version tag", content: lines("FROM alpine:3.21", "USER 1")},
		{name: "pin: digest", content: lines("FROM alpine@sha256:"+strings.Repeat("ab", 32), "USER 1")},
		{name: "pin: tag and digest", content: lines("FROM alpine:3.21@sha256:"+strings.Repeat("cd", 32), "USER 1")},
		{name: "pin: scratch", content: lines("FROM scratch", "USER 1")},
		{name: "pin: previous stage name", content: lines("FROM alpine:3.21 AS base", "FROM base", "USER 1")},
		{name: "pin: registry port with tag", content: lines("FROM localhost:5000/app:1.2", "USER 1")},
		{name: "pin: ARG default pins the image", content: lines("ARG BASE=alpine:3.21", "FROM ${BASE}", "USER 1")},
		{name: "pin: variable default syntax", content: lines("FROM ${BASE:-alpine:3.21}", "USER 1")},

		// SG-DCK-004
		{name: "add: https url", content: lines("FROM alpine:3.21", "USER 1", "ADD https://example.org/a.tgz /opt/"), want: []string{"SG-DCK-004@3"}},
		{name: "add: http url", content: lines("FROM alpine:3.21", "USER 1", "ADD http://example.org/a.tgz /opt/"), want: []string{"SG-DCK-004@3"}},
		{name: "add: git url", content: lines("FROM alpine:3.21", "USER 1", "ADD git@github.com:org/repo.git /src"), want: []string{"SG-DCK-004@3"}},
		{name: "add: json form", content: lines("FROM alpine:3.21", "USER 1", `ADD ["https://example.org/a.tgz", "/opt/"]`), want: []string{"SG-DCK-004@3"}},
		{name: "add: checksum flag", content: lines("FROM alpine:3.21", "USER 1", "ADD --checksum=sha256:"+strings.Repeat("0a", 32)+" https://example.org/a.tgz /opt/")},
		{name: "add: local file", content: lines("FROM alpine:3.21", "USER 1", "ADD app.tar.gz /opt/")},
		{name: "add: url as destination only", content: lines("FROM alpine:3.21", "USER 1", "ADD a.txt https://example.org/")},
		{name: "copy: url is not ADD", content: lines("FROM alpine:3.21", "USER 1", "COPY https://example.org/a /a")},

		// SG-DCK-005
		{name: "pipe: curl to sh", content: lines("FROM alpine:3.21", "USER 1", "RUN curl -fsSL https://example.org/i.sh | sh"), want: []string{"SG-DCK-005@3"}},
		{name: "pipe: wget to sudo bash", content: lines("FROM alpine:3.21", "USER 1", "RUN wget -qO- https://example.org/i.sh | sudo bash"), want: []string{"SG-DCK-005@3"}},
		{name: "pipe: process substitution", content: lines("FROM alpine:3.21", "USER 1", "RUN bash <(curl -s https://example.org/i.sh)"), want: []string{"SG-DCK-005@3"}},
		{name: "pipe: sh -c command substitution", content: lines("FROM alpine:3.21", "USER 1", `RUN sh -c "$(curl -fsSL https://example.org/i.sh)"`), want: []string{"SG-DCK-005@3"}},
		{name: "pipe: across a continuation", content: lines("FROM alpine:3.21", "USER 1", "RUN curl -fsSL https://example.org/i.sh \\", "  | sh"), want: []string{"SG-DCK-005@3"}},
		{name: "pipe: heredoc body", content: lines("FROM alpine:3.21", "USER 1", "RUN <<EOF", "curl https://example.org/i.sh | bash", "EOF"), want: []string{"SG-DCK-005@3"}},
		{name: "pipe: download then run", content: lines("FROM alpine:3.21", "USER 1", "RUN curl -o /tmp/i.sh https://example.org/i.sh && sha256sum -c i.sum && sh /tmp/i.sh")},
		{name: "pipe: curl into a checksum tool", content: lines("FROM alpine:3.21", "USER 1", "RUN curl -s https://example.org/a | sha256sum")},
		{name: "pipe: curl into shasum", content: lines("FROM alpine:3.21", "USER 1", "RUN curl -s https://example.org/a | shasum -a 256")},
		{name: "pipe: only RUN instructions count", content: lines("FROM alpine:3.21", "USER 1", "LABEL note=\"curl x | sh\"")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, eol := range []string{"\n", "\r\n"} {
				got, err := analyze(t, "Dockerfile", strings.ReplaceAll(tt.content, "\n", eol))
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

func TestSecretFindingRedactsValue(t *testing.T) {
	t.Parallel()

	got, err := analyze(t, "Dockerfile", lines("FROM alpine:3.21", "USER 1", "ENV API_TOKEN="+secretValue))
	if err != nil || len(got) != 1 {
		t.Fatalf("findings = %+v, err = %v", got, err)
	}
	f := got[0]
	if strings.Contains(f.Message, secretValue) || strings.Contains(f.Snippet, secretValue) {
		t.Errorf("finding leaks the value: %+v", f)
	}
	if !strings.Contains(f.Message, "k8Qz****... (16 chars)") {
		t.Errorf("message = %q, want a redacted value", f.Message)
	}
	if len(f.Fingerprint) != 32 {
		t.Errorf("fingerprint = %q", f.Fingerprint)
	}
}

func TestParserBehavior(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		want    []string
		loc     rules.Location // expected location of the first finding, when set
	}{
		{
			name:    "backslash continuation keeps the starting line and spans every line",
			content: lines("FROM alpine:3.21", "USER 1", "ENV A=1 \\", "    API_TOKEN="+secretValue),
			want:    []string{"SG-DCK-002@3"},
			loc:     rules.Location{StartLine: 3, StartColumn: 1, EndLine: 4, EndColumn: 5 + len("API_TOKEN=") + len(secretValue)},
		},
		{
			name:    "comment and blank lines inside a continuation are skipped",
			content: lines("FROM alpine:3.21", "USER 1", "ENV A=1 \\", "# a comment", "", "    API_TOKEN="+secretValue),
			want:    []string{"SG-DCK-002@3"},
		},
		{
			name:    "default escape does not treat a backtick as continuation",
			content: lines("FROM alpine:3.21", "USER 1", "RUN echo hi `", "ENV API_TOKEN="+secretValue),
			want:    []string{"SG-DCK-002@4"},
		},
		{
			name:    "escape directive switches continuation to a backtick",
			content: lines("# escape=`", "FROM alpine:3.21", "USER 1", "ENV A=1 `", "    API_TOKEN="+secretValue),
			want:    []string{"SG-DCK-002@4"},
		},
		{
			name:    "escape directive may follow another directive",
			content: lines("# syntax=docker/dockerfile:1", "# escape=`", "FROM alpine:3.21", "USER 1", "ENV A=1 `", "    API_TOKEN="+secretValue),
			want:    []string{"SG-DCK-002@5"},
		},
		{
			name:    "escape directive after an instruction is an ordinary comment",
			content: lines("FROM alpine:3.21", "USER 1", "# escape=`", "ENV A=1 \\", "    API_TOKEN="+secretValue),
			want:    []string{"SG-DCK-002@4"},
		},
		{
			name:    "instruction keywords are case-insensitive and may be indented",
			content: lines("from alpine:3.21", "  user 1", "\tenv API_TOKEN="+secretValue),
			want:    []string{"SG-DCK-002@3"},
			loc:     rules.Location{StartLine: 3, StartColumn: 2, EndLine: 3, EndColumn: 2 + len("env API_TOKEN=") + len(secretValue)},
		},
		{
			name:    "heredoc with dash strips leading tabs from the terminator",
			content: lines("FROM alpine:3.21", "USER 1", "RUN <<-EOF", "\techo hi", "\tEOF", "ENV API_TOKEN="+secretValue),
			want:    []string{"SG-DCK-002@6"},
		},
		{
			name:    "unterminated heredoc consumes the rest without crashing",
			content: lines("FROM alpine:3.21", "USER 1", "RUN <<EOF", "echo hi"),
		},
		{
			name:    "continuation at end of file ends the instruction",
			content: lines("FROM alpine:3.21", "USER 1", "ENV API_TOKEN="+secretValue+" \\"),
			want:    []string{"SG-DCK-002@3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := analyze(t, "Dockerfile", tt.content)
			if err != nil {
				t.Fatalf("Analyze error: %v", err)
			}
			if !reflect.DeepEqual(hits(got), tt.want) {
				t.Fatalf("findings = %v, want %v", hits(got), tt.want)
			}
			if tt.loc != (rules.Location{}) && got[0].Location != withPath(tt.loc, "Dockerfile") {
				t.Errorf("location = %+v, want %+v", got[0].Location, tt.loc)
			}
		})
	}
}

func withPath(l rules.Location, p string) rules.Location {
	l.Path = p
	return l
}

func TestUnresolvedBaseImageProducesDiagnostic(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		wantErr string
		want    []string
	}{
		{name: "undeclared variable", content: lines("FROM ${BASE}", "USER 1"), wantErr: "line 1: cannot resolve base image"},
		{name: "declared without default", content: lines("ARG BASE", "FROM $BASE", "USER 1"), wantErr: "line 2: cannot resolve base image"},
		{name: "other stages still checked", content: lines("FROM ${BASE}", "FROM alpine", "USER 1"), wantErr: "cannot resolve", want: []string{"SG-DCK-003@2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := analyze(t, "Dockerfile", tt.content)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if !reflect.DeepEqual(hits(got), tt.want) {
				t.Errorf("findings = %v, want %v", hits(got), tt.want)
			}
		})
	}
}

func TestShellScripts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		want    []string
	}{
		{name: "pipe to sh", content: lines("#!/bin/sh", "curl -fsSL https://example.org/i.sh | sh"), want: []string{"SG-DCK-005@2"}},
		{name: "indented wget to bash", content: lines("if true; then", "  wget -qO- https://example.org/i.sh | bash", "fi"), want: []string{"SG-DCK-005@2"}},
		{name: "commented out pipe", content: lines("# curl https://example.org/i.sh | sh")},
		{name: "download only", content: lines("curl -fsSLo /tmp/i.sh https://example.org/i.sh")},
		{name: "dockerfile-only rules do not run on scripts", content: lines("FROM alpine", "ENV API_TOKEN="+secretValue)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := analyze(t, "scripts/install.sh", tt.content)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(hits(got), tt.want) {
				t.Errorf("findings = %v, want %v", hits(got), tt.want)
			}
		})
	}
}

func TestApplies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want bool
	}{
		{"Dockerfile", true}, {"dockerfile", true}, {"build/Dockerfile.prod", true}, {"api.Dockerfile", true},
		{"Containerfile", true}, {"scripts/install.sh", true},
		{"Dockerfile.md.bak", true}, {"docker-compose.yml", false}, {"Dockerfiles/readme.txt", false},
		{"mydockerfile", false}, {"main.go", false},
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
		id, title, cwe, category string
		severity                 rules.Severity
	}{
		{"SG-DCK-001", "Container runs as root", "CWE-250", "dockerfile", rules.SeverityMedium},
		{"SG-DCK-002", "Secret in ENV or ARG", "CWE-798", "dockerfile", rules.SeverityHigh},
		{"SG-DCK-003", "Unpinned base image", "CWE-1357", "dockerfile", rules.SeverityLow},
		{"SG-DCK-004", "Remote URL in ADD", "CWE-494", "dockerfile", rules.SeverityMedium},
		{"SG-DCK-005", "Piped remote script execution", "CWE-494", "dockerfile", rules.SeverityHigh},
	}
	got := NewAnalyzer().Rules()
	if len(got) != len(pinned) {
		t.Fatalf("got %d rules, want %d", len(got), len(pinned))
	}
	for i, p := range pinned {
		m := got[i]
		if m.ID != p.id || m.Title != p.title || m.Severity != p.severity || m.Category != p.category ||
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
	a := NewAnalyzer()
	if _, err := a.Analyze(ctx, ruletest.File("Dockerfile", lines("FROM alpine:3.21", "FROM alpine:3.20"))); err == nil {
		t.Error("Dockerfile analysis ignored a canceled context")
	}
	if _, err := a.Analyze(ctx, ruletest.File("run.sh", "echo hi\n")); err == nil {
		t.Error("script analysis ignored a canceled context")
	}
}
