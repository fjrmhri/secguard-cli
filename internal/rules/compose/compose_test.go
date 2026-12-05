package compose

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/ruletest"
)

func analyze(t *testing.T, content string) ([]rules.Finding, error) {
	t.Helper()
	return NewAnalyzer().Analyze(context.Background(), ruletest.File("docker-compose.yml", content))
}

func lines(l ...string) string { return strings.Join(l, "\n") + "\n" }

// hits renders findings as "RULE@line:col".
func hits(findings []rules.Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, fmt.Sprintf("%s@%d:%d", f.RuleID, f.Location.StartLine, f.Location.StartColumn))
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
		// SG-CMP-001
		{name: "privileged true", content: lines("services:", "  web:", "    image: nginx", "    privileged: true"), want: []string{"SG-CMP-001@4:17"}},
		{name: "privileged in a second service", content: lines("services:", "  a:", "    image: x", "  b:", "    privileged: true"), want: []string{"SG-CMP-001@5:17"}},
		{name: "privileged via merge key", content: lines("x-base: &base", "  privileged: true", "services:", "  web:", "    <<: *base", "    image: x"), want: []string{"SG-CMP-001@2:15"}},
		{name: "privileged false", content: lines("services:", "  web:", "    privileged: false")},
		{name: "privileged as a string is not a boolean", content: lines("services:", "  web:", `    privileged: "true"`)},
		{name: "privileged key outside services", content: lines("x-meta:", "  privileged: true", "services:", "  web:", "    image: x")},
		{name: "cap_add instead of privileged", content: lines("services:", "  web:", "    cap_add:", "      - NET_ADMIN")},
		{name: "merge key overridden locally", content: lines("x-base: &base", "  privileged: true", "services:", "  web:", "    <<: *base", "    privileged: false")},

		// SG-CMP-002
		{name: "docker socket short syntax", content: lines("services:", "  ci:", "    volumes:", "      - /var/run/docker.sock:/var/run/docker.sock"), want: []string{"SG-CMP-002@4:9"}},
		{name: "docker socket with mode", content: lines("services:", "  ci:", "    volumes:", `      - "/var/run/docker.sock:/var/run/docker.sock:ro"`), want: []string{"SG-CMP-002@4:9"}},
		{name: "docker socket double slash", content: lines("services:", "  ci:", "    volumes:", "      - //var/run/docker.sock:/var/run/docker.sock"), want: []string{"SG-CMP-002@4:9"}},
		{name: "docker socket windows pipe", content: lines("services:", "  ci:", "    volumes:", `      - '\\.\pipe\docker_engine:\\.\pipe\docker_engine'`), want: []string{"SG-CMP-002@4:9"}},
		{name: "docker socket long syntax", content: lines("services:", "  ci:", "    volumes:", "      - type: bind", "        source: /var/run/docker.sock", "        target: /var/run/docker.sock"), want: []string{"SG-CMP-002@5:17"}},
		{name: "named volume", content: lines("services:", "  ci:", "    volumes:", "      - data:/var/lib/data")},
		{name: "socket only as the container path", content: lines("services:", "  ci:", "    volumes:", "      - ./proxy.sock:/var/run/docker.sock")},
		{name: "windows drive source is not the pipe", content: lines("services:", "  ci:", "    volumes:", `      - 'C:\data:/data'`)},
		{name: "long syntax with another source", content: lines("services:", "  ci:", "    volumes:", "      - type: bind", "        source: ./app", "        target: /app")},
		{name: "top-level volumes are not service mounts", content: lines("volumes:", "  - /var/run/docker.sock:/x", "services:", "  ci:", "    image: x")},

		// SG-CMP-003
		{name: "postgres on all interfaces", content: lines("services:", "  db:", "    ports:", `      - "5432:5432"`), want: []string{"SG-CMP-003@4:9"}},
		{name: "redis with protocol suffix", content: lines("services:", "  cache:", "    ports:", `      - "6379:6379/tcp"`), want: []string{"SG-CMP-003@4:9"}},
		{name: "explicit 0.0.0.0", content: lines("services:", "  db:", "    ports:", `      - "0.0.0.0:3306:3306"`), want: []string{"SG-CMP-003@4:9"}},
		{name: "ipv6 any address", content: lines("services:", "  db:", "    ports:", `      - "[::]:27017:27017"`), want: []string{"SG-CMP-003@4:9"}},
		{name: "container port only", content: lines("services:", "  db:", "    ports:", `      - "5432"`), want: []string{"SG-CMP-003@4:9"}},
		{name: "unquoted integer port", content: lines("services:", "  db:", "    ports:", "      - 5432"), want: []string{"SG-CMP-003@4:9"}},
		{name: "different host port", content: lines("services:", "  db:", "    ports:", `      - "15432:5432"`), want: []string{"SG-CMP-003@4:9"}},
		{name: "port range containing a data-store port", content: lines("services:", "  db:", "    ports:", `      - "9200-9300:9200-9300"`), want: []string{"SG-CMP-003@4:9"}},
		{name: "long syntax without host ip", content: lines("services:", "  db:", "    ports:", "      - target: 5432", "        published: 5432"), want: []string{"SG-CMP-003@4:9"}},
		{name: "long syntax with any host ip", content: lines("services:", "  db:", "    ports:", "      - target: 6379", "        host_ip: 0.0.0.0"), want: []string{"SG-CMP-003@4:9"}},
		{name: "loopback binding", content: lines("services:", "  db:", "    ports:", `      - "127.0.0.1:5432:5432"`)},
		{name: "ipv6 loopback binding", content: lines("services:", "  db:", "    ports:", `      - "[::1]:5432:5432"`)},
		{name: "long syntax on loopback", content: lines("services:", "  db:", "    ports:", "      - target: 5432", "        host_ip: 127.0.0.1")},
		{name: "web port", content: lines("services:", "  web:", "    ports:", `      - "8080:80"`, `      - "443:443"`)},
		{name: "expose is ignored", content: lines("services:", "  db:", "    expose:", `      - "5432"`)},
		{name: "range without a data-store port", content: lines("services:", "  web:", "    ports:", `      - "8000-8010:8000-8010"`)},
		{name: "data-store port only as the host port", content: lines("services:", "  web:", "    ports:", `      - "5432:80"`)},
		{name: "unparseable port is ignored", content: lines("services:", "  web:", "    ports:", `      - "${PORT}:abc"`)},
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

func TestFindingSpans(t *testing.T) {
	t.Parallel()

	got, err := analyze(t, lines("services:", "  db:", "    privileged: true", "    ports:", `      - "5432:5432"`))
	if err != nil || len(got) != 2 {
		t.Fatalf("findings = %+v, err = %v", got, err)
	}
	want := []rules.Location{
		{Path: "docker-compose.yml", StartLine: 3, StartColumn: 17, EndLine: 3, EndColumn: 21},
		{Path: "docker-compose.yml", StartLine: 5, StartColumn: 9, EndLine: 5, EndColumn: 20},
	}
	for i, f := range got {
		if f.Location != want[i] {
			t.Errorf("finding %d location = %+v, want %+v", i, f.Location, want[i])
		}
		if len(f.Fingerprint) != 32 {
			t.Errorf("finding %d fingerprint = %q", i, f.Fingerprint)
		}
	}
}

func TestMultipleFindingsPerService(t *testing.T) {
	t.Parallel()

	got, err := analyze(t, lines(
		"services:",
		"  db:",
		"    privileged: true",
		"    volumes:",
		"      - /var/run/docker.sock:/var/run/docker.sock",
		"      - data:/var/lib/data",
		"    ports:",
		`      - "5432:5432"`,
		`      - "127.0.0.1:6379:6379"`,
	))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"SG-CMP-001@3:17", "SG-CMP-002@5:9", "SG-CMP-003@8:9"}
	if !reflect.DeepEqual(hits(got), want) {
		t.Errorf("findings = %v, want %v", hits(got), want)
	}
}

func TestMalformedAndUnusualDocuments(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		wantErr bool
	}{
		{name: "invalid yaml", content: "services:\n  web: [unclosed\n", wantErr: true},
		{name: "tab indentation", content: "services:\n\tweb:\n", wantErr: true},
		{name: "empty file"},
		{name: "scalar document", content: "just text\n"},
		{name: "list document", content: "- a\n- b\n"},
		{name: "services is a list", content: "services:\n  - web\n"},
		{name: "service is null", content: "services:\n  web:\n"},
		{name: "service is a scalar", content: "services:\n  web: x\n"},
		{name: "volumes is a mapping", content: "services:\n  web:\n    volumes:\n      a: b\n"},
		{name: "ports contain a null", content: "services:\n  web:\n    ports:\n      -\n"},
		{name: "volume item is a list", content: "services:\n  web:\n    volumes:\n      - [a, b]\n"},
		{name: "long volume without a source", content: "services:\n  web:\n    volumes:\n      - type: tmpfs\n        target: /tmp\n"},
		{name: "merge key to a missing anchor chain", content: "services:\n  web:\n    <<: [{a: 1}, {privileged: false}]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := analyze(t, tt.content)
			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(got) != 0 {
				t.Errorf("findings = %v, want none", hits(got))
			}
		})
	}
}

func TestMergeKeyList(t *testing.T) {
	t.Parallel()

	got, err := analyze(t, lines(
		"x-a: &a", "  image: x",
		"x-b: &b", "  privileged: true",
		"services:", "  web:", "    <<: [*a, *b]",
	))
	if err != nil || !reflect.DeepEqual(hits(got), []string{"SG-CMP-001@4:15"}) {
		t.Errorf("findings = %v, err = %v", hits(got), err)
	}
}

func TestShortVolumeSource(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"/a:/b":                 "/a",
		"/a:/b:ro":              "/a",
		"named:/b":              "named",
		`C:\data:/data`:         `C:\data`,
		`C:/data:/data:ro`:      "C:/data",
		`C:\data`:               `C:\data`,
		"/var/run/docker.sock":  "/var/run/docker.sock",
		"1:/b":                  "1",
		`\\.\pipe\x:\\.\pipe\y`: `\\.\pipe\x`,
	}
	for in, want := range tests {
		if got := shortVolumeSource(in); got != want {
			t.Errorf("shortVolumeSource(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseShortPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in, container, ip string
	}{
		{"5432", "5432", ""},
		{"5432:5432", "5432", ""},
		{"127.0.0.1:5432:5432", "5432", "127.0.0.1"},
		{"0.0.0.0::5432", "5432", "0.0.0.0"},
		{"[::1]:5432:5432", "5432", "::1"},
		{"[::]:80:5432/udp", "5432", "::"},
		{"5430-5440:5430-5440/tcp", "5430-5440", ""},
	}
	for _, tt := range tests {
		c, ip := parseShortPort(tt.in)
		if c != tt.container || ip != tt.ip {
			t.Errorf("parseShortPort(%q) = (%q, %q), want (%q, %q)", tt.in, c, ip, tt.container, tt.ip)
		}
	}
}

func TestExposedDataStorePort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		port int
		ok   bool
	}{
		{"5432", 5432, true}, {"2379", 2379, true}, {"9199-9201", 9200, true},
		{"80", 0, false}, {"", 0, false}, {"x", 0, false}, {"9300-9200", 0, false}, {"1-x", 0, false},
		{"0-70000", 0, false},
	}
	for _, tt := range tests {
		port, ok := exposedDataStorePort(tt.in)
		if port != tt.port || ok != tt.ok {
			t.Errorf("exposedDataStorePort(%q) = (%d, %v), want (%d, %v)", tt.in, port, ok, tt.port, tt.ok)
		}
	}
}

func TestApplies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want bool
	}{
		{"docker-compose.yml", true}, {"docker-compose.yaml", true}, {"docker-compose.prod.yml", true},
		{"deploy/docker-compose.override.yaml", true}, {"compose.yml", true}, {"compose.yaml", true},
		{"compose.dev.yml", true}, {"Docker-Compose.YML", true},
		{"docker-compose.json", false}, {"compose.txt", false}, {"mycompose.yml", false}, {"values.yaml", false},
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
		{"SG-CMP-001", "Privileged container", "CWE-250", rules.SeverityHigh},
		{"SG-CMP-002", "Docker socket mounted", "CWE-668", rules.SeverityCritical},
		{"SG-CMP-003", "Data-store port bound to all interfaces", "CWE-1327", rules.SeverityMedium},
	}
	got := NewAnalyzer().Rules()
	if len(got) != len(pinned) {
		t.Fatalf("got %d rules, want %d", len(got), len(pinned))
	}
	for i, p := range pinned {
		m := got[i]
		if m.ID != p.id || m.Title != p.title || m.Severity != p.severity || m.Category != "compose" ||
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
	file := ruletest.File("compose.yml", lines("services:", "  a:", "    image: x"))
	if _, err := NewAnalyzer().Analyze(ctx, file); err == nil {
		t.Error("Analyze ignored a canceled context")
	}
}

// TestMergeKeyFanOutStaysFast guards against exponential work: six levels of
// anchors that each merge the previous level fifty times.
func TestMergeKeyFanOutStaysFast(t *testing.T) {
	t.Parallel()

	const levels, fanOut = 6, 50
	refs := func(anchor string) string {
		return "[" + strings.TrimSuffix(strings.Repeat("*"+anchor+", ", fanOut), ", ") + "]"
	}
	var b strings.Builder
	b.WriteString("x0: &a0\n  privileged: true\n")
	for i := 1; i < levels; i++ {
		fmt.Fprintf(&b, "x%d: &a%d\n  <<: %s\n", i, i, refs(fmt.Sprintf("a%d", i-1)))
	}
	fmt.Fprintf(&b, "services:\n  web:\n    <<: %s\n  other:\n    <<: %s\n    image: x\n", refs(fmt.Sprintf("a%d", levels-1)), refs(fmt.Sprintf("a%d", levels-1)))

	done := make(chan []rules.Finding, 1)
	go func() {
		got, _ := analyze(t, b.String())
		done <- got
	}()
	select {
	case got := <-done:
		if len(got) != 2 {
			t.Errorf("findings = %v, want privileged found in both services", hits(got))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("merge-key resolution did not finish: work is not bounded")
	}
}
