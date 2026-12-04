// Package compose implements the SG-CMP rules on the YAML node tree of Docker
// Compose files, so findings carry exact line and column positions.
package compose

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/rulekit"
)

// Rule IDs owned by this package.
const (
	RulePrivileged   = "SG-CMP-001"
	RuleDockerSocket = "SG-CMP-002"
	RuleDataPort     = "SG-CMP-003"
)

// maxMergeDepth bounds YAML merge-key and alias resolution.
const maxMergeDepth = 8

// dataStorePorts are the container ports of common databases and caches.
var dataStorePorts = map[int]bool{
	5432: true, 3306: true, 1433: true, 27017: true, 6379: true,
	11211: true, 9200: true, 5984: true, 9042: true, 2379: true,
}

// dockerSockets are the normalized (forward-slash) engine endpoints.
var dockerSockets = map[string]bool{
	"/var/run/docker.sock":   true,
	"//var/run/docker.sock":  true,
	"//./pipe/docker_engine": true,
}

// Analyzer reports Docker Compose misconfigurations (SG-CMP-001 to SG-CMP-003).
type Analyzer struct {
	set *rulekit.Set
}

// NewAnalyzer returns an Analyzer for the Compose rules.
func NewAnalyzer() *Analyzer {
	return &Analyzer{set: rulekit.NewSet([]rules.RuleMetadata{
		{
			ID: RulePrivileged, Name: "PrivilegedContainer", Title: "Privileged container",
			Description: "A service runs with privileged: true, which gives it nearly all host capabilities.",
			Remediation: "Remove privileged and grant only the required capabilities via cap_add.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/250.html",
			Severity:    rules.SeverityHigh, CWE: []string{"CWE-250"}, Category: "compose", Precision: "very-high",
		},
		{
			ID: RuleDockerSocket, Name: "DockerSocketMounted", Title: "Docker socket mounted",
			Description: "A service mounts the Docker engine socket, which is equivalent to root access on the host.",
			Remediation: "Remove the mount; if API access is required, use a socket proxy with a read-only allowlist.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/668.html",
			Severity:    rules.SeverityCritical, CWE: []string{"CWE-668"}, Category: "compose", Precision: "very-high",
		},
		{
			ID: RuleDataPort, Name: "DataStorePortExposed", Title: "Data-store port bound to all interfaces",
			Description: "A database or cache port is published on every host interface instead of loopback.",
			Remediation: `Bind to loopback, for example "127.0.0.1:5432:5432", or keep the service on an internal network only.`,
			HelpURI:     "https://cwe.mitre.org/data/definitions/1327.html",
			Severity:    rules.SeverityMedium, CWE: []string{"CWE-1327"}, Category: "compose", Precision: "high",
		},
	})}
}

// Rules returns the metadata of the rules this analyzer owns.
func (a *Analyzer) Rules() []rules.RuleMetadata { return a.set.Rules() }

// Applies matches docker-compose*.yml|yaml and compose*.yml|yaml.
func (a *Analyzer) Applies(relPath string) bool {
	base := strings.ToLower(path.Base(relPath))
	for _, pattern := range [...]string{"docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml"} {
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
	}
	return false
}

// Analyze checks the services of a Compose file. A YAML syntax error is
// returned as an error so the engine reports a diagnostic.
func (a *Analyzer) Analyze(ctx context.Context, file *rules.SourceFile) ([]rules.Finding, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(file.Content, &doc); err != nil {
		return nil, fmt.Errorf("parse compose file: %w", err)
	}
	root := resolve(&doc, 0)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, nil
	}
	services := resolve(lookup(root, "services"), 0)
	if services == nil || services.Kind != yaml.MappingNode {
		return nil, nil
	}

	var findings []rules.Finding
	for i := 0; i+1 < len(services.Content); i += 2 {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		name := services.Content[i].Value
		svc := resolve(services.Content[i+1], 0)
		if svc == nil || svc.Kind != yaml.MappingNode {
			continue
		}
		findings = a.privileged(findings, file, name, svc)
		findings = a.volumes(findings, file, name, svc)
		findings = a.ports(findings, file, name, svc)
	}
	return findings, nil
}

// resolve unwraps document nodes and follows aliases.
func resolve(n *yaml.Node, depth int) *yaml.Node {
	for n != nil && depth <= maxMergeDepth {
		switch n.Kind {
		case yaml.DocumentNode:
			if len(n.Content) == 0 {
				return nil
			}
			n = n.Content[0]
		case yaml.AliasNode:
			n = n.Alias
		default:
			return n
		}
		depth++
	}
	return nil
}

// lookup returns the value node of key in mapping m, following YAML merge
// keys ("<<: *anchor"). Direct keys win over merged ones.
func lookup(m *yaml.Node, key string) *yaml.Node {
	return lookupIn(m, key, 0, map[*yaml.Node]bool{})
}

// lookupIn is lookup with a visited set. The search returns on its first hit,
// so a mapping that was already searched can only miss again: skipping it
// keeps shared aliases ("<<: [*a, *a, ...]" nested deeply) from exploding.
func lookupIn(m *yaml.Node, key string, depth int, visited map[*yaml.Node]bool) *yaml.Node {
	m = resolve(m, depth)
	if m == nil || m.Kind != yaml.MappingNode || depth > maxMergeDepth || visited[m] {
		return nil
	}
	visited[m] = true
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != "<<" {
			continue
		}
		merged := resolve(m.Content[i+1], depth+1)
		if merged == nil {
			continue
		}
		sources := []*yaml.Node{merged}
		if merged.Kind == yaml.SequenceNode {
			sources = merged.Content
		}
		for _, src := range sources {
			if v := lookupIn(src, key, depth+1, visited); v != nil {
				return v
			}
		}
	}
	return nil
}

// nodeLocation returns the span of a scalar node on its line.
func nodeLocation(n *yaml.Node) rules.Location {
	width := utf8.RuneCountInString(n.Value)
	if n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
		width += 2
	}
	return rules.Location{StartLine: n.Line, StartColumn: n.Column, EndLine: n.Line, EndColumn: n.Column + width}
}

func (a *Analyzer) privileged(out []rules.Finding, file *rules.SourceFile, svc string, m *yaml.Node) []rules.Finding {
	v := resolve(lookup(m, "privileged"), 0)
	if v == nil || v.Kind != yaml.ScalarNode || v.Tag != "!!bool" {
		return out
	}
	var on bool
	if v.Decode(&on) != nil || !on {
		return out
	}
	return append(out, a.set.Finding(RulePrivileged, file.RelPath, nodeLocation(v),
		fmt.Sprintf("Service %s runs as a privileged container", svc), svc))
}

func (a *Analyzer) volumes(out []rules.Finding, file *rules.SourceFile, svc string, m *yaml.Node) []rules.Finding {
	list := resolve(lookup(m, "volumes"), 0)
	if list == nil || list.Kind != yaml.SequenceNode {
		return out
	}
	for _, item := range list.Content {
		item = resolve(item, 0)
		if item == nil {
			continue
		}
		var src *yaml.Node
		switch item.Kind {
		case yaml.ScalarNode:
			src = item
		case yaml.MappingNode:
			src = resolve(lookup(item, "source"), 0)
		}
		if src == nil || src.Kind != yaml.ScalarNode {
			continue
		}
		source := src.Value
		if item.Kind == yaml.ScalarNode {
			source = shortVolumeSource(src.Value)
		}
		if isDockerSocket(source) {
			out = append(out, a.set.Finding(RuleDockerSocket, file.RelPath, nodeLocation(src),
				fmt.Sprintf("Service %s mounts the Docker socket", svc), svc+"|"+source))
		}
	}
	return out
}

// shortVolumeSource returns the host part of a "src:dst[:mode]" volume.
func shortVolumeSource(spec string) string {
	// A Windows drive letter ("C:\x" or "C:/x") is part of the source.
	if len(spec) >= 3 && spec[1] == ':' && (spec[2] == '\\' || spec[2] == '/') &&
		(spec[0]|0x20 >= 'a' && spec[0]|0x20 <= 'z') {
		if i := strings.IndexByte(spec[2:], ':'); i >= 0 {
			return spec[:2+i]
		}
		return spec
	}
	src, _, _ := strings.Cut(spec, ":")
	return src
}

func isDockerSocket(source string) bool {
	return dockerSockets[strings.ToLower(strings.ReplaceAll(source, `\`, "/"))]
}

func (a *Analyzer) ports(out []rules.Finding, file *rules.SourceFile, svc string, m *yaml.Node) []rules.Finding {
	list := resolve(lookup(m, "ports"), 0)
	if list == nil || list.Kind != yaml.SequenceNode {
		return out
	}
	for _, item := range list.Content {
		item = resolve(item, 0)
		if item == nil {
			continue
		}
		var (
			target string
			ip     string
			loc    rules.Location
		)
		switch item.Kind {
		case yaml.ScalarNode:
			target, ip = parseShortPort(item.Value)
			loc = nodeLocation(item)
		case yaml.MappingNode:
			if t := resolve(lookup(item, "target"), 0); t != nil {
				target = t.Value
			}
			if h := resolve(lookup(item, "host_ip"), 0); h != nil {
				ip = h.Value
			}
			loc = rules.Location{StartLine: item.Line, StartColumn: item.Column, EndLine: item.Line, EndColumn: item.Column + 1}
		}
		port, ok := exposedDataStorePort(target)
		if ok && (ip == "" || ip == "0.0.0.0" || ip == "::") {
			out = append(out, a.set.Finding(RuleDataPort, file.RelPath, loc,
				fmt.Sprintf("Service %s publishes data-store port %d on all interfaces", svc, port),
				svc+"|"+target+"|"+ip))
		}
	}
	return out
}

// parseShortPort splits "[ip:][host:]container[/proto]" into the container
// port (or range) and the host IP.
func parseShortPort(spec string) (container, ip string) {
	spec, _, _ = strings.Cut(spec, "/")
	if strings.HasPrefix(spec, "[") {
		if end := strings.Index(spec, "]"); end > 0 {
			ip = spec[1:end]
			spec = strings.TrimPrefix(spec[end+1:], ":")
		}
	}
	parts := strings.Split(spec, ":")
	switch {
	case ip != "":
		return parts[len(parts)-1], ip
	case len(parts) >= 3:
		return parts[len(parts)-1], parts[0]
	default:
		return parts[len(parts)-1], ""
	}
}

// exposedDataStorePort returns the first data-store port inside the container
// port or range, if any.
func exposedDataStorePort(target string) (int, bool) {
	lo, hi, isRange := strings.Cut(target, "-")
	first, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return 0, false
	}
	last := first
	if isRange {
		if last, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil || last < first || last-first > 65535 {
			return 0, false
		}
	}
	for p := first; p <= last; p++ {
		if dataStorePorts[p] {
			return p, true
		}
	}
	return 0, false
}
