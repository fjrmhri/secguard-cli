package dockerfile

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/rulekit"
	"github.com/fjrmhri/secguard-cli/internal/rules/secrets"
)

// Rule IDs owned by this package.
const (
	RuleRootUser       = "SG-DCK-001"
	RuleSecretInEnv    = "SG-DCK-002"
	RuleUnpinnedImage  = "SG-DCK-003"
	RuleRemoteAdd      = "SG-DCK-004"
	RulePipedScriptRun = "SG-DCK-005"
)

var (
	pipeToShellRE   = regexp.MustCompile(`\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`)
	shellFromURLRE  = regexp.MustCompile(`\b(?:ba)?sh\s+<\(\s*(?:curl|wget)\b`)
	shellCmdSubstRE = regexp.MustCompile(`\b(?:ba|z|da)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b`)

	varRefRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
)

// Analyzer reports Dockerfile misconfigurations (SG-DCK-001 to SG-DCK-005).
type Analyzer struct {
	set *rulekit.Set
}

// NewAnalyzer returns an Analyzer for the Dockerfile rules.
func NewAnalyzer() *Analyzer {
	return &Analyzer{set: rulekit.NewSet([]rules.RuleMetadata{
		{
			ID: RuleRootUser, Name: "ContainerRunsAsRoot", Title: "Container runs as root",
			Description: "The final build stage never switches to an unprivileged user, so the container process runs as root.",
			Remediation: "RUN adduser -D -u 10001 app, followed by USER 10001.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/250.html",
			Severity:    rules.SeverityMedium, CWE: []string{"CWE-250"}, Category: "dockerfile", Precision: "high",
		},
		{
			ID: RuleSecretInEnv, Name: "SecretInEnvOrArg", Title: "Secret in ENV or ARG",
			Description: "An ENV or ARG instruction sets a credential-like variable to a literal value that stays in the image history.",
			Remediation: "Use BuildKit secrets: RUN --mount=type=secret,id=api_token ...",
			HelpURI:     "https://cwe.mitre.org/data/definitions/798.html",
			Severity:    rules.SeverityHigh, CWE: []string{"CWE-798"}, Category: "dockerfile", Precision: "medium",
		},
		{
			ID: RuleUnpinnedImage, Name: "UnpinnedBaseImage", Title: "Unpinned base image",
			Description: "A base image has no tag or uses the mutable latest tag, so builds are not reproducible.",
			Remediation: "FROM alpine:3.21@sha256:<digest>",
			HelpURI:     "https://cwe.mitre.org/data/definitions/1357.html",
			Severity:    rules.SeverityLow, CWE: []string{"CWE-1357"}, Category: "dockerfile", Precision: "high",
		},
		{
			ID: RuleRemoteAdd, Name: "RemoteURLInAdd", Title: "Remote URL in ADD",
			Description: "ADD downloads a remote resource without verifying its integrity.",
			Remediation: "ADD --checksum=sha256:<hash> <url> <dest>, or download and verify in RUN.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/494.html",
			Severity:    rules.SeverityMedium, CWE: []string{"CWE-494"}, Category: "dockerfile", Precision: "high",
		},
		{
			ID: RulePipedScriptRun, Name: "PipedRemoteScript", Title: "Piped remote script execution",
			Description: "A remote script is downloaded and piped straight into a shell without verification.",
			Remediation: "Download to a file, verify a checksum or signature, then execute.",
			HelpURI:     "https://cwe.mitre.org/data/definitions/494.html",
			Severity:    rules.SeverityHigh, CWE: []string{"CWE-494"}, Category: "dockerfile", Precision: "medium",
		},
	})}
}

// Rules returns the metadata of the rules this analyzer owns.
func (a *Analyzer) Rules() []rules.RuleMetadata { return a.set.Rules() }

// Applies matches Dockerfile, Dockerfile.*, *.Dockerfile, Containerfile and
// shell scripts (for SG-DCK-005).
func (a *Analyzer) Applies(relPath string) bool {
	return isDockerfile(relPath) || isShellScript(relPath)
}

func isDockerfile(relPath string) bool {
	base := strings.ToLower(path.Base(relPath))
	return base == "dockerfile" || base == "containerfile" ||
		strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile")
}

func isShellScript(relPath string) bool {
	return strings.HasSuffix(strings.ToLower(path.Base(relPath)), ".sh")
}

// Analyze checks file. Unresolvable base image references are returned as an
// error together with the findings, so the engine reports a diagnostic.
func (a *Analyzer) Analyze(ctx context.Context, file *rules.SourceFile) ([]rules.Finding, error) {
	if !isDockerfile(file.RelPath) {
		return a.scanShellScript(ctx, file)
	}

	instrs := parse(file.Lines)
	p := build(instrs)

	var (
		findings []rules.Finding
		problems []string
	)
	findings = append(findings, a.rootUser(file, p)...)
	for si := range p.Stages {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		f, problem := a.unpinnedImage(file, p, si)
		findings = append(findings, f...)
		if problem != "" {
			problems = append(problems, problem)
		}
	}
	for _, in := range instrs {
		switch in.Keyword {
		case "ENV":
			findings = append(findings, a.secretVars(file, in, true)...)
		case "ARG":
			findings = append(findings, a.secretVars(file, in, false)...)
		case "ADD":
			findings = append(findings, a.remoteAdd(file, in)...)
		case "RUN":
			if pipesRemoteScript(in.Args) {
				findings = append(findings, a.set.Finding(RulePipedScriptRun, file.RelPath, in.location(),
					"Remote script is downloaded and piped into a shell", "run|"+normalize(in.Args)))
			}
		}
	}
	return findings, rulekit.JoinProblems(problems)
}

func (a *Analyzer) scanShellScript(ctx context.Context, file *rules.SourceFile) ([]rules.Finding, error) {
	var findings []rules.Finding
	for i, l := range file.Lines {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return findings, err
			}
		}
		text := strings.TrimLeft(l.Text, " \t")
		if strings.HasPrefix(text, "#") || !pipesRemoteScript(text) {
			continue
		}
		start := len(l.Text) - len(text)
		findings = append(findings, a.set.Finding(RulePipedScriptRun, file.RelPath,
			rulekit.Span(l.Number, l.Text, start, len(strings.TrimRight(l.Text, " \t"))),
			"Remote script is downloaded and piped into a shell", "sh|"+normalize(text)))
	}
	return findings, nil
}

func pipesRemoteScript(s string) bool {
	return pipeToShellRE.MatchString(s) || shellFromURLRE.MatchString(s) || shellCmdSubstRE.MatchString(s)
}

func normalize(s string) string { return strings.Join(strings.Fields(s), " ") }

// rootUser implements SG-DCK-001 for the final stage. USER is inherited from
// the parent stage when the final stage is built FROM an earlier one.
func (a *Analyzer) rootUser(file *rules.SourceFile, p parsed) []rules.Finding {
	if len(p.Stages) == 0 {
		return nil
	}
	finalStage := p.Stages[len(p.Stages)-1]
	idx := len(p.Stages) - 1
	for hops := 0; hops <= len(p.Stages); hops++ {
		s := p.Stages[idx]
		if user, in, ok := lastUser(s); ok {
			if isRootUser(user) {
				return []rules.Finding{a.set.Finding(RuleRootUser, file.RelPath, in.location(),
					fmt.Sprintf("Container runs as root: USER %s", user), "user|"+user)}
			}
			return nil
		}
		parent := stageIndex(p, s.Image, idx)
		if parent < 0 {
			if strings.Contains(strings.ToLower(imageTag(s.Image)), "nonroot") {
				return nil
			}
			break
		}
		idx = parent
	}
	return []rules.Finding{a.set.Finding(RuleRootUser, file.RelPath, finalStage.From.location(),
		"Final stage never sets USER, so the container runs as root", "nouser")}
}

func lastUser(s stage) (user string, in instruction, ok bool) {
	for _, i := range s.Instrs {
		if i.Keyword == "USER" {
			if w := splitWords(i.Args); len(w) > 0 {
				user, in, ok = w[0], i, true
			}
		}
	}
	return user, in, ok
}

func isRootUser(user string) bool {
	name, _, _ := strings.Cut(user, ":")
	return name == "root" || name == "0"
}

// stageIndex returns the index of the earlier stage named image, or -1.
func stageIndex(p parsed, image string, before int) int {
	name := strings.ToLower(image)
	for i := before - 1; i >= 0; i-- {
		if p.Stages[i].Name != "" && p.Stages[i].Name == name {
			return i
		}
	}
	return -1
}

// imageTag returns the tag of an image reference, or "" when it has none.
func imageTag(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	last := ref[strings.LastIndex(ref, "/")+1:]
	_, tag, _ := strings.Cut(last, ":")
	return tag
}

// unpinnedImage implements SG-DCK-003 for the stage at index si.
func (a *Analyzer) unpinnedImage(file *rules.SourceFile, p parsed, si int) ([]rules.Finding, string) {
	s := p.Stages[si]
	image := s.Image
	if image == "" || strings.EqualFold(image, "scratch") || stageIndex(p, image, si) >= 0 {
		return nil, ""
	}
	if strings.Contains(image, "$") {
		resolved, ok := expand(image, p.GlobalArgs)
		if !ok {
			return nil, fmt.Sprintf("line %d: cannot resolve base image %q", s.From.Line, image)
		}
		image = resolved
	}
	if strings.Contains(image, "@") {
		return nil, ""
	}
	if tag := imageTag(image); tag != "" && !strings.EqualFold(tag, "latest") {
		return nil, ""
	}
	return []rules.Finding{a.set.Finding(RuleUnpinnedImage, file.RelPath, s.From.location(),
		fmt.Sprintf("Base image %s is not pinned to a version or digest", image), "from|"+image)}, ""
}

// expand substitutes ARG defaults into ref; ok is false if a reference has no
// known value.
func expand(ref string, args map[string]string) (string, bool) {
	ok := true
	out := varRefRE.ReplaceAllStringFunc(ref, func(m string) string {
		sub := varRefRE.FindStringSubmatch(m)
		name, fallback := sub[1], sub[2]
		if name == "" {
			name = sub[3]
		}
		if v, found := args[name]; found && v != "" {
			return v
		}
		if strings.Contains(m, "-") && name == sub[1] {
			return fallback
		}
		ok = false
		return m
	})
	return out, ok
}

// secretVars implements SG-DCK-002 for an ENV or ARG instruction.
func (a *Analyzer) secretVars(file *rules.SourceFile, in instruction, legacy bool) []rules.Finding {
	var out []rules.Finding
	for _, kv := range keyValues(in.Args, legacy) {
		if !kv.HasValue || kv.Value == "" || !secrets.IsSensitiveName(kv.Key) || secrets.IsPlaceholder(kv.Value) {
			continue
		}
		out = append(out, a.set.Finding(RuleSecretInEnv, file.RelPath, in.location(),
			fmt.Sprintf("%s %s is set to a hardcoded value: %s", in.Keyword, kv.Key, secrets.Redact(kv.Value)),
			in.Keyword+"|"+kv.Key+"|"+kv.Value))
	}
	return out
}

// remoteAdd implements SG-DCK-004.
func (a *Analyzer) remoteAdd(file *rules.SourceFile, in instruction) []rules.Finding {
	var words []string
	if strings.HasPrefix(in.Args, "[") {
		if err := json.Unmarshal([]byte(in.Args), &words); err != nil {
			words = nil
		}
	} else {
		words = splitWords(in.Args)
	}

	var sources []string
	checksum := false
	for _, w := range words {
		switch {
		case strings.HasPrefix(w, "--checksum="):
			checksum = true
		case strings.HasPrefix(w, "--"):
		default:
			sources = append(sources, w)
		}
	}
	if checksum || len(sources) < 2 {
		return nil
	}
	var out []rules.Finding
	for _, src := range sources[:len(sources)-1] {
		if isRemoteSource(src) {
			out = append(out, a.set.Finding(RuleRemoteAdd, file.RelPath, in.location(),
				"ADD fetches a remote URL without a checksum", "add|"+src))
		}
	}
	return out
}

func isRemoteSource(src string) bool {
	s := strings.ToLower(src)
	for _, prefix := range [...]string{"http://", "https://", "git://", "git@", "git+", "ssh://"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}
