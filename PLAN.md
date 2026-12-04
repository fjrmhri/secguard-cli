# secguard-cli — Architecture and Delivery Plan (MVP v0.1.0)

`secguard-cli` is an open-source, cross-platform, single-binary CLI that performs local, offline-first, read-only defensive security audits: hardcoded secret detection, infrastructure misconfiguration detection, and Git hygiene checks. It ships with a native Claude Code Agent Skill (`skills/secguard-audit/SKILL.md`).

- Module: `github.com/fjrmhri/secguard-cli`
- Language: Go 1.27 (see `go.mod`)
- Runtime dependencies: `github.com/spf13/cobra`, `go.yaml.in/yaml/v3`
- Scope: strictly defensive (auditing, risk identification, hardening guidance, verification)

---

## 0. Approved Decisions

| ID | Decision | Rationale |
|---|---|---|
| D1 | Target Go 1.27 (latest stable at planning time; `go 1.27.4` directive). CI reads the version from `go.mod`. | Single source of truth for the toolchain. |
| D2 | Use `go.yaml.in/yaml/v3` instead of `gopkg.in/yaml.v3`. | `gopkg.in/yaml.v3` was archived in April 2025. The YAML organization maintains `go.yaml.in/yaml/v3` as a drop-in replacement with the same API, including `yaml.Node`. |
| D3 | `.claude/settings.json` disables all attribution: `includeCoAuthoredBy: false` (legacy), `attribution.commit: ""`, `attribution.pr: ""`, `attribution.sessionUrl: false`. | `includeCoAuthoredBy` is deprecated in favor of `attribution`; `sessionUrl` controls the session trailer. |
| D4 | Read the Git index natively (`.git/index`, formats v2–v4, including `.git` files with `gitdir:`) instead of executing `git ls-files`. | No subprocess, truly read-only, works without a Git binary, and avoids repository-local configuration (for example `core.fsmonitor`) executing commands when scanning untrusted repositories. |
| D5 | Implement a focused `.gitignore` matcher in `internal/ignore`. | Avoids a third-party dependency; semantics are covered by table-driven tests. |
| D6 | No `curl \| sh` install script. Distribution: `go install`, GitHub Releases binaries with `checksums.txt`, Homebrew tap later. | A security tool must not recommend the pattern it flags (SG-DCK-005). |
| D7 | Only AI-related trailers are prohibited. A maintainer's own DCO `Signed-off-by` (`git commit -s`) is allowed. | Clarifies the attribution policy. |
| D8 | The catalog has **21 rules**: the original SG-NGX-002 is split into SG-NGX-002 (directory listing) and SG-NGX-003 (deprecated TLS protocols). | One weakness (CWE) per rule gives cleaner SARIF rules and GitHub Security tab grouping. |
| D9 | Default branch is `main`. Foundation files form the initial commit on `main`; each roadmap phase is a feature branch merged by pull request. | Conventional open-source layout. |

---

## 1. Repository Layout

```
cmd/secguard/main.go              # entrypoint: signal.NotifyContext, cli.Run, os.Exit(code)
internal/cli/                     # cobra commands (root, scan, rules, version), flag parsing, exit codes
internal/config/                  # ScanOptions defaults, .secguard.yml loading and validation, flag merge
internal/ignore/                  # built-in excludes, .gitignore/.secguardignore matcher, inline directives
internal/walker/                  # WalkDir traversal, size/binary filtering, symlink policy, candidate stream
internal/engine/                  # worker pool, per-file isolation, aggregation, sorting, ScanReport build
internal/rules/                   # interfaces, shared types, severity, registry
internal/rules/secrets/           # SG-SEC-001..005
internal/rules/dockerfile/        # Dockerfile parser + SG-DCK-001..005
internal/rules/compose/           # yaml.Node walker + SG-CMP-001..003
internal/rules/sshd/              # sshd_config parser + SG-SSH-001..003
internal/rules/nginx/             # nginx lexer/parser + SG-NGX-001..003
internal/rules/filehygiene/       # Git index reader, permission checks, SG-FIL-001..002
internal/reporter/                # text, json, sarif writers
internal/version/                 # Version, Commit, Date (set via -ldflags)
skills/secguard-audit/SKILL.md
testdata/                         # analyzer fixtures, e2e tree, golden/*.json, golden/*.sarif
```

Package boundaries:

- `internal/rules/*` never imports `internal/engine`. The engine depends only on the interfaces in `internal/rules`.
- The analyzer registry is assembled in `internal/cli`, which keeps the dependency graph acyclic and every analyzer testable in isolation.

---

## 2. Core Data Contracts

```go
// Severity ranks the impact of a finding. Higher values are more severe.
type Severity int

const (
    SeverityLow Severity = iota + 1
    SeverityMedium
    SeverityHigh
    SeverityCritical
)
// Severity implements encoding.TextMarshaler/TextUnmarshaler as "low".."critical".

// RuleMetadata describes a detection rule.
type RuleMetadata struct {
    ID          string   // e.g. "SG-SEC-001"
    Name        string   // PascalCase, e.g. "AWSAccessKey" (SARIF rules[].name)
    Title       string
    Description string
    Remediation string
    HelpURI     string
    Severity    Severity
    CWE         []string // e.g. []string{"CWE-798"}
    Category    string   // secrets | dockerfile | compose | ssh | nginx | filesystem
    Precision   string   // SARIF precision: very-high | high | medium | low
}

// Location identifies a region in a scanned file.
type Location struct {
    Path        string // slash-separated, relative to the scan root
    StartLine   int    // 1-based
    StartColumn int    // 1-based, Unicode code points
    EndLine     int
    EndColumn   int
}

// Finding is a single rule violation.
type Finding struct {
    RuleID      string
    Severity    Severity
    Message     string
    Location    Location
    Snippet     string // always redacted for secret rules
    Fingerprint string // hex(sha256(ruleID + "|" + path + "|" + normalizedMatch))[:32]
}

// Diagnostic reports a non-fatal problem (parse error, unreadable file).
// Diagnostics never change the exit code.
type Diagnostic struct {
    Path    string
    Level   string // warning | error
    Message string
}

// ScanSummary aggregates scan statistics.
type ScanSummary struct {
    FilesScanned       int
    FilesSkipped       int
    FindingsBySeverity map[Severity]int
    Duration           time.Duration
}

// ScanReport is the complete, deterministic result of a scan.
type ScanReport struct {
    SchemaVersion string // "1"
    ToolName      string
    ToolVersion   string
    Target        string
    StartedAt     time.Time
    Summary       ScanSummary
    Rules         []RuleMetadata // enabled rules, sorted by ID
    Findings      []Finding      // sorted by Path, StartLine, StartColumn, RuleID, Fingerprint
    Diagnostics   []Diagnostic   // sorted by Path, Message
}

// ScanOptions configures a scan.
type ScanOptions struct {
    Root           string
    MinSeverity    Severity         // default SeverityLow
    MaxFileSize    int64            // default 1 MiB
    Workers        int              // default runtime.NumCPU()
    FollowSymlinks bool             // default false
    UseGitignore   bool             // default true
    Excludes       []string         // additional gitignore-style patterns
    DisabledRules  []string
    Clock          func() time.Time // injectable for deterministic tests
}

// Line is one logical line of a file without its trailing "\n" or "\r\n".
type Line struct {
    Number int // 1-based
    Text   string
}

// SourceFile is a candidate file loaded into memory.
type SourceFile struct {
    Path         string           // OS path
    RelPath      string           // slash-separated path relative to the root
    Content      []byte
    Lines        []Line
    Suppressions map[int][]string // line -> rule IDs; empty slice suppresses all rules
}

// RuleAnalyzer inspects individual files. One analyzer may own several rule IDs
// so that a file is parsed only once per format.
type RuleAnalyzer interface {
    Rules() []RuleMetadata
    Applies(relPath string) bool // cheap, name-based dispatch
    Analyze(ctx context.Context, file *SourceFile) ([]Finding, error)
}

// RepositoryAnalyzer runs once per scan against the repository as a whole.
type RepositoryAnalyzer interface {
    Rules() []RuleMetadata
    AnalyzeRepository(ctx context.Context, opts ScanOptions) ([]Finding, error)
}
```

An error returned by `Analyze` or `AnalyzeRepository` becomes a `Diagnostic`; it never aborts the scan.

---

## 3. Scan Pipeline and Concurrency

1. **Walker.** `walker.Walk(ctx, opts) <-chan Candidate` runs a single producer goroutine over `filepath.WalkDir`, checks `ctx.Err()` on every entry, and sends into a channel buffered at `2 * Workers`.
2. **Walker filters (in order).**
   1. Built-in excluded directories return `fs.SkipDir`: `.git`, `node_modules`, `vendor`, `dist`, `.idea`, `.vscode`, `__pycache__`.
   2. Hierarchical `.gitignore` files (loaded per directory while descending, unless `--no-gitignore`), then `.secguardignore`, then `--exclude` patterns.
   3. Files larger than `MaxFileSize` are skipped and counted.
   4. Known binary extensions (`.exe`, `.dll`, `.so`, `.dylib`, `.png`, `.jpg`, `.zip`, `.gz`, `.pdf`, ...) are skipped.
3. **Workers (`Workers` goroutines).**
   1. Read the file with `os.ReadFile` (bounded by `MaxFileSize`).
   2. Binary detection: a `0x00` byte within the first `min(512, len)` bytes skips the file.
   3. Split on `\n` and strip a trailing `\r` so CRLF and LF files produce identical line numbers.
   4. Parse inline suppressions.
   5. Run every analyzer whose `Applies` returns true. Each call is wrapped in `recover()`; a panic becomes a `Diagnostic`.
4. **Aggregator.** A single goroutine drains the results channel, so no shared state is mutated by workers (race-free under `go test -race`). After all workers finish, repository analyzers run, then suppression filtering, `MinSeverity` filtering, and a stable sort.
5. **Cancellation.** SIGINT/SIGTERM cancel the context via `signal.NotifyContext`. The walker stops, workers finish the current file, and the CLI exits with code `2`.
6. **Symbolic links.** Not followed by default (the `WalkDir` default), so cycles cannot occur. With `--follow-symlinks`, the walker keeps a stack of ancestor directories and compares with `os.SameFile` (works on Windows and Unix). Targets that resolve to an ancestor or outside the root are skipped with a `Diagnostic`.
7. **Paths.** All reported paths are `filepath.ToSlash(filepath.Rel(root, path))`.

### Inline Suppressions

The marker `secguard:ignore` is recognized when it follows a comment leader (`#`, `//`, `--`, `;`, `/*`, `<!--`).

- `# secguard:ignore` suppresses every rule on that line.
- `# secguard:ignore SG-SEC-004,SG-SEC-005` suppresses only the listed rules.
- A line containing only the directive applies to the next non-empty line.
- An unknown rule ID in a directive produces a `Diagnostic` so typos are visible.

### Ignore Files

`.secguardignore` uses `.gitignore` syntax. The matcher supports comments, blank lines, negation (`!`), anchoring (leading `/`), directory-only patterns (trailing `/`), `*`, `?`, character classes, and `**`.

---

## 4. Analyzer Design

### 4.1 Multi-Layer Secret Detector

- **Layer 1 — provider patterns.** High-precision regular expressions with word boundaries (see the catalog).
- **Layer 2 — contextual entropy.** Shannon entropy `H(X) = -sum(p_i * log2(p_i))` is computed only for values assigned to sensitive keys:

  ```
  (?i)\b([\w.-]*(secret|token|api[_-]?key|passw(or)?d|private[_-]?key|credential|auth)[\w.-]*)\s*[:=]\s*["']?([^\s"'#]+)
  ```

  Initial thresholds (tuned in Phase 3 against the false-positive corpus): length >= 16; `H >= 3.5` for base64/general charsets; `H >= 3.0` for hexadecimal values.
- **Layer 3 — placeholder and allowlist filter.** A candidate is discarded when it:
  - contains `example`, `changeme`, `dummy`, `placeholder`, `your_`, `xxx`, `redacted`, `sample`, or is wrapped in `<...>`;
  - is dominated by repeated characters (unique-character ratio <= 0.2, or a run of 4+ identical characters such as `0000`);
  - is a variable reference: `${X}`, `$X`, `%X%`, `{{ x }}`, `process.env.X`, `os.Getenv(...)`;
  - is a boolean or a pure number;
  - is the documented AWS example key `AKIAIOSFODNN7EXAMPLE`.
- **Redaction.** Secret findings never contain the full secret in any output. Snippets keep at most the first 4 characters, for example `ghp_****... (40 chars)`. Fingerprints use a SHA-256 hash of the match, never the match itself.

### 4.2 Dockerfile Parser

- Honors the `# escape=` parser directive (default `\`, Windows `` ` ``).
- Joins continuation lines into logical instructions while keeping each instruction's starting line; comment lines inside continuations are skipped.
- Tracks stages: each `FROM <image> [AS <name>]` opens a stage; stage names are recorded so `FROM builder` is not treated as an untagged image.
- Resolves `ARG` defaults declared before the first `FROM` for base-image references.
- Matches `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `Containerfile`.

### 4.3 Docker Compose Parser

- Decodes into `yaml.Node` with `go.yaml.in/yaml/v3` and walks `services.<name>`; line and column come from `Node.Line` and `Node.Column`.
- Supports short and long syntax for `ports` and `volumes`.
- Matches `docker-compose*.yml`, `docker-compose*.yaml`, `compose*.yml`, `compose*.yaml`.

### 4.4 sshd_config Parser

- Keywords and values are case-insensitive; arguments may be separated by whitespace or `=`.
- **First-match-wins:** the global effective value of a keyword is its first occurrence before the first `Match` block.
- `Match` blocks cannot be evaluated statically; insecure values inside them are still reported with the message suffix `(conditional: Match <criteria>)`.
- `Include` is not followed in v0.1.0.
- Implicit defaults are not reported; only explicit insecure values are flagged (documented in the README).
- Matches `sshd_config` and `sshd_config.d/*.conf`; never the client file `ssh_config`.

### 4.5 nginx Parser

- Lexer: bare tokens, single/double-quoted strings with escapes, `#` comments, `{`, `}`, `;`.
- Produces a block tree with contexts `main`, `events`, `http`, `server`, `location`, `upstream`, and others as generic blocks.
- Inheritance is used for SG-NGX-001: when a file defines an `http` block and no `server_tokens off` exists anywhere in it, the finding is reported on the `http` line (the nginx default is `on`). Snippet files without an `http` block are checked only for explicit values.
- Matches `nginx.conf` and `*.conf` files under directories named `nginx`, `conf.d`, `sites-available`, `sites-enabled`.

### 4.6 Git Hygiene and File Permissions

- **Git index reader.** Locates the Git directory (`.git` directory or `.git` file with `gitdir:`), parses the `DIRC` header, supports index versions 2, 3, and 4 (v4 prefix-compressed paths), and returns tracked paths. A missing or corrupt index produces a `Diagnostic` and the rule is skipped.
- **Permissions.** On Unix, private key files are flagged when `mode.Perm() & 0o077 != 0`. On Windows (`runtime.GOOS == "windows"`) the check is skipped silently; ACL inspection is out of scope. Tests use OS guards.

### 4.7 Graceful Degradation

- Parse errors and unreadable files become `Diagnostic{Level: "warning"}` and the scan continues.
- Exit code `2` is reserved for invalid flags or configuration, an unreadable scan root, runtime failures, and cancellation.

---

## 5. Output Formats, SARIF 2.1.0, and Exit Codes

### 5.1 CLI

```
secguard scan [path]       # default path "."
  --format text|json|sarif   (default text)
  --output <file>            (default stdout)
  --min-severity low|medium|high|critical  (default low)
  --max-file-size <size>     (default 1MB; accepts KB/MB)
  --workers <n>              (default number of CPUs)
  --exclude <pattern>        (repeatable)
  --disable-rule <id>        (repeatable)
  --no-gitignore
  --follow-symlinks
  --config <file>            (default .secguard.yml in the scan root, if present)
secguard rules [--format text|json]
secguard version
```

`--min-severity` filters both the report contents and the exit code. Text output is plain (no colors) in v0.1.0.

### 5.2 Configuration File (`.secguard.yml`, optional)

```yaml
min_severity: medium
max_file_size: 1MB
exclude:
  - "testdata/"
disable_rules:
  - SG-DCK-003
```

Unknown fields are rejected (`KnownFields(true)`) with exit code `2`. Command-line flags override file values.

### 5.3 JSON Report

The JSON report serializes `ScanReport` with `snake_case` keys and `schema_version: "1"`. Times are RFC 3339; durations are integer milliseconds (`duration_ms`).

### 5.4 SARIF 2.1.0 Mapping

| SARIF field | Value |
|---|---|
| `$schema` | `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json` |
| `version` | `2.1.0` |
| `runs[0].tool.driver` | `name`, `version`, `semanticVersion`, `informationUri`, `rules[]` |
| `rules[]` | `id`, `name`, `shortDescription.text`, `fullDescription.text`, `help.text`, `help.markdown`, `helpUri`, `defaultConfiguration.level`, `properties.tags` (`security`, category, CWE IDs), `properties.precision`, `properties["security-severity"]` |
| `security-severity` | critical `9.5`, high `8.0`, medium `5.5`, low `3.0` |
| `level` | critical/high -> `error`, medium -> `warning`, low -> `note` |
| `runs[0].columnKind` | `unicodeCodePoints` (explicit; the SARIF default is UTF-16 code units) |
| `results[]` | `ruleId`, `ruleIndex`, `level`, `message.text`, `locations[0].physicalLocation` |
| `physicalLocation` | `artifactLocation{uri: <relative slash path>, uriBaseId: "%SRCROOT%"}`, `region{startLine, startColumn, endLine, endColumn}` |
| `partialFingerprints` | `{"secguardFindingHash/v1": <Fingerprint>}` (line-independent, stable when code moves) |
| `invocations[0]` | `executionSuccessful`, `toolExecutionNotifications` (diagnostics) |

Snippets are not included in SARIF output.

### 5.5 Exit Codes

| Code | Meaning |
|---|---|
| `0` | No findings at or above `--min-severity` |
| `1` | One or more findings at or above `--min-severity` |
| `2` | Invalid flags, malformed configuration, unreadable root, runtime error, or cancellation |

---

## 6. Rule Catalog (v0.1.0, 21 rules)

All target "all text files" entries respect ignore rules, the size limit, and binary detection. Secret rules additionally skip lockfiles (`*.lock`, `go.sum`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) and minified files (`*.min.js`, `*.min.css`).

### Secrets

| ID | Title | Severity | CWE | Detection logic and false-positive exclusions | Remediation |
|---|---|---|---|---|---|
| SG-SEC-001 | AWS access key | critical | CWE-798 | Access key ID `\b(AKIA\|ASIA\|ABIA\|ACCA)[A-Z2-7]{16}\b`. Secret access key only with context: `(?i)aws_?secret_?access_?key\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}`. Excludes `AKIAIOSFODNN7EXAMPLE` and Layer 3 placeholders. | Deactivate the key in IAM, rotate it, and use roles or environment-based credentials (`AWS_PROFILE`, instance/IRSA roles). |
| SG-SEC-002 | GitHub or GitLab token | critical | CWE-798 | `\bgh[pousr]_[A-Za-z0-9]{36}\b`, `\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b`, `\bglpat-[A-Za-z0-9_-]{20,}\b` (GitLab format re-verified in Phase 3). Excludes Layer 3 placeholders. | Revoke the token and read it from a secret store or `GITHUB_TOKEN` in CI. |
| SG-SEC-003 | Private key material | critical | CWE-321 | `-----BEGIN (RSA \|EC \|DSA \|OPENSSH \|ENCRYPTED \|PGP )?PRIVATE KEY( BLOCK)?-----`; GCP service account JSON: `"type":\s*"service_account"` together with `"private_key"`. Excludes `PUBLIC KEY` and `CERTIFICATE` blocks. | Remove the key, generate a new key pair, and mount it at runtime from a secret store. |
| SG-SEC-004 | Hardcoded API secret or high-entropy credential | high | CWE-798 | Layer 1: Stripe live keys `\b[sr]k_live_[0-9A-Za-z]{24,}\b`, Slack tokens `\bxox[abposr]-[0-9A-Za-z-]{10,}\b`. Layer 2: contextual entropy. Layer 3 filter applies. | Move the value to an environment variable or secret manager and rotate it. |
| SG-SEC-005 | Credentials in database connection URI | high | CWE-798 | `\b(postgres(ql)?\|mysql\|mongodb(\+srv)?\|redis\|amqps?)://[^\s:/@]+:[^\s@]+@`, validated with `net/url`. Excludes empty passwords, variable references, and Layer 3 placeholders. | Use `postgres://app@db:5432/app` and supply the password via `PGPASSWORD` or a secret. |

### Dockerfile

| ID | Title | Severity | CWE | Detection logic and false-positive exclusions | Remediation |
|---|---|---|---|---|---|
| SG-DCK-001 | Container runs as root | medium | CWE-250 | In the final stage: no `USER` instruction, or the last `USER` is `root`, `0`, or `0:<gid>`. Excludes base images whose tag contains `nonroot`. | `RUN adduser -D -u 10001 app` followed by `USER 10001`. |
| SG-DCK-002 | Secret in ENV or ARG | high | CWE-798 | `ENV`/`ARG` key matches the sensitive-name pattern and has a literal value that passes Layer 3. `ARG` without a default is not reported. | Use BuildKit secrets: `RUN --mount=type=secret,id=api_token ...`. |
| SG-DCK-003 | Unpinned base image | low | CWE-1357 | `FROM` image without a tag or with `:latest`. Excludes `scratch`, digest references (`@sha256:`), previous stage names; unresolved `${VAR}` references produce a diagnostic. | `FROM alpine:3.21@sha256:<digest>`. |
| SG-DCK-004 | Remote URL in ADD | medium | CWE-494 | `ADD` source starting with `http://`, `https://`, or a Git URL. Excludes instructions with `--checksum=`. | `ADD --checksum=sha256:<hash> <url> <dest>` or download and verify in `RUN`. |
| SG-DCK-005 | Piped remote script execution | high | CWE-494 | `(curl\|wget)[^\n]*\|\s*(sudo\s+)?(ba\|z\|da)?sh\b`, `(ba)?sh\s+<\(\s*(curl\|wget)`, `sh -c "\$\((curl\|wget)`. Applies to Dockerfiles and `*.sh` files. | Download to a file, verify a checksum or signature, then execute. |

### Docker Compose

| ID | Title | Severity | CWE | Detection logic and false-positive exclusions | Remediation |
|---|---|---|---|---|---|
| SG-CMP-001 | Privileged container | high | CWE-250 | `services.<name>.privileged` is the boolean `true`. | Remove `privileged` and grant only the required capabilities via `cap_add`. |
| SG-CMP-002 | Docker socket mounted | critical | CWE-668 | Short or long volume syntax whose source is `/var/run/docker.sock`, `//var/run/docker.sock`, or `\\.\pipe\docker_engine`. | Remove the mount; if API access is required, use a socket proxy with a read-only allowlist. |
| SG-CMP-003 | Data-store port bound to all interfaces | medium | CWE-1327 | `ports` entry whose container port is one of 5432, 3306, 1433, 27017, 6379, 11211, 9200, 5984, 9042, 2379 and whose host IP is absent, `0.0.0.0`, or `::`. Handles short/long syntax, ranges, and protocol suffixes. `expose` is ignored. | `"127.0.0.1:5432:5432"`, or keep the service on an internal network only. |

### SSH

| ID | Title | Severity | CWE | Detection logic and false-positive exclusions | Remediation |
|---|---|---|---|---|---|
| SG-SSH-001 | Root login permitted | high | CWE-250 | `PermitRootLogin yes` (global effective value or inside a `Match` block). | `PermitRootLogin no` |
| SG-SSH-002 | Password authentication enabled | medium | CWE-309 | `PasswordAuthentication yes`. | `PasswordAuthentication no` with public key authentication. |
| SG-SSH-003 | Empty passwords permitted | critical | CWE-258 | `PermitEmptyPasswords yes`. | `PermitEmptyPasswords no` |

### nginx

| ID | Title | Severity | CWE | Detection logic and false-positive exclusions | Remediation |
|---|---|---|---|---|---|
| SG-NGX-001 | Server version disclosure | low | CWE-200 | Explicit `server_tokens on`, or an `http` block with no `server_tokens off` in the file. | `server_tokens off;` in the `http` block. |
| SG-NGX-002 | Directory listing enabled | medium | CWE-548 | `autoindex on`. | `autoindex off;` |
| SG-NGX-003 | Deprecated TLS protocol enabled | medium | CWE-327 | `ssl_protocols` containing the exact tokens `SSLv2`, `SSLv3`, `TLSv1`, or `TLSv1.1`. | `ssl_protocols TLSv1.2 TLSv1.3;` |

### File Permissions and Git Hygiene

| ID | Title | Severity | CWE | Detection logic and false-positive exclusions | Remediation |
|---|---|---|---|---|---|
| SG-FIL-001 | Sensitive file tracked by Git | high | CWE-538 | Tracked paths named `.env` or `.env.*` (excluding `.example`, `.sample`, `.template`, `.dist`), `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `*.key`, `*.p12`, `*.pfx`, and `*.pem` only when the content contains a private key header. | `git rm --cached <file>`, add it to `.gitignore`, rotate the secret, and purge history if published. |
| SG-FIL-002 | Private key with permissive mode | high | CWE-732 | Unix only: private key files where `mode & 0o077 != 0`; the message includes the octal mode. | `chmod 600 <file>` |

---

## 7. Testing Strategy

- **Unit tests.** Table-driven `*_test.go` per analyzer covering true positives, true negatives, CRLF and LF inputs (identical line numbers), inline suppression (all rules, specific rules, next-line directive), and malformed input producing diagnostics.
- **Concurrency.** `go test -race ./...` on every platform; engine tests with 1,000+ generated files, mid-scan context cancellation, and panic isolation.
- **Determinism.** Running the same scan 20 times must produce byte-identical JSON.
- **Golden files.** `testdata/golden/report.json` and `testdata/golden/report.sarif` with an injected clock and version; regenerate with `go test ./internal/reporter -update`. SARIF output is validated against the 2.1.0 schema stored in `testdata/schema/`.
- **Secret fixtures.** Token-shaped test values are built at runtime by string concatenation, never committed as literals, so that GitHub push protection and the self-scan do not flag the repository. File fixtures for Dockerfile, Compose, sshd, and nginx contain no real-format secrets. `testdata/` is listed in `.secguardignore`.
- **False-positive corpus.** Lockfiles, minified JavaScript, documentation examples, and placeholder-heavy `.env.example` files must yield zero secret findings.

---

## 8. CI/CD

### `.github/workflows/ci.yml`

- Triggers: `push` to `main`, `pull_request`.
- `permissions: contents: read`; actions pinned to commit SHAs.
- Matrix: `ubuntu-latest`, `windows-latest`, `macos-latest`; Go from `go-version-file: go.mod`.
- Steps: `go mod verify`, `go vet ./...`, `go test -race -coverprofile=coverage.out ./...`, `go build ./cmd/secguard`.
- Separate jobs: `golangci-lint` (v2 configuration in `.golangci.yml`), and a self-scan `go run ./cmd/secguard scan . --min-severity medium` that must exit `0`. An optional job uploads the self-scan SARIF with `security-events: write`.

### `.github/workflows/release.yml`

- Trigger: tags matching `v*`.
- GoReleaser v2 (`.goreleaser.yaml`, `version: 2`): `linux`, `darwin`, `windows` x `amd64`, `arm64`; `CGO_ENABLED=0`; `-trimpath`; ldflags `-s -w -X github.com/fjrmhri/secguard-cli/internal/version.Version={{.Version}}` (plus Commit and Date).
- Artifacts: `tar.gz` (zip on Windows), `checksums.txt`. SBOM and signing are optional follow-ups; the Homebrew tap is added once a tap repository exists.

---

## 9. Claude Code Skill and README

### `skills/secguard-audit/SKILL.md`

- Frontmatter: `name: secguard-audit`, a one-line `description`.
- Workflow:
  1. Verify that `secguard` is installed (`secguard version`); otherwise show install instructions and stop.
  2. Run `secguard scan . --format json`.
  3. Parse findings and prioritize: critical, high, medium, low.
  4. Apply the smallest safe hardening fix per finding.
  5. Re-run `secguard scan . --format json` until no findings remain at the agreed threshold, then summarize changes.
- Hard constraints:
  - For exposed secrets, recommend rotation; removing the value from the file is not sufficient.
  - Never add `secguard:ignore` without a written justification next to it.
  - Ask before changes that alter runtime behavior (published ports, privileged mode, SSH authentication).
  - Never delete files, commit, or push.
- Installation: copy to `.claude/skills/secguard-audit/` (project) or `~/.claude/skills/secguard-audit/` (user).

### `README.md` Outline

1. One-sentence value proposition.
2. Terminal demo block.
3. Installation: `go install github.com/fjrmhri/secguard-cli/cmd/secguard@latest`, release binaries with checksum verification, Homebrew (later).
4. Usage and CLI flag reference.
5. Exit codes.
6. Rule summary table (21 rules).
7. Configuration (`.secguard.yml`, `.secguardignore`, inline suppression).
8. GitHub Actions integration with `github/codeql-action/upload-sarif`.
9. Claude Code Skill setup.
10. Scope statement (defensive only), limitations, contributing, license.

---

## 10. Pull Request Roadmap

### Phase 1 — `feat/core-contracts-and-config`

- **Files:** `internal/rules/types.go`, `internal/rules/severity.go`, `internal/rules/registry.go`, `internal/config/config.go`, `internal/config/load.go`, `internal/version/version.go`, `go.mod`, `go.sum`.
- **Tests:** severity parse/marshal/compare; registry rejects duplicate rule IDs; config load (valid file, unknown field, invalid severity, size parsing `1MB`/`512KB`), flag-over-file precedence.
- **Done when:** `go vet`, `go test -race ./...` pass; every exported symbol has a GoDoc comment; no lint findings.

### Phase 2 — `feat/walker-and-concurrent-engine`

- **Files:** `internal/ignore/*`, `internal/walker/*`, `internal/engine/*`.
- **Tests:** gitignore semantics table (negation, `**`, anchored, directory-only, nested files); size and binary skipping; symlink cycle with `--follow-symlinks`; CRLF line numbers; suppression parsing; context cancellation; deterministic ordering (20 runs); panic isolation with a fake analyzer.
- **Done when:** race-clean on all platforms; at least 85% coverage in these packages.

### Phase 3 — `feat/secret-and-file-hygiene-rules`

- **Files:** `internal/rules/secrets/*`, `internal/rules/filehygiene/*` (index reader v2–v4, permission checks).
- **Tests:** true/false positives per pattern; entropy boundary values; every Layer 3 placeholder class; redaction never leaks the full value; database URI variants; index fixtures for v2, v3, v4 and `gitdir:` files; permission test skipped on Windows.
- **Done when:** SG-SEC-001..005 and SG-FIL-001..002 match the catalog; the false-positive corpus yields zero findings.

### Phase 4 — `feat/container-ssh-nginx-rules`

- **Files:** `internal/rules/dockerfile/*`, `internal/rules/compose/*`, `internal/rules/sshd/*`, `internal/rules/nginx/*`.
- **Tests:** line continuations and `# escape=`; multi-stage final-stage `USER`; `ARG` resolution; Compose short/long syntax for ports and volumes with exact line/column; sshd first-match-wins, `Match` blocks, case-insensitivity; nginx nesting, quoted strings, comments, missing `server_tokens`; malformed input produces diagnostics.
- **Done when:** all 14 rules match the catalog; each rule has at least two true-positive and two true-negative fixtures.

### Phase 5 — `feat/json-sarif-reporters-and-cli`

- **Files:** `internal/reporter/text.go`, `internal/reporter/json.go`, `internal/reporter/sarif.go`, `internal/cli/*`, `cmd/secguard/main.go`, `testdata/golden/*`, `testdata/e2e/*`, `testdata/schema/*`.
- **Tests:** JSON and SARIF golden files; SARIF schema validation; severity-to-level and `security-severity` mapping; exit codes `0`/`1`/`2` through `cli.Run` returning a code (no `os.Exit` in tests); `rules` command output.
- **Done when:** `secguard scan testdata/e2e` matches the golden files on Linux, Windows, and macOS.

### Phase 6 — `feat/claude-skill-readme-and-ci`

- **Files:** `skills/secguard-audit/SKILL.md`, `README.md`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.golangci.yml`, `.goreleaser.yaml`, `.secguardignore`, `LICENSE`.
- **Tests:** CI green on the full matrix; self-scan exits `0`; `goreleaser check` and `goreleaser release --snapshot --clean` succeed locally.
- **Done when:** the repository is ready to tag `v0.1.0`. Pushing tags and opening pull requests remain manual.

---

## 11. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Entropy thresholds produce false positives | Users ignore the tool | Entropy only with sensitive key context, Layer 3 filter, false-positive corpus in tests, inline suppression |
| Custom gitignore matcher diverges from Git | Files wrongly skipped or scanned | Table tests derived from the gitignore documentation examples |
| Git index v4 parsing complexity | Missed tracked files | On failure, skip the rule with a diagnostic; never abort the scan |
| SARIF columns misaligned on non-ASCII text | Wrong annotations in GitHub | Explicit `columnKind` plus non-ASCII fixtures |
| Provider token formats change | Missed detections | Patterns re-verified each release; documented in rule help |
