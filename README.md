# secguard-cli

A single-binary, offline command line tool that audits a repository for hardcoded secrets, risky container, SSH and nginx configuration, and sensitive files tracked by Git.

```text
$ secguard scan testdata/e2e --min-severity high
secguard dev: scanning testdata/e2e

Dockerfile
  2:1      high      SG-DCK-002  ENV DB_PASSWORD is set to a hardcoded value: Zq8****... (12 chars)
  4:1      high      SG-DCK-005  Remote script is downloaded and piped into a shell

app.conf
  3:14     high      SG-SEC-005  Password embedded in database connection URI
           > postgres://app:****@db:5432

docker-compose.yml
  4:17     high      SG-CMP-001  Service db runs as a privileged container
  8:9      critical  SG-CMP-002  Service db mounts the Docker socket

infra/ssh/sshd_config
  1:1      high      SG-SSH-001  PermitRootLogin is set to yes

Diagnostics (1):
  warning: broken/docker-compose.yml: analysis failed: parse compose file: yaml: line 1: did not find expected ',' or ']'

Findings: 6 (critical 1, high 5, medium 0, low 0)
Scanned 7 files, skipped 0, in 4ms
```

`secguard` is read-only and defensive. It never modifies the files it scans, never executes code from a scanned repository, never runs `git`, and never makes a network request.

## Installation

With Go 1.27 or newer:

```sh
go install github.com/fjrmhri/secguard-cli/cmd/secguard@latest
```

Or download an archive for your platform from the GitHub Releases page and verify it against the published checksums before use:

```sh
sha256sum --check --ignore-missing checksums.txt
```

On macOS, install through Homebrew (the tap publishes a cask, so Linux is not covered):

```sh
brew install fjrmhri/secguard/secguard
```

There is deliberately no install script to pipe into a shell: that is the pattern rule SG-DCK-005 reports.

## Usage

```text
secguard scan [path]       # default path "."
  --format text|json|sarif   report format (default text)
  --output <file>            write the report to a file instead of stdout
  --min-severity low|medium|high|critical   lowest severity to report (default low)
  --max-file-size <size>     largest file to scan, for example 512KB or 2MB (default 1MB)
  --workers <n>              concurrent workers (default: number of CPUs)
  --exclude <pattern>        gitignore-style pattern to skip (repeatable)
  --disable-rule <id>        rule to turn off (repeatable)
  --no-gitignore             do not honor .gitignore files
  --follow-symlinks          follow symbolic links inside the scan root
  --config <file>            configuration file (default .secguard.yml in the scan root)
secguard rules [--format text|json]
secguard version
```

`--min-severity` filters both the report and the exit code. Text output is plain, without colors. The JSON report uses `snake_case` keys, a `schema_version` of `"1"`, RFC 3339 times and integer `duration_ms`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings at or above `--min-severity` |
| `1` | One or more findings at or above `--min-severity` |
| `2` | Invalid flags or configuration, unreadable scan root, runtime error, or cancellation |

Parse errors and unreadable files are reported as diagnostics and never change the exit code.

## Rules

| ID | Title | Severity |
|---|---|---|
| SG-SEC-001 | AWS access key | critical |
| SG-SEC-002 | GitHub or GitLab token | critical |
| SG-SEC-003 | Private key material | critical |
| SG-SEC-004 | Hardcoded API secret or high-entropy credential | high |
| SG-SEC-005 | Credentials in database connection URI | high |
| SG-DCK-001 | Container runs as root | medium |
| SG-DCK-002 | Secret in ENV or ARG | high |
| SG-DCK-003 | Unpinned base image | low |
| SG-DCK-004 | Remote URL in ADD | medium |
| SG-DCK-005 | Piped remote script execution | high |
| SG-CMP-001 | Privileged container | high |
| SG-CMP-002 | Docker socket mounted | critical |
| SG-CMP-003 | Data-store port bound to all interfaces | medium |
| SG-SSH-001 | Root login permitted | high |
| SG-SSH-002 | Password authentication enabled | medium |
| SG-SSH-003 | Empty passwords permitted | critical |
| SG-NGX-001 | Server version disclosure | low |
| SG-NGX-002 | Directory listing enabled | medium |
| SG-NGX-003 | Deprecated TLS protocol enabled | medium |
| SG-FIL-001 | Sensitive file tracked by Git | high |
| SG-FIL-002 | Private key with permissive mode | high |

`secguard rules` prints the full catalog, and `secguard rules --format json` includes descriptions, remediation text, CWE identifiers and precision for each rule.

Secret findings never contain a full secret. Snippets keep at most the first four characters, for example `ghp_****... (40 chars)`, and fingerprints are SHA-256 hashes.

## Configuration

### `.secguard.yml`

An optional file in the scan root. Unknown fields are rejected, and command-line flags override file values.

```yaml
min_severity: medium
max_file_size: 1MB
exclude:
  - "testdata/"
disable_rules:
  - SG-DCK-003
```

### `.secguardignore`

Uses `.gitignore` syntax and sits in the scan root. Built-in excludes (`.git`, `node_modules`, `vendor`, `dist`, `.idea`, `.vscode`, `__pycache__`), `.gitignore` files, `.secguardignore` and `--exclude` patterns are applied while walking.

### Inline suppression

A `secguard:ignore` marker after a comment leader (`#`, `//`, `--`, `;`, `/*`, `<!--`) suppresses findings on that line. A line holding only the directive applies to the next non-empty line. List rule IDs to suppress only those rules, and always add a reason:

```text
# secguard:ignore SG-SEC-004 value is a public test fixture
```

An unknown rule ID in a directive produces a diagnostic so typos stay visible.

## GitHub Actions

Upload the SARIF report to the GitHub Security tab:

```yaml
name: secguard
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-go@v7
        with:
          go-version: stable
      - run: go install github.com/fjrmhri/secguard-cli/cmd/secguard@latest
      - run: secguard scan . --format sarif --output secguard.sarif
        continue-on-error: true # exit code 1 means findings; still upload them
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: secguard.sarif
          category: secguard
```

Pin actions to commit SHAs in your own workflows, as this repository does.

## Claude Code Skill

The repository ships an agent skill that runs `secguard`, prioritizes the findings, applies the smallest safe fixes and re-scans. Install it by copying `skills/secguard-audit/` to `.claude/skills/secguard-audit/` in a project, or to `~/.claude/skills/secguard-audit/` for all projects. The skill asks before changing runtime behavior, always recommends rotating exposed secrets, and never deletes files, commits or pushes.

## Scope and limitations

`secguard` is strictly defensive: auditing, risk identification, hardening guidance and verification.

- Only explicit insecure settings are reported. Implicit defaults, for example an `sshd_config` that omits `PermitRootLogin`, are not.
- `sshd_config` `Include` and nginx `include` directives are not followed.
- Docker Compose variable substitution is not resolved: a `${VAR}` host path is not recognized as the Docker socket, and the port rules look only at the container port and any literal host IP.
- nginx files are matched as `nginx.conf` and `*.conf` under directories named `nginx`, `conf.d`, `sites-available` or `sites-enabled`.
- The Git index is read natively. Only SHA-1 repositories are supported and the index checksum is not verified.
- File permission checks (SG-FIL-002) run on Unix only; on Windows they are skipped silently.
- Secret detection is heuristic. Treat findings as leads to review, and rotate any credential that was real.

## Contributing

Read the engineering guidelines in the repository root and `PLAN.md` for the architecture, data contracts and rule catalog. Before sending a change, run:

```sh
gofmt -l .
go vet ./...
go test -race ./...
golangci-lint run
go run ./cmd/secguard scan . --min-severity medium
```

Commits follow Conventional Commits. Token-shaped test fixtures must be assembled at runtime by string concatenation, never committed as literals.

## License

MIT. See [LICENSE](LICENSE).
