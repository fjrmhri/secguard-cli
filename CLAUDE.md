# CLAUDE.md — Engineering Guidelines for secguard-cli

These rules are permanent and apply to every change in this repository. `PLAN.md` is the source of truth for architecture, data contracts, the rule catalog, and the roadmap.

## 1. Project Scope

- `secguard-cli` is a local, offline-first, read-only, defensive security auditing tool.
- Every capability must remain strictly defensive: auditing, risk identification, hardening guidance, and verification.
- The scanner never modifies scanned files, never executes code from scanned repositories, and never spawns subprocesses against them (including `git`).
- The scanner makes no network requests.

## 2. Language Policy (100% English)

- All identifiers, package names, error messages, CLI flags, help text, test names, and comments are written in clear, idiomatic English.
- All documentation (`README.md`, `PLAN.md`, `SKILL.md`, this file), commit messages, and pull request descriptions are written in natural international English.

## 3. Attribution Policy (Zero AI Footprint)

- NEVER add `Co-Authored-By:` trailers, AI `Signed-off-by:` trailers, `Claude-Session:` trailers, "Generated with ..." lines, or any other AI attribution to commits or pull requests.
- NEVER mention Claude, AI assistants, or code generation in commit messages, pull request titles or descriptions, code comments, or documentation. The only exception is the product feature itself: the Claude Code Skill in `skills/secguard-audit/` and its setup instructions in `README.md`.
- All commits are recorded under the maintainer's local Git identity. Do not change `user.name` or `user.email`.
- A maintainer's own DCO sign-off (`git commit -s`) is allowed.
- NEVER run `git push`, push tags, or open remote pull requests unless explicitly instructed in the current conversation.
- Do not edit `.claude/settings.json` attribution settings.

## 4. Go Conventions

- Toolchain: the version in `go.mod`. Run `gofmt` (or `goimports`) on every file.
- Follow *Effective Go* and *Go Code Review Comments*.
- Naming: descriptive, idiomatic names (`Finding`, `Severity`, `ScanOptions`, `RunScan`); initialisms keep consistent case (`ID`, `URL`, `SARIF`, `JSON`); no stutter (`rules.Registry`, not `rules.RulesRegistry`).
- Every exported symbol has a concise GoDoc comment starting with its name.
- Errors:
  - Wrap with context: `fmt.Errorf("read %s: %w", path, err)`.
  - Error strings are lowercase and have no trailing punctuation.
  - Use `errors.Is` / `errors.As`; do not compare error strings.
  - Return errors; never `panic` in library code. `log.Fatal` and `os.Exit` are allowed only in `cmd/secguard/main.go`.
- `context.Context` is the first parameter of any function that performs I/O or may block; never store it in a struct.
- No mutable package-level state. Compile regular expressions once into package-level variables (immutable after init) or analyzer fields.
- Define interfaces in the consuming package and keep them small.
- Concurrency: bounded worker pools only; every goroutine has a clear owner and exit path; communicate results over channels; no shared mutable state without synchronization.
- Prefer the standard library. Allowed dependencies: `github.com/spf13/cobra`, `go.yaml.in/yaml/v3`. Any new dependency requires explicit maintainer approval.
- Prioritize clarity over cleverness. Comments explain *why*, not *what*; keep them minimal.
- Keep changes focused. No broad refactors or reformatting outside the scope of the current task.

## 5. Cross-Platform Rules (Windows, Linux, macOS)

- Use `path/filepath` for OS paths and `path` only for slash-separated logical paths.
- Report every path with `filepath.ToSlash`, relative to the scan root.
- Never hardcode `/` or `\` as separators, and never assume a case-sensitive filesystem.
- Handle CRLF and LF identically: strip a trailing `\r` after splitting on `\n`.
- Unix permission checks are guarded by `runtime.GOOS != "windows"`; their tests use `t.Skip` on Windows.
- Use `os.SameFile` for file identity (symlink cycle detection).
- Use `t.TempDir()` for filesystem tests; never write outside it.
- No shell-outs in production code or tests.

## 6. Security Rules for the Codebase

- Secret values are never written to any output in full. Use the shared redaction helper for snippets and SHA-256 for fingerprints.
- Token-shaped test fixtures are built at runtime by string concatenation, never committed as literals.
- Treat all scanned content as untrusted: bounded reads (`MaxFileSize`), no recursion without depth or cycle protection, `recover()` around analyzers.
- Regular expressions must be linear-time (Go `regexp`/RE2) and anchored or bounded where possible.

## 7. Testing Standards

- Table-driven tests with descriptive case names (`name: "crlf line endings report correct line"`).
- Each rule: at least two true-positive and two true-negative cases, plus CRLF and inline suppression cases where applicable.
- Use `t.Parallel()` when tests share no state.
- Golden files live in `testdata/golden/`; regenerate only with `go test ./internal/reporter -update` and review the diff.
- Tests must be deterministic: inject `ScanOptions.Clock`; never depend on map iteration order or wall-clock time.
- CLI tests call `cli.Run` and assert the returned exit code; they never call `os.Exit`.

## 8. Verification Before Every Commit

```
gofmt -l .                       # must print nothing
go vet ./...
go test -race ./...
golangci-lint run
go run ./cmd/secguard scan . --min-severity medium   # self-scan must exit 0
```

## 9. Git Workflow

- Default branch: `main`. One feature branch per roadmap phase (see `PLAN.md` section 10).
- Conventional Commits: `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `chore:`, `ci:`. Imperative mood, subject line at most 72 characters, body explains *why*.
- Small, reviewable commits; each commit builds and passes tests.
- Never commit binaries, coverage files, `.env` files, or real secrets.
