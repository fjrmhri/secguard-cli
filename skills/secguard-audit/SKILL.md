---
name: secguard-audit
description: Audit a repository with the secguard CLI for hardcoded secrets, risky Dockerfile, Compose, sshd and nginx settings, and sensitive tracked files, then apply the smallest safe hardening fixes and verify them by re-scanning.
---

# secguard-audit

Use this skill when the user asks for a security audit, a secrets check, or hardening of a repository's container, SSH or nginx configuration. `secguard` is a local, offline, read-only scanner: it never modifies files, runs no code from the repository and makes no network requests.

## Workflow

1. **Check the tool.** Run `secguard version`. If the command is missing, show the install options below and stop; do not try other ways to obtain it.
   - `go install github.com/fjrmhri/secguard-cli/cmd/secguard@latest`
   - or a release binary from the project's GitHub Releases page, verified against `checksums.txt`.
2. **Scan.** Run `secguard scan . --format json` from the repository root. Exit code `0` means no findings, `1` means findings, `2` means the scan itself failed (read stderr, fix the invocation, retry).
3. **Prioritize.** Group `findings` by `severity` and work in this order: critical, high, medium, low. Read each rule's `remediation` in the report's `rules` array. Mention every entry in `diagnostics`: a parse warning means that file was not fully checked.
4. **Fix.** Apply the smallest safe change per finding, one finding at a time, using the rule's remediation as the starting point.
5. **Verify.** Re-run `secguard scan . --format json` after each batch of fixes. Repeat until no findings remain at the threshold the user agreed to, then summarize what changed and what is left.

## Hard constraints

- **Exposed secrets need rotation.** Removing a secret from a file does not make it safe: it stays in Git history and anywhere the repository was copied. Always tell the user to rotate the credential and to purge history if the repository was published.
- **Never add `secguard:ignore` without a written justification** on the same line or the line above it. Prefer fixing the finding. A suppression without a reason is not an acceptable result.
- **Ask before changing runtime behavior.** Get the user's approval first for changes to published ports, `privileged` mode, mounted sockets, `USER` in a Dockerfile, SSH authentication settings, TLS protocol lists, or anything else that can break a running deployment.
- **Never delete files, commit, or push.** Leave committing and publishing to the user.
- Fingerprints and redacted snippets in the report are safe to quote. Never try to recover or print a full secret value.

## Useful commands

```text
secguard scan . --format json --min-severity high   # only high and critical findings
secguard scan . --exclude "vendor/" --disable-rule SG-DCK-003
secguard rules                                      # list all 21 rules
```

Configuration lives in `.secguard.yml` (`min_severity`, `max_file_size`, `exclude`, `disable_rules`) and `.secguardignore` (gitignore syntax) in the scan root.
