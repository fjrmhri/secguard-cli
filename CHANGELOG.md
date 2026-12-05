# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-05

### Added

- Homebrew distribution for macOS: `brew install fjrmhri/secguard/secguard`. Each stable release publishes a cask to the `fjrmhri/homebrew-secguard` tap.

## [0.1.0] - 2026-12-05

Initial release.

### Added

- `secguard scan` audits a directory with 21 rules covering hardcoded secrets (SG-SEC), sensitive files tracked by Git (SG-FIL), Dockerfiles (SG-DCK), Docker Compose files (SG-CMP), `sshd_config` (SG-SSH) and nginx configuration (SG-NGX).
- `secguard rules` lists the rule catalog in text or JSON, and `secguard version` prints build metadata.
- Text, JSON (`schema_version` 1) and SARIF 2.1.0 reports, with redacted snippets and SHA-256 fingerprints so secret values never appear in output.
- Configuration through `.secguard.yml`, `.secguardignore` and inline `secguard:ignore` directives. Command-line flags override file values.
- A concurrent scan engine that respects `.gitignore`, skips large and binary files, isolates analyzer panics and reports parse failures as diagnostics.
- Exit codes `0` (no findings), `1` (findings) and `2` (error).
- The `secguard-audit` agent skill for running a scan, prioritizing findings and applying the smallest safe fixes.
- CI on Linux, Windows and macOS, a self-scan, SARIF upload to GitHub code scanning, and tag-driven releases with checksums for six platforms.

[Unreleased]: https://github.com/fjrmhri/secguard-cli/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/fjrmhri/secguard-cli/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/fjrmhri/secguard-cli/releases/tag/v0.1.0
