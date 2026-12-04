// Package cli implements the secguard command line: the scan, rules and
// version commands, flag parsing and exit codes. Run returns the exit code
// instead of exiting, so every path is testable.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/fjrmhri/secguard-cli/internal/config"
	"github.com/fjrmhri/secguard-cli/internal/engine"
	"github.com/fjrmhri/secguard-cli/internal/reporter"
	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/version"
)

// Exit codes.
const (
	ExitOK       = 0 // no findings at or above --min-severity
	ExitFindings = 1 // one or more findings at or above --min-severity
	ExitError    = 2 // invalid flags or config, unreadable root, runtime error, cancellation
)

// toolName is the name stamped on reports.
const toolName = "secguard"

// Env carries the process-level dependencies of a run. Zero fields fall back
// to the real process values, except Stdout and Stderr, which discard output.
type Env struct {
	Stdout  io.Writer
	Stderr  io.Writer
	Clock   func() time.Time // defaults to time.Now
	Version string           // defaults to version.Version
	Commit  string           // defaults to version.Commit
	Date    string           // defaults to version.Date
}

func (e Env) withDefaults() Env {
	if e.Stdout == nil {
		e.Stdout = io.Discard
	}
	if e.Stderr == nil {
		e.Stderr = io.Discard
	}
	if e.Clock == nil {
		e.Clock = time.Now
	}
	if e.Version == "" {
		e.Version = version.Version
	}
	if e.Commit == "" {
		e.Commit = version.Commit
	}
	if e.Date == "" {
		e.Date = version.Date
	}
	return e
}

// exitError carries a specific exit code out of a command. A zero-length
// message means the condition was already reported (for example findings).
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// Run executes the command line in args (without the program name) and
// returns the process exit code.
func Run(ctx context.Context, args []string, env Env) int {
	env = env.withDefaults()

	root := newRootCommand(ctx, env)
	root.SetArgs(args)
	err := root.Execute()
	if err == nil {
		return ExitOK
	}

	var ee *exitError
	if errors.As(err, &ee) {
		if ee.msg != "" {
			fmt.Fprintf(env.Stderr, "secguard: %s\n", ee.msg)
		}
		return ee.code
	}
	fmt.Fprintf(env.Stderr, "secguard: %v\n", err)
	return ExitError
}

func newRootCommand(ctx context.Context, env Env) *cobra.Command {
	root := &cobra.Command{
		Use:           toolName,
		Short:         "Local, offline security audit for secrets, container, SSH and nginx configuration",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(newScanCommand(ctx, env), newRulesCommand(env), newVersionCommand(env))
	return root
}

func newVersionCommand(env Env) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(env.Stdout, "%s %s (commit %s, built %s)\n", toolName, env.Version, env.Commit, env.Date)
			return err
		},
	}
}

func newRulesCommand(env Env) *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List the built-in rules",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if format != "text" && format != "json" {
				return &exitError{code: ExitError, msg: fmt.Sprintf("invalid --format %q for rules (want text or json)", format)}
			}
			reg, err := NewRegistry()
			if err != nil {
				return err
			}
			if format == "json" {
				return reporter.WriteRulesJSON(env.Stdout, reg.Rules())
			}
			return reporter.WriteRulesText(env.Stdout, reg.Rules())
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "output format: text or json")
	return cmd
}

// scanFlags holds the raw scan flag values.
type scanFlags struct {
	format         string
	output         string
	minSeverity    string
	maxFileSize    string
	workers        int
	excludes       []string
	disabledRules  []string
	noGitignore    bool
	followSymlinks bool
	configPath     string
}

func newScanCommand(ctx context.Context, env Env) *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Scan a directory for secrets and misconfiguration",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
			}
			return runScan(ctx, env, cmd, f, target)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.format, "format", "text", "report format: text, json or sarif")
	fl.StringVar(&f.output, "output", "", "write the report to this file instead of stdout")
	fl.StringVar(&f.minSeverity, "min-severity", "low", "lowest severity to report: low, medium, high or critical")
	fl.StringVar(&f.maxFileSize, "max-file-size", "1MB", "largest file to scan; accepts B, KB and MB units")
	fl.IntVar(&f.workers, "workers", 0, "number of concurrent workers (default: number of CPUs)")
	fl.StringArrayVar(&f.excludes, "exclude", nil, "gitignore-style pattern to exclude (repeatable)")
	fl.StringArrayVar(&f.disabledRules, "disable-rule", nil, "rule ID to disable (repeatable)")
	fl.BoolVar(&f.noGitignore, "no-gitignore", false, "do not honor .gitignore files")
	fl.BoolVar(&f.followSymlinks, "follow-symlinks", false, "follow symbolic links inside the scan root")
	fl.StringVar(&f.configPath, "config", "", "configuration file (default: .secguard.yml in the scan root, if present)")
	return cmd
}

func fail(format string, a ...any) error {
	return &exitError{code: ExitError, msg: fmt.Sprintf(format, a...)}
}

func runScan(ctx context.Context, env Env, cmd *cobra.Command, f scanFlags, target string) error {
	format, err := reporter.ParseFormat(f.format)
	if err != nil {
		return fail("invalid --format: %v", err)
	}

	info, err := os.Stat(target)
	if err != nil {
		return fail("scan root: %v", err)
	}
	if !info.IsDir() {
		return fail("scan root %s is not a directory", target)
	}

	file, err := loadConfigFile(ctx, cmd, f, target)
	if err != nil {
		return fail("%v", err)
	}
	flags, err := buildFlags(cmd, f)
	if err != nil {
		return fail("%v", err)
	}
	opts, err := config.Resolve(target, file, flags)
	if err != nil {
		return fail("%v", err)
	}
	opts.Clock = env.Clock
	opts.Root = target

	reg, err := NewRegistry()
	if err != nil {
		return fail("%v", err)
	}
	report, err := engine.New(reg, engine.Info{ToolName: toolName, ToolVersion: env.Version}).Run(ctx, opts)
	if err != nil {
		return fail("%v", err)
	}
	report.Target = filepath.ToSlash(target)

	if err := writeReport(env, format, f.output, report); err != nil {
		return fail("%v", err)
	}
	if len(report.Findings) > 0 {
		return &exitError{code: ExitFindings}
	}
	return nil
}

// loadConfigFile reads --config, or .secguard.yml in the scan root when it
// exists. A missing default file is not an error; a missing --config file is.
func loadConfigFile(ctx context.Context, cmd *cobra.Command, f scanFlags, root string) (config.File, error) {
	path := f.configPath
	if !cmd.Flags().Changed("config") {
		path = filepath.Join(root, config.FileName)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return config.File{}, nil
		}
	}
	return config.LoadFile(ctx, path)
}

// buildFlags converts the flags the user actually set into config.Flags, so
// unset flags never override the configuration file.
func buildFlags(cmd *cobra.Command, f scanFlags) (config.Flags, error) {
	var out config.Flags
	set := cmd.Flags().Changed

	if set("min-severity") {
		sev, err := rules.ParseSeverity(f.minSeverity)
		if err != nil {
			return out, fmt.Errorf("--min-severity: %w", err)
		}
		out.MinSeverity = &sev
	}
	if set("max-file-size") {
		size, err := config.ParseSize(f.maxFileSize)
		if err != nil {
			return out, fmt.Errorf("--max-file-size: %w", err)
		}
		out.MaxFileSize = &size
	}
	if set("workers") {
		out.Workers = &f.workers
	}
	if set("follow-symlinks") {
		out.FollowSymlinks = &f.followSymlinks
	}
	if set("no-gitignore") {
		use := !f.noGitignore
		out.UseGitignore = &use
	}
	if set("exclude") {
		out.Excludes = f.excludes
	}
	if set("disable-rule") {
		out.DisabledRules = f.disabledRules
	}
	return out, nil
}

// writeReport renders the report to stdout, or to path when it is not empty.
func writeReport(env Env, format reporter.Format, path string, report rules.ScanReport) error {
	if path == "" {
		return reporter.Write(env.Stdout, format, report)
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	if err := reporter.Write(f, format, report); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}
