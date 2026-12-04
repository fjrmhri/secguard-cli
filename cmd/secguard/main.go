// Command secguard is a local, offline security audit tool.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/fjrmhri/secguard-cli/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], cli.Env{Stdout: os.Stdout, Stderr: os.Stderr})
	stop()
	os.Exit(code)
}
