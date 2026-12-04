package cli

import (
	"fmt"

	"github.com/fjrmhri/secguard-cli/internal/rules"
	"github.com/fjrmhri/secguard-cli/internal/rules/compose"
	"github.com/fjrmhri/secguard-cli/internal/rules/dockerfile"
	"github.com/fjrmhri/secguard-cli/internal/rules/filehygiene"
	"github.com/fjrmhri/secguard-cli/internal/rules/nginx"
	"github.com/fjrmhri/secguard-cli/internal/rules/secrets"
	"github.com/fjrmhri/secguard-cli/internal/rules/sshd"
)

// NewRegistry returns a registry holding every built-in analyzer (21 rules).
// It is assembled here, not in the engine, so the dependency graph stays
// acyclic and each analyzer stays testable in isolation.
func NewRegistry() (*rules.Registry, error) {
	reg := rules.NewRegistry()
	for _, a := range []rules.RuleAnalyzer{
		secrets.NewAnalyzer(),
		dockerfile.NewAnalyzer(),
		compose.NewAnalyzer(),
		sshd.NewAnalyzer(),
		nginx.NewAnalyzer(),
	} {
		if err := reg.RegisterFile(a); err != nil {
			return nil, fmt.Errorf("register analyzers: %w", err)
		}
	}
	if err := reg.RegisterRepository(filehygiene.NewAnalyzer()); err != nil {
		return nil, fmt.Errorf("register analyzers: %w", err)
	}
	return reg, nil
}
