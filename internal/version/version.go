// Package version exposes build metadata injected at link time.
package version

// Build metadata. Release builds override these with
// -ldflags "-X github.com/fjrmhri/secguard-cli/internal/version.Version=...".
// They are variables, not constants, because the linker can only set variables.
var (
	// Version is the semantic version of the build.
	Version = "dev"
	// Commit is the Git commit the binary was built from.
	Commit = "none"
	// Date is the build timestamp in RFC 3339 format.
	Date = "unknown"
)
