package ignore

import "strings"

// IsBuiltinExcludedDir reports whether a directory with the given base name
// is never scanned. Names are compared case-insensitively because Windows and
// macOS file systems are.
func IsBuiltinExcludedDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "node_modules", "vendor", "dist", ".idea", ".vscode", "__pycache__":
		return true
	default:
		return false
	}
}
