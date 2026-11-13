// Package version exposes build information injected via -ldflags (see root Makefile).
package version

import "fmt"

var (
	// Version is the semantic version or git describe output.
	Version = "dev"
	// Commit is the short git commit hash.
	Commit = "none"
	// BuildDate is the UTC build timestamp (RFC 3339).
	BuildDate = "unknown"
)

// Info is the structured form used by the /version endpoint.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
}

// Get returns the current build information.
func Get() Info { return Info{Version: Version, Commit: Commit, BuildDate: BuildDate} }

// String renders a one-line human readable version.
func String() string {
	return fmt.Sprintf("gencore-agent %s (commit %s, built %s)", Version, Commit, BuildDate)
}
