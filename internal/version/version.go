// Package version holds build metadata. The values are injected at build time
// through -ldflags (see the Makefile and the release pipeline).
package version

var (
	// Version is the semantic version of the build, e.g. "0.1.0".
	Version = "dev"
	// Commit is the git commit the binary was built from.
	Commit = "none"
	// Date is the build date in RFC 3339 format.
	Date = "unknown"
)
