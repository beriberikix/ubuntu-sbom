// Package version holds build-time identification for ubuntu-sbom.
package version

import "runtime/debug"

// Set via -ldflags at release time.
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// Name is the tool name recorded in every SBOM and report.
const Name = "ubuntu-sbom"

// Dependency returns the module version of a dependency compiled into this
// binary (e.g. the scanning, matching and licensing engines), or "" if unknown.
func Dependency(module string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, d := range info.Deps {
		if d.Path == module {
			if d.Replace != nil {
				if d.Replace.Version == "" || d.Replace.Version == "(devel)" { // a local, patched copy (see third_party/)
					return d.Version + "+patched"
				}
				return d.Replace.Version
			}
			return d.Version
		}
	}
	return ""
}
