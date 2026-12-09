package version

import "fmt"

// SemVer and Build are stamped at link time by go/Makefile using tools/semver/semver.sh.
var (
	SemVer = "v0.0.1"
	Build  = "0"
)

// Info describes the compiled binary version.
type Info struct {
	SemVer string `json:"semver"`
	Build  string `json:"build"`
	Full   string `json:"full"`
}

// Full returns the full SemVer 2.0.0 build-metadata string (e.g. "v0.0.1+1").
func Full() string {
	return fmt.Sprintf("%s+%s", SemVer, Build)
}

// Current returns structured version metadata.
func Current() Info {
	return Info{
		SemVer: SemVer,
		Build:  Build,
		Full:   Full(),
	}
}
