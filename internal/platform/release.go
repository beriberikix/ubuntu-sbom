package platform

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Codenames maps Ubuntu series names to release numbers, for versions such
// as "1.2-1~jammy1" and for --release noble.
var Codenames = map[string]string{
	"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04",
	"jammy": "22.04", "noble": "24.04", "oracular": "24.10", "plucky": "25.04",
	"questing": "25.10", "resolute": "26.04",
}

var (
	// "2.39-0ubuntu8.4" names no release, but stable-release updates and
	// security backports do: "1.2-3ubuntu0.22.04.1", "5.1-1ubuntu1~24.04.2".
	sruVersion = regexp.MustCompile(`ubuntu\d+\.((?:1[4-9]|[2-9]\d)\.(?:04|10))(?:[.~+]|$)`)
	// Backports and PPAs: "1.0-1~24.04", "1.0-1~ubuntu24.04.1", "+ubuntu22.04".
	tildeVersion = regexp.MustCompile(`[~+](?:ubuntu)?((?:1[4-9]|[2-9]\d)\.(?:04|10))(?:[.~+]|\d*$)`)
	codeVersion  = regexp.MustCompile(`[~+.](?:ubuntu)?(trusty|xenial|bionic|focal|jammy|noble|oracular|plucky|questing|resolute)\d*(?:[.~+]|$)`)
	releaseForm  = regexp.MustCompile(`^(?:ubuntu-)?((?:1[4-9]|[2-9]\d)\.(?:04|10))$`)
)

// ReleaseFromVersion returns the Ubuntu release a deb's version string says
// it was built for, or "" when the version does not say. Most versions from
// the Ubuntu archive ("2.39-0ubuntu8.4") do not; backports, stable-release
// updates and PPA builds usually do.
func ReleaseFromVersion(v string) string {
	// Ubuntu's markers are in the Debian revision ("1.2-3~24.04"); the
	// upstream part before it can hold anything, such as "2.0~20.10".
	if i := strings.LastIndex(v, "-"); i >= 0 {
		v = v[i:]
	}
	for _, re := range []*regexp.Regexp{sruVersion, tildeVersion} {
		if m := re.FindStringSubmatch(v); m != nil {
			return m[1]
		}
	}
	if m := codeVersion.FindStringSubmatch(v); m != nil {
		return Codenames[m[1]]
	}
	return ""
}

// ParseRelease accepts "24.04", "ubuntu-24.04" or "noble" and returns
// "24.04"; ok is false for anything else.
func ParseRelease(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if r, ok := Codenames[s]; ok {
		return r, true
	}
	if m := releaseForm.FindStringSubmatch(s); m != nil {
		return m[1], true
	}
	return "", false
}

// LocalRelease is the Ubuntu release of the machine ubuntu-sbom runs on
// ("" if it is not Ubuntu). Inside the snap that is the host, not the
// snap's base.
func LocalRelease() string {
	root := "/"
	if os.Getenv("SNAP_NAME") != "" {
		root = HostFS
	}
	r := readOSRelease(filepath.Join(root, "etc", "os-release"))
	if r.ID == "" {
		r = readOSRelease(filepath.Join(root, "usr", "lib", "os-release"))
	}
	return ubuntuRelease(r)
}
