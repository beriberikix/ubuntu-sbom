// Package platform works out what kind of Ubuntu system ubuntu-sbom is
// running on (Core, Desktop, Server, container, WSL), where its filesystem
// root is (which differs when running confined inside a snap), and collects
// the identity facts that make a report useful once it leaves the machine.
package platform

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Variant is the flavour of Ubuntu installation being scanned.
type Variant string

const (
	Core      Variant = "core"
	Desktop   Variant = "desktop"
	Server    Variant = "server"
	Container Variant = "container"
	WSL       Variant = "wsl"
	Unknown   Variant = "unknown"
)

// HostFS is where snapd exposes the host's root filesystem to a confined
// snap (requires the system-backup interface).
const HostFS = "/var/lib/snapd/hostfs"

// OSRelease is the subset of os-release(5) that matters for reporting and
// vulnerability matching.
type OSRelease struct {
	ID              string `json:"id"`
	VersionID       string `json:"versionId"`
	VersionCodename string `json:"versionCodename,omitempty"`
	PrettyName      string `json:"prettyName"`
}

// Pro describes the Ubuntu Pro attachment state, which changes which fixes
// (ESM) are available to the machine.
type Pro struct {
	Attached bool     `json:"attached"`
	Services []string `json:"services,omitempty"` // enabled services, e.g. esm-infra, esm-apps
}

// ESM reports whether Expanded Security Maintenance updates are enabled.
func (p Pro) ESM() bool {
	for _, s := range p.Services {
		if strings.HasPrefix(s, "esm-") {
			return true
		}
	}
	return false
}

// Model is the Ubuntu Core model (from the model assertion), if any.
type Model struct {
	BrandID string `json:"brandId"`
	Model   string `json:"model"`
	Grade   string `json:"grade,omitempty"`
	Base    string `json:"base,omitempty"`
	Serial  string `json:"serial,omitempty"`
}

// Host is everything ubuntu-sbom knows about the machine it is scanning.
type Host struct {
	// Root is the path to scan as "/". It is "/" normally and the snapd
	// hostfs when running confined.
	Root string `json:"-"`
	// Confined is true when running as a strictly confined snap.
	Confined bool `json:"confined"`

	Variant Variant   `json:"variant"`
	Signals []string  `json:"signals"` // evidence behind Variant, for humans
	OS      OSRelease `json:"os"`
	// UbuntuRelease is the YY.MM release the system is built from, also
	// for Ubuntu Core (where os-release VERSION_ID is "24", not "24.04").
	UbuntuRelease string `json:"ubuntuRelease,omitempty"`

	Kernel    string `json:"kernel,omitempty"`
	Arch      string `json:"architecture"`
	Hostname  string `json:"hostname,omitempty"`
	MachineID string `json:"machineId,omitempty"` // app-specific hash, never the raw id

	Pro   Pro    `json:"pro"`
	Model *Model `json:"model,omitempty"`
	Snaps []Snap `json:"snaps,omitempty"`
}

// Options tune detection. The zero value autodetects everything.
type Options struct {
	Root string // override the filesystem root (e.g. a mounted image)
}

// Detect inspects the running system.
func Detect(opts Options) *Host {
	h := &Host{Root: opts.Root, Arch: DebArch(runtime.GOARCH)}
	if h.Root == "" {
		h.Root = "/"
		if os.Getenv("SNAP_NAME") != "" {
			h.Confined = true
			if fileExists(filepath.Join(HostFS, "etc/os-release")) {
				h.Root = HostFS
			} else {
				h.Signals = append(h.Signals, "running confined without access to the host filesystem: connect the system-backup interface")
			}
		}
	}

	h.OS = readOSRelease(h.path("etc/os-release"))
	h.Variant, h.Signals = classify(h, h.Signals)
	h.UbuntuRelease = ubuntuRelease(h.OS)
	h.Kernel = strings.TrimSpace(readFirstLine("/proc/sys/kernel/osrelease"))
	h.Hostname = strings.TrimSpace(readFirstLine(h.path("etc/hostname")))
	if h.Hostname == "" {
		h.Hostname, _ = os.Hostname()
	}
	h.MachineID = appSpecificID(strings.TrimSpace(readFirstLine(h.path("etc/machine-id"))))
	h.Pro = readPro(h)
	if h.Variant == Core {
		h.Model = readModel(h)
	}
	h.Snaps = ListSnaps(h.path("snap"), h.path("var/lib/snapd/state.json"))
	return h
}

// path joins a host-absolute path onto the scan root.
func (h *Host) path(p string) string { return filepath.Join(h.Root, p) }

// Path is the exported form of path, for other packages.
func (h *Host) Path(p string) string { return h.path(p) }

func classify(h *Host, signals []string) (Variant, []string) {
	cmdline := readFirstLine("/proc/cmdline")
	switch {
	case h.OS.ID == "ubuntu-core":
		return Core, append(signals, "os-release ID=ubuntu-core")
	case strings.Contains(cmdline, "snapd_recovery_mode=") || strings.Contains(cmdline, "snap_core="):
		return Core, append(signals, "kernel command line has snapd boot parameters")
	}

	if osrel := strings.ToLower(readFirstLine("/proc/sys/kernel/osrelease")); strings.Contains(osrel, "microsoft") || strings.Contains(osrel, "wsl") {
		return WSL, append(signals, "kernel release mentions WSL")
	}
	for _, marker := range []string{"run/systemd/container", ".dockerenv", "run/.containerenv"} {
		if fileExists(h.path(marker)) {
			return Container, append(signals, "found /"+marker)
		}
	}

	installed := installedDebs(h.path("var/lib/dpkg/status"), "ubuntu-desktop", "ubuntu-desktop-minimal", "ubuntu-server", "ubuntu-server-minimal", "gnome-shell", "kubuntu-desktop", "xubuntu-desktop", "ubuntu-mate-desktop")
	for _, meta := range []string{"ubuntu-desktop", "ubuntu-desktop-minimal", "kubuntu-desktop", "xubuntu-desktop", "ubuntu-mate-desktop", "gnome-shell"} {
		if installed[meta] {
			return Desktop, append(signals, "deb "+meta+" is installed")
		}
	}
	if dirHasEntries(h.path("usr/share/wayland-sessions")) || dirHasEntries(h.path("usr/share/xsessions")) {
		return Desktop, append(signals, "graphical session definitions present")
	}
	for _, meta := range []string{"ubuntu-server", "ubuntu-server-minimal"} {
		if installed[meta] {
			return Server, append(signals, "deb "+meta+" is installed")
		}
	}
	if h.OS.ID == "ubuntu" {
		return Server, append(signals, "Ubuntu without a graphical session")
	}
	return Unknown, append(signals, "os-release ID="+h.OS.ID)
}

// ubuntuRelease normalises the release to YY.MM. Ubuntu Core reports only the
// major series ("24"), which maps to the LTS it is built from.
func ubuntuRelease(r OSRelease) string {
	switch r.ID {
	case "ubuntu":
		return r.VersionID
	case "ubuntu-core":
		if r.VersionID == "16" {
			return "16.04"
		}
		if r.VersionID != "" && !strings.Contains(r.VersionID, ".") {
			return r.VersionID + ".04"
		}
		return r.VersionID
	}
	return ""
}

// BaseRelease maps a snap base to the Ubuntu release its packages come from.
// It returns "" for bare and unknown bases.
func BaseRelease(base string) string {
	switch base {
	case "", "core":
		return "16.04"
	case "bare":
		return ""
	}
	if v, ok := strings.CutPrefix(base, "core"); ok && len(v) == 2 {
		return v + ".04"
	}
	return ""
}

// SnapRelease is the Ubuntu release a snap's staged debs come from: its
// base's, or for snaps without one (kernels, most gadgets, snapd) the
// release it was built on, which snapcraft records in snap/manifest.yaml
// (pc-kernel 24 says 24.04, snapd still builds on 16.04). Only when
// neither is known is the original core (16.04) assumed.
func SnapRelease(s Snap) string {
	if b := s.EffectiveBase(); b != "" {
		return BaseRelease(b)
	}
	if s.Dir != "" {
		if r := manifestBuildRelease(filepath.Join(s.Dir, "snap", "manifest.yaml")); r != "" {
			return r
		}
	}
	return BaseRelease("")
}

func manifestBuildRelease(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "snapcraft-os-release-version-id:"); ok {
			if r, ok := ParseRelease(strings.Trim(strings.TrimSpace(v), `'"`)); ok {
				return r
			}
			return ""
		}
	}
	return ""
}

func readOSRelease(path string) OSRelease {
	var r OSRelease
	f, err := os.Open(path)
	if err != nil {
		// /etc/os-release is a symlink to ../usr/lib/os-release; when
		// scanning a non-"/" root the link may not resolve.
		if f, err = os.Open(filepath.Join(filepath.Dir(filepath.Dir(path)), "usr/lib/os-release")); err != nil {
			return r
		}
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			r.ID = v
		case "VERSION_ID":
			r.VersionID = v
		case "VERSION_CODENAME":
			r.VersionCodename = v
		case "PRETTY_NAME":
			r.PrettyName = v
		}
	}
	return r
}

// installedDebs reports which of the given package names are installed
// according to a dpkg status file, without parsing the whole database.
func installedDebs(statusPath string, names ...string) map[string]bool {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	found := map[string]bool{}
	f, err := os.Open(statusPath)
	if err != nil {
		return found
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1024*1024), 1024*1024)
	var current string
	for s.Scan() {
		line := s.Text()
		switch {
		case strings.HasPrefix(line, "Package: "):
			current = strings.TrimPrefix(line, "Package: ")
		case strings.HasPrefix(line, "Status: ") && want[current]:
			if strings.HasSuffix(line, " installed") {
				found[current] = true
			}
		}
	}
	return found
}

func readPro(h *Host) Pro {
	var p Pro
	// The status cache written by the pro client is world readable.
	if b, err := os.ReadFile(h.path("var/lib/ubuntu-advantage/status.json")); err == nil {
		p = parseProStatus(b)
	}
	// Fall back to apt sources: an enabled ESM source is what actually
	// matters for which fixes the machine can install.
	if !p.ESM() {
		matches, _ := filepath.Glob(h.path("etc/apt/sources.list.d/ubuntu-esm-*"))
		for _, m := range matches {
			name := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(m), ".sources"), ".list")
			p.Services = append(p.Services, strings.TrimPrefix(name, "ubuntu-"))
		}
		if len(matches) > 0 {
			p.Attached = true
		}
	}
	sort.Strings(p.Services)
	return p
}

// appSpecificID derives a stable per-machine identifier that cannot be
// reversed into /etc/machine-id, as recommended by machine-id(5).
func appSpecificID(machineID string) string {
	if machineID == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(machineID))
	mac.Write([]byte("ubuntu-sbom/v1"))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// DebArch maps Go architecture names to Debian ones.
func DebArch(goarch string) string {
	switch goarch {
	case "arm":
		return "armhf"
	case "386":
		return "i386"
	case "ppc64le":
		return "ppc64el"
	}
	return goarch
}

func readFirstLine(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return line
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func dirHasEntries(p string) bool {
	entries, err := os.ReadDir(p)
	return err == nil && len(entries) > 0
}
