// Package vuln matches an SBOM against a vulnerability database. Packages are
// matched against the Ubuntu release they were built for: debs staged into a
// core22 snap are checked against 22.04 data even on a 24.04 host, and
// Ubuntu Pro (ESM) fixes are considered when the machine can receive them.
package vuln

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/adrg/xdg"
	"github.com/anchore/clio"
	"github.com/anchore/grype/grype"
	v6dist "github.com/anchore/grype/grype/db/v6/distribution"
	v6inst "github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	grypePkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/presenter/json"
	"github.com/anchore/grype/grype/presenter/models"
	"github.com/anchore/grype/grype/presenter/sarif"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/linux"
	syftPkg "github.com/anchore/syft/syft/pkg"

	"github.com/beriberikix/ubuntu-sbom/internal/scan"
	"github.com/beriberikix/ubuntu-sbom/internal/version"
)

// Severities in ascending order.
var Severities = []string{"negligible", "low", "medium", "high", "critical"}

// SeverityRank orders severities; unknown ranks lowest.
func SeverityRank(s string) int {
	for i, v := range Severities {
		if strings.EqualFold(v, s) {
			return i + 1
		}
	}
	return 0
}

// Options control database handling and matching.
type Options struct {
	DBDir   string // where the database is cached; defaults per environment
	Offline bool   // never contact the network; use what is cached
	// ESM forces Ubuntu ESM fixes to be considered. When false they are
	// considered automatically if the scanned system has ESM enabled.
	ESM bool
}

// Finding is one vulnerability in one package, flattened for reporting.
type Finding struct {
	ID        string `json:"id"`
	Severity  string `json:"severity"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Type      string `json:"type"`
	PURL      string `json:"purl,omitempty"`
	PackageID string `json:"packageId"`
	Source    string `json:"source,omitempty"` // source package (debs), which is what security notices are about
	Snap      string `json:"snap,omitempty"`   // the snap containing the package, if any
	// InactiveKernel marks packages of an installed kernel that is not the
	// running one: removing old kernels (apt autoremove) resolves these.
	InactiveKernel bool     `json:"inactiveKernel,omitempty"`
	FixState       string   `json:"fixState"` // fixed, not-fixed, wont-fix, unknown
	FixVersions    []string `json:"fixVersions,omitempty"`
	KEV            bool     `json:"knownExploited,omitempty"`
	EPSS           float64  `json:"epss,omitempty"`
	Risk           float64  `json:"risk,omitempty"`
	Namespace      string   `json:"namespace,omitempty"`
	URL            string   `json:"url,omitempty"`
	Related        []string `json:"related,omitempty"` // e.g. the CVE behind a GHSA
}

// DBStatus describes the vulnerability data used.
type DBStatus struct {
	Built         time.Time `json:"built"`
	SchemaVersion string    `json:"schemaVersion"`
	Source        string    `json:"source,omitempty"`
}

// Result of matching.
type Result struct {
	Findings []Finding `json:"findings"`
	DB       DBStatus  `json:"db"`
	ESM      bool      `json:"esmConsidered"`
	// OtherOS counts Go findings left out because the advisory affects
	// only other operating systems (Windows-only, say); vulnerabilities.json
	// lists them as ignored matches with the reason.
	OtherOS int `json:"otherOSIgnored,omitempty"`
	// document is the full matcher output, kept for JSON and SARIF export.
	document models.Document
	result   *scan.Result
}

// DefaultDBDir picks a cache location appropriate to how we were launched.
func DefaultDBDir() string {
	if d := os.Getenv("UBUNTU_SBOM_DB_DIR"); d != "" {
		return d
	}
	if os.Getenv("SNAP_NAME") != "" {
		if os.Geteuid() == 0 {
			return filepath.Join(os.Getenv("SNAP_COMMON"), "vulnerability-db")
		}
		return filepath.Join(os.Getenv("SNAP_USER_COMMON"), "vulnerability-db")
	}
	return filepath.Join(xdg.CacheHome, version.Name, "vulnerability-db")
}

func id() clio.Identification {
	return clio.Identification{Name: version.Name, Version: version.Version}
}

func configs(opts Options) (v6dist.Config, v6inst.Config) {
	dist := v6dist.DefaultConfig()
	dist.ID = id()
	inst := v6inst.DefaultConfig(id())
	inst.DBRootDir = opts.DBDir
	if inst.DBRootDir == "" {
		inst.DBRootDir = DefaultDBDir()
	}
	if opts.Offline {
		// An offline machine should still get answers from older data,
		// and the report records how old it was.
		inst.ValidateAge = false
	}
	return dist, inst
}

// UpdateDB downloads the latest database if needed. It reports whether a
// new database was installed.
func UpdateDB(opts Options) (bool, DBStatus, error) {
	dist, inst := configs(opts)
	client, err := v6dist.NewClient(dist)
	if err != nil {
		return false, DBStatus{}, err
	}
	c, err := v6inst.NewCurator(inst, client)
	if err != nil {
		return false, DBStatus{}, err
	}
	updated, err := c.Update()
	if err == nil {
		refreshGoPlatforms(inst.DBRootDir)
	}
	st := c.Status()
	return updated, DBStatus{Built: st.Built, SchemaVersion: st.SchemaVersion, Source: st.From}, err
}

// Match finds vulnerabilities in a scan result.
func Match(ctx context.Context, res *scan.Result, opts Options) (*Result, error) {
	dist, inst := configs(opts)
	if _, err := os.Stat(inst.DBDirectoryPath()); err != nil && !opts.Offline {
		slog.Info("downloading the vulnerability database (first run only; a few hundred MB)", "to", inst.DBRootDir)
	} else {
		slog.Info("loading vulnerability database", "from", inst.DBRootDir, "checkForUpdates", !opts.Offline)
	}
	provider, status, err := grype.LoadVulnerabilityDB(dist, inst, !opts.Offline)
	if err != nil {
		return nil, fmt.Errorf("loading vulnerability database (run `%s db update`, or check network access): %w", version.Command(), err)
	}
	defer provider.Close()

	esm := opts.ESM || (res.Host != nil && res.Host.Pro.ESM())
	channels := distro.DefaultFixChannels()
	if esm {
		if c := channels.Get("esm"); c != nil {
			c.Apply = distro.ChannelAlwaysEnabled
		}
	}

	distroFor := map[string]*distro.Distro{}
	distroOf := func(release string) *distro.Distro {
		if release == "" {
			return nil
		}
		if d, ok := distroFor[release]; ok {
			return d
		}
		d := distro.FromRelease(&linux.Release{ID: "ubuntu", VersionID: release}, channels)
		distroFor[release] = d
		return d
	}
	// Each package is matched against the release it came from.
	perPackage := func(out *grypePkg.Package, purl packageurl.PackageURL, p syftPkg.Package) {
		if d := distroOf(res.Release[p.ID()]); d != nil {
			out.Distro = d
		}
		// Grype reads a deb's source package from dpkg metadata only. Debs
		// staged in snaps carry it in the purl instead (see
		// scan.foldSourcePackages); Ubuntu security data is by source.
		if p.Type == syftPkg.DebPkg && len(out.Upstreams) == 0 {
			for _, q := range purl.Qualifiers {
				if q.Key == syftPkg.PURLQualifierUpstream && q.Value != "" {
					name, ver, _ := strings.Cut(q.Value, "@")
					out.Upstreams = []grypePkg.UpstreamPackage{{Name: name, Version: ver}}
				}
			}
		}
	}

	s := res.SBOM
	pkgs := grypePkg.FromCollection(s.Artifacts.Packages, s.Relationships, grypePkg.SynthesisConfig{GenerateMissingCPEs: false}, perPackage)
	pkgCtx := grypePkg.Context{Source: &s.Source, Distro: distroOf(res.DefaultRelease())}
	if pkgCtx.Distro == nil && s.Artifacts.LinuxDistribution != nil {
		pkgCtx.Distro = distro.FromRelease(s.Artifacts.LinuxDistribution, channels)
	}

	m := grype.VulnerabilityMatcher{
		VulnerabilityProvider: provider,
		Matchers:              matcher.NewDefaultMatchers(matcher.Config{}),
		NormalizeByCVE:        false,
	}
	matches, ignored, err := m.FindMatchesContext(ctx, grypePkg.FromPtrs(pkgs), pkgCtx)
	if err != nil {
		return nil, err
	}
	kept, otherOS := dropOtherPlatforms(matches.Sorted(), loadGoPlatforms(inst.DBRootDir, opts.Offline))
	*matches = match.NewMatches(kept...)
	ignored = append(ignored, otherOS...)

	flat := grypePkg.FromPtrs(pkgs)
	doc, err := models.NewDocument(id(), flat, pkgCtx, *matches, ignored, provider, nil, status, models.SortByRisk, true, nil)
	if err != nil {
		return nil, err
	}

	out := &Result{
		DB:       DBStatus{Built: status.Built, SchemaVersion: status.SchemaVersion, Source: status.From},
		ESM:      esm,
		OtherOS:  len(otherOS),
		document: doc,
		result:   res,
	}
	parents := snapParents(res)
	for _, dm := range doc.Matches {
		f := Finding{
			ID:          dm.Vulnerability.ID,
			Severity:    strings.ToLower(dm.Vulnerability.Severity),
			Package:     dm.Artifact.Name,
			Version:     dm.Artifact.Version,
			Type:        string(dm.Artifact.Type),
			PURL:        dm.Artifact.PURL,
			PackageID:   dm.Artifact.ID,
			Snap:        parents[dm.Artifact.ID],
			FixState:    dm.Vulnerability.Fix.State,
			FixVersions: dm.Vulnerability.Fix.Versions,
			KEV:         len(dm.Vulnerability.KnownExploited) > 0,
			Risk:        dm.Vulnerability.Risk,
			Namespace:   dm.Vulnerability.Namespace,
			URL:         dm.Vulnerability.DataSource,
		}
		if len(dm.Artifact.Upstreams) > 0 {
			f.Source = dm.Artifact.Upstreams[0].Name
		}
		if res.Host != nil && f.Type == "deb" {
			f.InactiveKernel = inactiveKernel(f.Package, res.Host.Kernel)
		}
		if len(dm.Vulnerability.EPSS) > 0 {
			f.EPSS = dm.Vulnerability.EPSS[0].EPSS
		}
		for _, r := range dm.RelatedVulnerabilities {
			if r.ID != f.ID {
				f.Related = append(f.Related, r.ID)
			}
		}
		out.Findings = append(out.Findings, f)
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if SeverityRank(a.Severity) != SeverityRank(b.Severity) {
			return SeverityRank(a.Severity) > SeverityRank(b.Severity)
		}
		return a.Risk > b.Risk
	})
	return out, nil
}

// snapParents maps package IDs to the name of the snap that contains them.
func snapParents(res *scan.Result) map[string]string {
	out := map[string]string{}
	for _, r := range res.SBOM.Relationships {
		from, ok := r.From.(syftPkg.Package)
		if !ok || from.Type != scan.SnapPkgType {
			continue
		}
		if to, ok := r.To.(syftPkg.Package); ok {
			out[string(to.ID())] = from.Name
		}
	}
	return out
}

// Counts tallies distinct vulnerabilities by severity. The same CVE in
// several packages (every binary built from the kernel source, say) counts
// once, at its highest severity.
func (r *Result) Counts() map[string]int {
	worst := map[string]string{}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= SeverityRank(worst[f.ID]) {
			worst[f.ID] = f.Severity
		}
	}
	c := map[string]int{}
	for _, sev := range worst {
		if sev == "" {
			sev = "unknown"
		}
		c[sev]++
	}
	return c
}

// Fixable counts distinct vulnerabilities that have a fix available.
func (r *Result) Fixable() int {
	ids := map[string]bool{}
	for _, f := range r.Findings {
		if f.FixState == "fixed" {
			ids[f.ID] = true
		}
	}
	return len(ids)
}

// FixableBy splits fixable distinct vulnerabilities by who can act on them:
// "os" (Ubuntu packages: apt upgrade, or a rebuild for artifacts), "snaps"
// (software inside a snap: needs a new revision from its publisher) and
// "other" (software installed outside any package manager).
func (r *Result) FixableBy() map[string]int {
	sets := map[string]map[string]bool{}
	for _, f := range r.Findings {
		if f.FixState != "fixed" || f.InactiveKernel {
			continue
		}
		who := "other"
		switch {
		case f.Snap != "":
			who = "snaps"
		case f.Type == "deb":
			who = "os"
		}
		if sets[who] == nil {
			sets[who] = map[string]bool{}
		}
		sets[who][f.ID] = true
	}
	out := map[string]int{}
	for k, v := range sets {
		out[k] = len(v)
	}
	return out
}

// InactiveKernelFindings counts findings only present in kernels that are
// installed but not running.
func (r *Result) InactiveKernelFindings() int {
	n := 0
	for _, f := range r.Findings {
		if f.InactiveKernel {
			n++
		}
	}
	return n
}

// Issue groups the findings of one vulnerability in one source package and
// version, which is the unit a fix is published for.
type Issue struct {
	Finding
	Packages []string `json:"packages"` // affected binary packages
}

// Issues groups findings, most important first: known exploited, then
// severity, then whether a fix is available, then risk.
func (r *Result) Issues() []Issue {
	idx := map[string]int{}
	var out []Issue
	for _, f := range r.Findings {
		group := f.Source
		if group == "" {
			group = f.Package
		}
		key := f.ID + "|" + group + "|" + f.Version + "|" + f.Snap
		if i, ok := idx[key]; ok {
			if !slices.Contains(out[i].Packages, f.Package) {
				out[i].Packages = append(out[i].Packages, f.Package)
			}
			continue
		}
		idx[key] = len(out)
		is := Issue{Finding: f, Packages: []string{f.Package}}
		if f.Source != "" {
			is.Package = f.Source
		}
		out = append(out, is)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.KEV != b.KEV:
			return a.KEV
		case SeverityRank(a.Severity) != SeverityRank(b.Severity):
			return SeverityRank(a.Severity) > SeverityRank(b.Severity)
		case (a.FixState == "fixed") != (b.FixState == "fixed"):
			return a.FixState == "fixed"
		}
		return a.Risk > b.Risk
	})
	return out
}

var kernelABI = regexp.MustCompile(`^linux-(?:image|modules|modules-extra|headers|tools|cloud-tools|buildinfo|objects)-(\d+\.\d+\.\d+-\d+)`)

// inactiveKernel reports whether pkg belongs to a kernel ABI other than the
// running one (uname -r, e.g. 6.8.0-45-generic).
func inactiveKernel(pkg, running string) bool {
	m := kernelABI.FindStringSubmatch(pkg)
	return m != nil && running != "" && !strings.HasPrefix(running, m[1]+"-") && running != m[1]
}

// AtOrAbove returns findings with severity >= the given one. When onlyFixed
// is set, findings without an available fix are excluded (useful as a CI
// gate: fail on what you can actually act on).
func (r *Result) AtOrAbove(severity string, onlyFixed bool) []Finding {
	min := SeverityRank(severity)
	var out []Finding
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= min && (!onlyFixed || f.FixState == "fixed") {
			out = append(out, f)
		}
	}
	return out
}

// JSON renders the full matcher document.
func (r *Result) JSON() ([]byte, error) {
	var buf bytes.Buffer
	err := json.NewPresenter(models.PresenterConfig{ID: id(), Document: r.document, SBOM: r.result.SBOM, Pretty: true}).Present(&buf)
	return buf.Bytes(), err
}

// SARIF renders findings for code scanning dashboards (e.g. GitHub).
func (r *Result) SARIF() ([]byte, error) {
	var buf bytes.Buffer
	err := sarif.NewPresenter(models.PresenterConfig{ID: id(), Document: r.document, SBOM: r.result.SBOM, Pretty: true}).Present(&buf)
	return buf.Bytes(), err
}
