// Package report defines the ubuntu-sbom report bundle: standard SBOM
// documents plus a report.json that describes what was scanned, where, by
// what, and what was found. The bundle is the unit that CI uploads and that
// estate-wide aggregation services ingest. See docs/report-format.md.
package report

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/spdxjson"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"

	"github.com/beriberikix/ubuntu-sbom/internal/licenses"
	"github.com/beriberikix/ubuntu-sbom/internal/platform"
	"github.com/beriberikix/ubuntu-sbom/internal/scan"
	"github.com/beriberikix/ubuntu-sbom/internal/target"
	"github.com/beriberikix/ubuntu-sbom/internal/version"
	"github.com/beriberikix/ubuntu-sbom/internal/vuln"
)

// Schema identifies this version of the report format.
const Schema = "ubuntu-sbom.report/v1"

// Formats that can be written, keyed by the name users type.
var Formats = map[string]string{
	"spdx":      "sbom.spdx.json",
	"cyclonedx": "sbom.cdx.json",
	"syft":      "sbom.syft.json",
}

// Output format versions are pinned so that upgrading the scanning engine
// never silently changes what downstream consumers receive.
const (
	SPDXVersion      = "2.3"
	CycloneDXVersion = "1.6"
)

// DefaultFormats are written when none are requested.
var DefaultFormats = []string{"spdx", "cyclonedx"}

type Tool struct {
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Engines map[string]string `json:"engines"`
}

// Provenance records the build that produced an artifact report, so that
// reports can be ordered into a build history.
type Provenance struct {
	CI         string `json:"ci"`
	Server     string `json:"server,omitempty"`
	Repository string `json:"repository,omitempty"`
	Ref        string `json:"ref,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Workflow   string `json:"workflow,omitempty"`
	RunID      string `json:"runId,omitempty"`
	RunAttempt string `json:"runAttempt,omitempty"`
	RunURL     string `json:"runUrl,omitempty"`
}

type Package struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	Type     string   `json:"type"`
	PURL     string   `json:"purl,omitempty"`
	Licenses []string `json:"licenses,omitempty"`
	Snap     string   `json:"snap,omitempty"`
	// Source is a deb's source package, the name Ubuntu security notices
	// and the CVE tracker use.
	Source  string `json:"source,omitempty"`
	Release string `json:"ubuntuRelease,omitempty"`
	FoundBy string `json:"foundBy,omitempty"`
}

type SnapSummary struct {
	platform.Snap
	Packages        int            `json:"packages"`
	Vulnerabilities map[string]int `json:"vulnerabilities,omitempty"`
}

type Summary struct {
	Packages int            `json:"packages"`
	ByType   map[string]int `json:"packagesByType"`
	// Debs installed in the system's (or image's) own dpkg database: what
	// `apt list --installed` shows. SnapDebs are debs staged inside snaps.
	InstalledDebs int `json:"installedDebs"`
	SnapDebs      int `json:"snapDebs"`
	Snaps         int `json:"snaps"`
	// Vulnerabilities counts distinct vulnerabilities by severity.
	Vulnerabilities map[string]int `json:"vulnerabilities,omitempty"`
	// Findings counts vulnerability/package pairs (one CVE in five binary
	// packages is five findings and one vulnerability).
	Findings int `json:"vulnerabilityFindings,omitempty"`
	// Fixable counts distinct vulnerabilities with a fix available.
	Fixable int `json:"fixable,omitempty"`
	// FixableBy splits Fixable by who can act: os, snaps, other.
	FixableBy map[string]int `json:"fixableBy,omitempty"`
	// InactiveKernelFindings are findings only in installed kernels that are
	// not running.
	InactiveKernelFindings int `json:"inactiveKernelFindings,omitempty"`
	Licenses               int `json:"distinctLicenses"`
}

type File struct {
	Path   string `json:"path"`
	Format string `json:"format"`
	SHA256 string `json:"sha256"`
}

// Report is report.json.
type Report struct {
	Schema          string            `json:"schema"`
	ID              string            `json:"id"`
	GeneratedAt     time.Time         `json:"generatedAt"`
	Tool            Tool              `json:"tool"`
	Subject         target.Subject    `json:"subject"`
	Host            *platform.Host    `json:"host,omitempty"`
	Provenance      *Provenance       `json:"provenance,omitempty"`
	Summary         Summary           `json:"summary"`
	Snaps           []SnapSummary     `json:"snaps,omitempty"`
	Vulnerabilities *vuln.Result      `json:"vulnerabilities,omitempty"`
	Licenses        *licenses.Summary `json:"licenses,omitempty"`
	Packages        []Package         `json:"packages"`
	Files           []File            `json:"files"`
	Notes           []string          `json:"notes,omitempty"`
}

// New assembles a report from the pieces of a run.
func New(res *scan.Result, v *vuln.Result, l *licenses.Summary) *Report {
	r := &Report{
		Schema:      Schema,
		ID:          newID(),
		GeneratedAt: time.Now().UTC().Truncate(time.Second),
		Tool: Tool{Name: version.Name, Version: version.Version, Engines: map[string]string{
			"syft":  version.Dependency("github.com/anchore/syft"),
			"grype": version.Dependency("github.com/anchore/grype"),
			"grant": version.Dependency("github.com/anchore/grant"),
		}},
		Subject:         res.Subject,
		Host:            res.Host,
		Provenance:      DetectProvenance(),
		Vulnerabilities: v,
		Licenses:        l,
		Notes:           res.Notes,
		Summary:         Summary{ByType: map[string]int{}},
	}

	parent := map[string]string{}
	for _, rel := range res.SBOM.Relationships {
		from, ok := rel.From.(pkg.Package)
		if !ok || from.Type != scan.SnapPkgType {
			continue
		}
		if to, ok := rel.To.(pkg.Package); ok {
			parent[string(to.ID())] = from.Name
		}
	}
	perSnap := map[string]int{}
	for _, p := range res.SBOM.Artifacts.Packages.Sorted() {
		rp := Package{
			ID: string(p.ID()), Name: p.Name, Version: p.Version, Type: string(p.Type), PURL: p.PURL,
			Snap: parent[string(p.ID())], Release: res.Release[p.ID()], FoundBy: p.FoundBy,
		}
		if p.Type == pkg.DebPkg {
			rp.Source = debSource(p)
			switch {
			case rp.Snap != "":
				r.Summary.SnapDebs++
			case p.FoundBy == "dpkg-db-cataloger":
				r.Summary.InstalledDebs++
			}
		}
		for _, l := range p.Licenses.ToSlice() {
			if l.SPDXExpression != "" {
				rp.Licenses = append(rp.Licenses, l.SPDXExpression)
			} else {
				rp.Licenses = append(rp.Licenses, l.Value)
			}
		}
		r.Packages = append(r.Packages, rp)
		r.Summary.ByType[rp.Type]++
		if rp.Snap != "" {
			perSnap[rp.Snap]++
		}
	}
	r.Summary.Packages = len(r.Packages)

	snapVulns := map[string]map[string]int{}
	seen := map[string]bool{}
	if v != nil {
		r.Summary.Vulnerabilities = v.Counts()
		if v.OtherOS > 0 {
			r.Notes = append(r.Notes, fmt.Sprintf("%d Go findings left out: their advisories affect only other operating systems (mostly Windows); vulnerabilities.json lists them as ignored, with the reason", v.OtherOS))
		}
		r.Summary.Findings = len(v.Findings)
		r.Summary.Fixable = v.Fixable()
		r.Summary.FixableBy = v.FixableBy()
		r.Summary.InactiveKernelFindings = v.InactiveKernelFindings()
		for _, f := range v.Findings {
			if f.Snap == "" {
				continue
			}
			if seen[f.Snap+"|"+f.ID] {
				continue
			}
			seen[f.Snap+"|"+f.ID] = true
			if snapVulns[f.Snap] == nil {
				snapVulns[f.Snap] = map[string]int{}
			}
			snapVulns[f.Snap][f.Severity]++
		}
	}
	for _, sn := range res.Snaps {
		r.Snaps = append(r.Snaps, SnapSummary{Snap: sn, Packages: perSnap[sn.Name], Vulnerabilities: snapVulns[sn.Name]})
	}
	sort.Slice(r.Snaps, func(i, j int) bool { return r.Snaps[i].Name < r.Snaps[j].Name })
	r.Summary.Snaps = len(r.Snaps)
	if l != nil {
		r.Summary.Licenses = len(l.Licenses) - l.Unrecognised
	}
	return r
}

// DetectProvenance recognises CI environments. Only build coordinates are
// recorded, never user identities or secrets.
func DetectProvenance() *Provenance {
	switch {
	case os.Getenv("GITHUB_ACTIONS") == "true":
		p := &Provenance{
			CI: "github-actions", Server: os.Getenv("GITHUB_SERVER_URL"), Repository: os.Getenv("GITHUB_REPOSITORY"),
			Ref: os.Getenv("GITHUB_REF"), Commit: os.Getenv("GITHUB_SHA"), Workflow: os.Getenv("GITHUB_WORKFLOW_REF"),
			RunID: os.Getenv("GITHUB_RUN_ID"), RunAttempt: os.Getenv("GITHUB_RUN_ATTEMPT"),
		}
		if p.Server != "" && p.Repository != "" && p.RunID != "" {
			p.RunURL = fmt.Sprintf("%s/%s/actions/runs/%s", p.Server, p.Repository, p.RunID)
		}
		return p
	case os.Getenv("GITLAB_CI") == "true":
		return &Provenance{
			CI: "gitlab-ci", Server: os.Getenv("CI_SERVER_URL"), Repository: os.Getenv("CI_PROJECT_PATH"),
			Ref: os.Getenv("CI_COMMIT_REF_NAME"), Commit: os.Getenv("CI_COMMIT_SHA"),
			RunID: os.Getenv("CI_PIPELINE_ID"), RunURL: os.Getenv("CI_PIPELINE_URL"),
		}
	case os.Getenv("LAUNCHPAD_BUILD_ARCH") != "":
		return &Provenance{CI: "launchpad"}
	case os.Getenv("CI") == "true":
		return &Provenance{CI: "unknown"}
	}
	return nil
}

// Write writes the bundle into dir: the requested SBOM formats, the full
// vulnerability match document if any, and report.json (written last,
// with digests of everything else).
func Write(dir string, r *Report, s *sbom.SBOM, formats []string, v *vuln.Result) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if len(formats) == 0 {
		formats = DefaultFormats
	}
	r.Files = nil
	for _, f := range formats {
		name, ok := Formats[f]
		if !ok {
			return fmt.Errorf("unknown format %q (choose from spdx, cyclonedx, syft)", f)
		}
		b, err := Encode(s, f)
		if err != nil {
			return fmt.Errorf("encoding %s: %w", f, err)
		}
		if err := r.writeFile(dir, name, f, b); err != nil {
			return err
		}
	}
	if v != nil {
		b, err := v.JSON()
		if err != nil {
			return err
		}
		if err := r.writeFile(dir, "vulnerabilities.json", "vulnerability-matches", b); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report.json"), b, 0o644)
}

func (r *Report) writeFile(dir, name, format string, b []byte) error {
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	r.Files = append(r.Files, File{Path: name, Format: format, SHA256: hex.EncodeToString(sum[:])})
	return nil
}

// Encode renders an SBOM in one of the supported formats.
func Encode(s *sbom.SBOM, f string) ([]byte, error) {
	var (
		enc sbom.FormatEncoder
		err error
	)
	switch f {
	case "spdx":
		cfg := spdxjson.DefaultEncoderConfig()
		cfg.Version = SPDXVersion
		enc, err = spdxjson.NewFormatEncoderWithConfig(cfg)
	case "cyclonedx":
		cfg := cyclonedxjson.DefaultEncoderConfig()
		cfg.Version = CycloneDXVersion
		enc, err = cyclonedxjson.NewFormatEncoderWithConfig(cfg)
	case "syft":
		enc = syftjson.NewFormatEncoder()
	default:
		return nil, fmt.Errorf("unknown format %q", f)
	}
	if err != nil {
		return nil, err
	}
	return format.Encode(*s, enc)
}

// Load reads a report.json written by Write.
func Load(path string) (*Report, error) {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		path = filepath.Join(path, "report.json")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(r.Schema, "ubuntu-sbom.report/") {
		return nil, fmt.Errorf("%s is not an ubuntu-sbom report", path)
	}
	return &r, nil
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// debSource returns a deb's source package: from dpkg metadata, or from
// the purl's upstream qualifier ("src" or "src@version").
func debSource(p pkg.Package) string {
	if m, ok := p.Metadata.(pkg.DpkgDBEntry); ok && m.Source != "" {
		return m.Source
	}
	if u, err := packageurl.FromString(p.PURL); err == nil {
		for _, q := range u.Qualifiers {
			if q.Key == pkg.PURLQualifierUpstream && q.Value != "" {
				name, _, _ := strings.Cut(q.Value, "@")
				return name
			}
		}
	}
	return p.Name // a source builds a binary of its own name unless told otherwise
}
