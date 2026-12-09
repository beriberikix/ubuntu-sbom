package scan

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
	"github.com/anchore/syft/syft/sbom"
	"github.com/klauspost/compress/zstd"
)

const (
	chiselCatalogerName = "ubuntu-sbom-chisel-manifest-cataloger"
	debDocCatalogerName = "ubuntu-sbom-deb-doc-heuristic-cataloger"
)

// NewChiselCataloger reads the manifest that chisel writes into chiselled
// rootfs (rocks built from slices), which have no dpkg database.
func NewChiselCataloger() pkg.Cataloger {
	return generic.NewCataloger(chiselCatalogerName).
		WithParserByGlobs(parseChiselManifest, "**/var/lib/chisel/manifest.wall")
}

// chiselEntry is one line of chisel's jsonwall manifest.
type chiselEntry struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
}

func parseChiselManifest(_ context.Context, _ file.Resolver, env *generic.Environment, r file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	zr, err := zstd.NewReader(r)
	if err != nil {
		return nil, nil, err
	}
	defer zr.Close()
	release := ""
	if env != nil && env.LinuxRelease != nil && env.LinuxRelease.ID == "ubuntu" {
		release = env.LinuxRelease.VersionID
	}
	var out []pkg.Package
	s := bufio.NewScanner(zr)
	s.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for s.Scan() {
		var e chiselEntry
		if json.Unmarshal(s.Bytes(), &e) != nil || e.Kind != "package" || e.Name == "" {
			continue
		}
		out = append(out, newDeb(e.Name, e.Version, e.Arch, "", release, chiselCatalogerName, r.Location))
	}
	return out, nil, s.Err()
}

// NewDebDocCataloger infers debs that were staged into an artifact (for
// example a snap's stage-packages) from /usr/share/doc/<pkg>/changelog.Debian.gz
// when no package database or build manifest describes them. Results are
// dropped wherever a more authoritative cataloger found the same package.
func NewDebDocCataloger() pkg.Cataloger {
	return generic.NewCataloger(debDocCatalogerName).
		WithParserByGlobs(parseDebChangelog, "**/usr/share/doc/*/changelog.Debian.gz")
}

// "openssl (3.0.2-0ubuntu1.15) jammy-security; urgency=medium"
var changelogHead = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]+) \(([^)]+)\) ([a-z]+)`)

func parseDebChangelog(_ context.Context, _ file.Resolver, _ *generic.Environment, r file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, nil, nil // not fatal: unreadable docs are just skipped
	}
	defer gz.Close()
	line, err := bufio.NewReader(io.LimitReader(gz, 4096)).ReadString('\n')
	if err != nil && line == "" {
		return nil, nil, nil
	}
	m := changelogHead.FindStringSubmatch(line)
	if m == nil {
		return nil, nil, nil
	}
	binary := path.Base(path.Dir(r.RealPath))
	return []pkg.Package{newDeb(binary, m[2], "", m[1], "", debDocCatalogerName, r.Location)}, nil, nil
}

func newDeb(name, version, arch, source, release, foundBy string, loc file.Location) pkg.Package {
	p := pkg.Package{
		Name:      name,
		Version:   version,
		Type:      pkg.DebPkg,
		FoundBy:   foundBy,
		Locations: file.NewLocationSet(loc),
		PURL:      debPURL(name, version, arch, source, release),
		Metadata:  pkg.DpkgDBEntry{Package: name, Version: version, Architecture: arch, Source: source},
	}
	p.SetID()
	return p
}

func debPURL(name, version, arch, source, release string) string {
	var q packageurl.Qualifiers
	if arch != "" {
		q = append(q, packageurl.Qualifier{Key: "arch", Value: arch})
	}
	if release != "" {
		q = append(q, packageurl.Qualifier{Key: "distro", Value: "ubuntu-" + release})
	}
	if source != "" && source != name {
		q = append(q, packageurl.Qualifier{Key: "upstream", Value: source})
	}
	sort.Slice(q, func(i, j int) bool { return q[i].Key < q[j].Key })
	return packageurl.NewPackageURL(packageurl.TypeDebian, "ubuntu", name, version, q, "").ToString()
}

// dropShadowedHeuristics removes changelog-inferred debs where an
// authoritative source (dpkg database, snap build manifest, chisel manifest)
// already reported a deb of the same name.
func dropShadowedHeuristics(s *sbom.SBOM) {
	known := map[string]bool{}
	installed := map[string]bool{} // name@version in the dpkg database
	var heuristic []pkg.Package
	for _, p := range s.Artifacts.Packages.Sorted(pkg.DebPkg) {
		if p.FoundBy == debDocCatalogerName {
			heuristic = append(heuristic, p)
		} else {
			known[p.Name] = true
		}
		if p.FoundBy == "dpkg-db-cataloger" {
			installed[p.Name+"@"+p.Version] = true
		}
	}
	// syft's snap cataloger also reads kernel changelogs under /usr/lib and
	// /boot, which on a deb-based system repeats the installed kernel debs.
	for _, p := range s.Artifacts.Packages.Sorted(pkg.DebPkg) {
		if p.FoundBy == "snap-cataloger" && installed[p.Name+"@"+p.Version] {
			heuristic = append(heuristic, p)
		}
	}
	for _, p := range heuristic {
		if known[p.Name] || p.FoundBy == "snap-cataloger" {
			s.Artifacts.Packages.Delete(p.ID())
		}
	}
	if len(heuristic) > 0 {
		kept := s.Relationships[:0]
		for _, r := range s.Relationships {
			if !refersToMissing(s, r) {
				kept = append(kept, r)
			}
		}
		s.Relationships = kept
	}
}

func refersToMissing(s *sbom.SBOM, r artifact.Relationship) bool {
	for _, end := range []artifact.Identifiable{r.From, r.To} {
		if p, ok := end.(pkg.Package); ok && s.Artifacts.Packages.Package(p.ID()) == nil {
			return true
		}
	}
	return false
}

// fixDebPURLs gives every deb a purl that names its Ubuntu release. The
// engine omits purls when the distro is not Debian-like, which is the case
// for Ubuntu Core's os-release.
func fixDebPURLs(res *Result) {
	for _, p := range res.SBOM.Artifacts.Packages.Sorted(pkg.DebPkg) {
		release := res.Release[p.ID()]
		var updated string
		if p.PURL == "" {
			m, _ := p.Metadata.(pkg.DpkgDBEntry)
			if !strings.Contains(p.FoundBy, "dpkg") && m.Package == "" && p.Metadata != nil {
				continue // e.g. a snap entry, which carries a generic purl
			}
			updated = debPURL(p.Name, p.Version, m.Architecture, m.Source, release)
		} else if strings.HasPrefix(p.PURL, "pkg:deb/") {
			updated = withDistro(p.PURL, release)
		}
		if updated == "" || updated == p.PURL {
			continue
		}
		// The purl is not part of the package's identity, so it can be
		// changed in place without disturbing relationships.
		old := p.ID()
		s := res.SBOM.Artifacts.Packages
		s.Delete(old)
		p.PURL = updated
		p.OverrideID(old)
		s.Add(p)
	}
}
