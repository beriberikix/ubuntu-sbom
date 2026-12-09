package scan

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/anchore/grype/grype/version"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// Inside a snap, staged debs are known from the snap's build manifest: the
// binary package name and version, with no source package and no file
// list. Ubuntu's libraries also carry an ELF packaging note naming the
// *source* package and the version they were built from, which syft reports
// as packages of their own. Unfolded, the same library appears twice, and
// neither entry is right for vulnerability matching: Ubuntu security data
// is organised by source package, which the manifest entry lacks.
//
// foldSourcePackages gives each staged deb its source package, from (in
// order of trust) its changelog in /usr/share/doc, the library files its
// ELF notes are in (Debian names library packages after the SONAME), a deb
// named after the source, or the only source built at that version. Each
// ELF entry it can attribute is folded into the debs it belongs to; ones it
// cannot attribute with confidence are left alone.
//
// When a library's note names a different version from the manifest, the
// library is what is installed: the deb's source version is set to the
// note's, so vulnerabilities are checked against what is actually shipped.
// Those cases are returned, for the report.

// VersionMismatch is a staged deb whose libraries were built from another
// revision of the same upstream version than the snap's manifest lists:
// the snap ships an older (or newer) build than it says. Binaries that are
// versioned separately from their source (libtdb1 2:1.4.14+samba… from
// samba 2:4.23.6…) are not mismatches.
type VersionMismatch struct {
	Deb, Source, Manifest, Built string
	Older                        bool // the shipped build is older than the manifest says
}

type foldDeb struct {
	p       pkg.Package
	source  string // source package, when known
	srcVer  string // source version, when it differs from the deb's
	changed bool
}

type elfNote struct {
	p      pkg.Package
	source string
	ver    string
	files  []string
}

func foldSourcePackages(s *sbom.SBOM, dir string) []VersionMismatch {
	var (
		debs  []*foldDeb
		notes []elfNote
	)
	for _, p := range s.Artifacts.Packages.Sorted(pkg.DebPkg) {
		if _, ok := p.Metadata.(pkg.ELFBinaryPackageNoteJSONPayload); ok {
			n := elfNote{p: p, source: p.Name, ver: p.Version}
			for _, l := range p.Locations.ToSlice() {
				n.files = append(n.files, l.RealPath)
			}
			notes = append(notes, n)
			continue
		}
		d := &foldDeb{p: p}
		d.source, d.srcVer = upstreamOf(p)
		debs = append(debs, d)
	}
	if len(debs) == 0 {
		return nil
	}

	// 1. Changelogs: the first line names the source and version.
	root, _ := os.OpenRoot(dir)
	if root != nil {
		defer root.Close()
		for _, d := range debs {
			if d.source != "" {
				continue
			}
			if src, ver := changelogSource(root, d.p.Name); src != "" && sameVersion(ver, d.p.Version) {
				d.source, d.changed = src, true
			}
		}
	}

	// Kernel packages: the name carries the flavour, and the flavour the
	// source (linux-modules-6.8.0-31-generic comes from linux). Kernel
	// snaps stage these without dpkg metadata, and modules carry no notes.
	for _, d := range debs {
		if d.source == "" {
			if src := kernelSource(d.p.Name, d.p.Version); src != "" {
				d.source, d.changed = src, true
			}
		}
	}

	// 2. ELF notes, grouped by source and version.
	type group struct {
		source, ver string
		files       []string
		pkgs        []elfNote
	}
	groups := map[[2]string]*group{}
	sourcesAt := map[string]map[string]bool{} // version -> sources noted at it
	for _, n := range notes {
		k := [2]string{n.source, n.ver}
		g := groups[k]
		if g == nil {
			g = &group{source: n.source, ver: n.ver}
			groups[k] = g
		}
		g.files = append(g.files, n.files...)
		g.pkgs = append(g.pkgs, n)
		v := stripEpoch(n.ver)
		if sourcesAt[v] == nil {
			sourcesAt[v] = map[string]bool{}
		}
		sourcesAt[v][n.source] = true
	}
	keys := make([][2]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][0]+keys[i][1] < keys[j][0]+keys[j][1] })

	var mismatches []VersionMismatch
	folded := map[artifact.ID]artifact.ID{} // ELF package -> the deb it was folded into
	for _, k := range keys {
		g := groups[k]
		// Evidence, strongest first. A deb already known to come from this
		// source; then debs at exactly this version that the library files
		// or the name point to, plus the other binaries at this version if
		// it is the only source noted at it. Name or library evidence at a
		// *different* version counts only when no deb at all has this
		// version: then the manifest is stale (the deb is newer or older
		// than the library actually shipped). Otherwise it is a different
		// package that happens to share the name, as with 26.04's
		// transitional "coreutils" next to gnu-coreutils.
		var matched, named []*foldDeb
		versionListed := false
		for _, d := range debs {
			if sameVersion(d.p.Version, g.ver) {
				versionListed = true
			}
			switch {
			case d.source == g.source:
				matched = append(matched, d)
			case d.source != "":
			case d.p.Name == g.source || ownsLibrary(d.p.Name, g.files):
				named = append(named, d)
			}
		}
		for _, d := range named {
			if sameVersion(d.p.Version, g.ver) {
				matched = append(matched, d)
			}
		}
		if len(sourcesAt[stripEpoch(g.ver)]) == 1 {
			for _, d := range debs {
				if d.source == "" && sameVersion(d.p.Version, g.ver) && !slices.Contains(matched, d) {
					matched = append(matched, d)
				}
			}
		}
		if len(matched) == 0 && !versionListed {
			matched = named
		}
		if len(matched) == 0 {
			continue // not attributable with confidence: leave the ELF entry
		}
		for _, d := range matched {
			if d.source == "" {
				d.source, d.changed = g.source, true
			}
			if !sameVersion(d.p.Version, g.ver) && d.srcVer == "" {
				d.srcVer, d.changed = g.ver, true
				if upstreamVersion(d.p.Version) == upstreamVersion(g.ver) {
					c, err := version.New(g.ver, version.DebFormat).Compare(version.New(d.p.Version, version.DebFormat))
					mismatches = append(mismatches, VersionMismatch{Deb: d.p.Name, Source: g.source, Manifest: d.p.Version, Built: g.ver, Older: err == nil && c < 0})
				}
			}
		}
		into := matched[0]
		for _, d := range matched {
			if ownsLibrary(d.p.Name, g.files) {
				into = d
				break
			}
		}
		for _, n := range g.pkgs {
			for _, l := range n.p.Locations.ToSlice() {
				l = l.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation)
				into.p.Locations.Add(l)
			}
			into.changed = true
			folded[n.p.ID()] = into.p.ID()
		}
	}

	c := s.Artifacts.Packages
	for _, d := range debs {
		if !d.changed {
			continue
		}
		id := d.p.ID()
		d.p.PURL = withUpstream(d.p.PURL, d.source, d.srcVer)
		c.Delete(id)
		d.p.OverrideID(id) // identity is unchanged; relationships stay valid
		c.Add(d.p)
	}
	if len(folded) > 0 {
		for id := range folded {
			c.Delete(id)
		}
		s.Relationships = remapRelationships(s.Relationships, folded, c)
	}
	return mismatches
}

// mismatchNote describes, for the report, libraries a snap ships that
// were built from another revision than its manifest lists.
func mismatchNote(snap string, ms []VersionMismatch) string {
	if len(ms) == 0 {
		return ""
	}
	bySource := map[string]VersionMismatch{}
	for _, m := range ms {
		bySource[m.Source] = m
	}
	srcs := make([]string, 0, len(bySource))
	older := 0
	for s, m := range bySource {
		srcs = append(srcs, s)
		if m.Older {
			older++
		}
	}
	sort.Strings(srcs)
	var ex []string
	for i, s := range srcs {
		if i == 4 {
			ex = append(ex, fmt.Sprintf("and %d more", len(srcs)-4))
			break
		}
		m := bySource[s]
		ex = append(ex, fmt.Sprintf("%s built from %s, manifest lists %s", s, m.Built, m.Manifest))
	}
	what := fmt.Sprintf("%d of its source packages ship a different build than its manifest lists", len(srcs))
	if older == len(srcs) {
		what = fmt.Sprintf("%d of its source packages ship an older build than its manifest lists", len(srcs))
	}
	return fmt.Sprintf("snap %s: %s (%s); vulnerabilities are checked against the builds actually shipped", snap, what, strings.Join(ex, "; "))
}

var kernelPackage = regexp.MustCompile(`^linux-(?:image|modules|modules-extra|modules-ipu6|headers|tools|buildinfo|cloud-tools)(?:-uc|-unsigned)?-(\d+\.\d+)\.\d+-\d+-([a-z0-9][a-z0-9-]*)$`)

// kernelSource returns the Ubuntu kernel source package a versioned kernel
// binary package was built from, or "" if the name is not one. The version
// must be the kernel's own (6.8.0-31.31), which keeps meta packages
// (linux-image-uc-generic) and unrelated names out.
func kernelSource(name, version string) string {
	m := kernelPackage.FindStringSubmatch(name)
	if m == nil || !strings.HasPrefix(version, m[1]+".") {
		return ""
	}
	flavour := strings.TrimSuffix(m[2], "-64k")
	switch flavour {
	case "generic", "lowlatency", "generic-lpae":
		return "linux"
	case "oem":
		return "linux-oem-" + m[1] // linux-oem-6.8
	}
	return "linux-" + flavour // raspi, aws, azure, gcp, nvidia, intel-iotg...
}

// upstreamOf returns the source package and (if different from the
// package's) source version a deb is already known to come from.
func upstreamOf(p pkg.Package) (string, string) {
	if m, ok := p.Metadata.(pkg.DpkgDBEntry); ok && m.Source != "" {
		return m.Source, m.SourceVersion
	}
	if u, err := packageurl.FromString(p.PURL); err == nil {
		for _, q := range u.Qualifiers {
			if q.Key == pkg.PURLQualifierUpstream && q.Value != "" {
				name, ver, _ := strings.Cut(q.Value, "@")
				return name, ver
			}
		}
	}
	return "", ""
}

// withUpstream sets the purl's upstream qualifier the way syft writes it
// for dpkg packages: "source" or "source@version".
func withUpstream(purl, source, version string) string {
	u, err := packageurl.FromString(purl)
	if err != nil || source == "" {
		return purl
	}
	v := source
	if version != "" {
		v += "@" + version
	}
	q := u.Qualifiers[:0:0]
	for _, x := range u.Qualifiers {
		if x.Key != pkg.PURLQualifierUpstream {
			q = append(q, x)
		}
	}
	if source != u.Name || version != "" {
		q = append(q, packageurl.Qualifier{Key: pkg.PURLQualifierUpstream, Value: v})
	}
	sort.Slice(q, func(i, j int) bool { return q[i].Key < q[j].Key })
	u.Qualifiers = q
	return u.ToString()
}

func changelogSource(root *os.Root, name string) (string, string) {
	f, err := root.Open(path.Join("usr/share/doc", name, "changelog.Debian.gz"))
	if err != nil {
		return "", ""
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", ""
	}
	defer gz.Close()
	line, _ := bufio.NewReader(io.LimitReader(gz, 4096)).ReadString('\n')
	m := changelogHead.FindStringSubmatch(line)
	if m == nil {
		return "", ""
	}
	return m[1], m[2]
}

// ownsLibrary reports whether a binary package of this name would, by
// Debian's library packaging policy, ship one of these files: libfoo.so.2
// is in libfoo2, libfoo-1.0.so.0 in libfoo-1.0-0, with the t64 (64-bit
// time) and similar transition suffixes.
func ownsLibrary(deb string, files []string) bool {
	for _, f := range files {
		base := path.Base(f)
		i := strings.Index(base, ".so.")
		if i <= 0 {
			continue
		}
		stem := strings.ReplaceAll(strings.ToLower(base[:i]), "_", "-")
		major, _, _ := strings.Cut(base[i+4:], ".")
		if major == "" {
			continue
		}
		want := stem + major
		if c := stem[len(stem)-1]; c >= '0' && c <= '9' {
			want = stem + "-" + major
		}
		if rest, ok := strings.CutPrefix(deb, want); ok && slices.Contains([]string{"", "t64", "b", "v5", "c2", "a"}, rest) {
			return true
		}
	}
	return false
}

// upstreamVersion is a Debian version without epoch and Debian revision.
func upstreamVersion(v string) string {
	v = stripEpoch(v)
	if i := strings.LastIndex(v, "-"); i > 0 {
		return v[:i]
	}
	return v
}

func stripEpoch(v string) string {
	if i := strings.Index(v, ":"); i >= 0 {
		return v[i+1:]
	}
	return v
}

func sameVersion(a, b string) bool { return stripEpoch(a) == stripEpoch(b) }

// remapRelationships points relationships at folded packages to the
// package they were folded into, dropping self-references and duplicates.
func remapRelationships(rels []artifact.Relationship, folded map[artifact.ID]artifact.ID, c *pkg.Collection) []artifact.Relationship {
	seen := map[string]bool{}
	out := rels[:0]
	for _, r := range rels {
		from, to := r.From, r.To
		if id, ok := folded[from.ID()]; ok {
			p := c.Package(id)
			if p == nil {
				continue
			}
			from = *p
		}
		if id, ok := folded[to.ID()]; ok {
			p := c.Package(id)
			if p == nil {
				continue
			}
			to = *p
		}
		if from.ID() == to.ID() {
			continue
		}
		k := fmt.Sprintf("%s|%s|%s", from.ID(), to.ID(), r.Type)
		if seen[k] {
			continue
		}
		seen[k] = true
		r.From, r.To = from, to
		out = append(out, r)
	}
	return out
}
