// Package scan produces an SBOM for a prepared target, applying
// Ubuntu-specific knowledge: which catalogers are relevant, which parts of a
// running system are noise, how installed snaps relate to their contents,
// and which Ubuntu release each package was built for.
package scan

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directorysource"

	"github.com/beriberikix/ubuntu-sbom/internal/licenses"
	"github.com/beriberikix/ubuntu-sbom/internal/platform"
	"github.com/beriberikix/ubuntu-sbom/internal/target"
	"github.com/beriberikix/ubuntu-sbom/internal/version"
)

// SnapPkgType is the package type used for snaps themselves.
const SnapPkgType pkg.Type = "snap"

// Options are the few knobs a scan exposes.
type Options struct {
	Host        *platform.Host // required for system scans
	IncludeHome bool           // scan /home and /root on systems (off: privacy and speed)
	SkipSnaps   bool           // do not descend into installed snaps
	Exclude     []string       // extra exclusions, as host-absolute globs
	// Release is the Ubuntu release an artifact targets, when given
	// (--release). It applies to artifacts only; a system knows its own.
	Release string
	// BuildRelease is the Ubuntu release of the CI machine running the
	// scan: the last resort for a deb whose version names no release.
	BuildRelease string
}

// Result is an SBOM plus what ubuntu-sbom learned while making it.
type Result struct {
	SBOM    *sbom.SBOM
	Subject target.Subject
	Host    *platform.Host
	// Release maps each package to the Ubuntu release (YY.MM) its archive
	// came from, which is what vulnerability matching needs. Debs inside a
	// snap come from the snap's base, not from the host.
	Release map[artifact.ID]string
	// Snaps maps each snap package to the snap it represents.
	Snaps map[artifact.ID]platform.Snap
	Notes []string
}

// DefaultRelease is the release used for packages without a specific one.
func (r *Result) DefaultRelease() string {
	if r.Host != nil && r.Host.UbuntuRelease != "" {
		return r.Host.UbuntuRelease
	}
	if r.Subject.Base != "" {
		return platform.BaseRelease(r.Subject.Base)
	}
	if d := r.SBOM.Artifacts.LinuxDistribution; d != nil && d.ID == "ubuntu" {
		return d.VersionID
	}
	return ""
}

// Run scans a target.
func Run(ctx context.Context, t *target.Target, opts Options) (*Result, error) {
	var (
		res *Result
		err error
	)
	switch t.Subject.Kind {
	case target.System:
		res, err = runSystem(ctx, t, opts)
	case target.SnapKind:
		res, err = runSnapArtifact(ctx, t)
	case target.Deb:
		res, err = runDeb(ctx, t, opts)
	case target.Rock, target.Image:
		res, err = runSource(ctx, t)
	default:
		res, err = runDirectory(ctx, t, t.Path, artifactConfig(true))
	}
	if err != nil {
		return nil, err
	}
	if t.Subject.Kind != target.System && t.Subject.Kind != target.Deb && opts.Release != "" && res.DefaultRelease() == "" {
		res.setRelease(opts.Release, "option")
	}
	if res.Subject.Release == "" && t.Subject.Kind != target.System {
		if r := res.DefaultRelease(); r != "" {
			res.Subject.Release = r
			res.Subject.ReleaseFrom = map[bool]string{true: "base", false: "contents"}[res.Subject.Base != ""]
		}
	}
	fixDebPURLs(res)
	licenses.NormalizeSBOM(res.SBOM)
	return res, nil
}

// runDeb scans an unpacked .deb (see target.prepareDeb): the package itself
// from the dpkg database written for it, and anything bundled inside.
func runDeb(ctx context.Context, t *target.Target, opts Options) (*Result, error) {
	s, err := scanDir(ctx, t.Path, noise, source.Alias{Name: t.Subject.Name, Version: t.Subject.Version}, artifactConfig(false))
	if err != nil {
		return nil, err
	}
	res := &Result{SBOM: s, Subject: t.Subject, Release: map[artifact.ID]string{}, Snaps: map[artifact.ID]platform.Snap{}}
	switch rel := platform.ReleaseFromVersion(t.Subject.Version); {
	case opts.Release != "":
		res.setRelease(opts.Release, "option")
	case rel != "":
		res.setRelease(rel, "version")
	case opts.BuildRelease != "":
		res.setRelease(opts.BuildRelease, "build-environment")
		res.Notes = append(res.Notes, fmt.Sprintf("assumed the package targets Ubuntu %s, the release of the build machine; pass --release if it does not", opts.BuildRelease))
	default:
		res.fillReleases()
		res.Notes = append(res.Notes, "could not tell which Ubuntu release this package is for, so Ubuntu security data was not used; pass --release (e.g. --release 24.04)")
	}
	return res, nil
}

// setRelease records the Ubuntu release an artifact targets and attributes
// its packages to it.
func (r *Result) setRelease(release, from string) {
	r.Subject.Release, r.Subject.ReleaseFrom = release, from
	if d := r.SBOM.Artifacts.LinuxDistribution; d == nil || d.ID != "ubuntu" {
		r.SBOM.Artifacts.LinuxDistribution = &linux.Release{ID: "ubuntu", VersionID: release, Name: "Ubuntu", PrettyName: "Ubuntu " + release}
	}
	r.fillReleases()
}

// ---- configuration --------------------------------------------------------

// Catalogers for ecosystems that never occur on Ubuntu, or that only cost
// time here.
var irrelevant = []string{
	"alpm", "apk", "portage", "rpm", "homebrew", "apple", "wordpress",
	"pe", "bitnami", "github-actions", "swipl",
}

func baseConfig(sel cataloging.SelectionRequest, heuristics bool) *syft.CreateSBOMConfig {
	cfg := syft.DefaultCreateSBOMConfig().
		WithTool(version.Name, version.Version).
		WithParallelism(max(2, runtime.NumCPU())).
		WithCatalogerSelection(sel.WithRemovals(irrelevant...)).
		// Package-to-file edges number in the hundreds of thousands on a
		// desktop and point at files the SBOM does not list. Overlap
		// detection (which drops binaries already owned by a deb) stays on.
		WithRelationshipsConfig(cataloging.DefaultRelationshipsConfig().WithPackageFileOwnership(false)).
		WithoutFiles()
	// Record the functions compiled into Go binaries, so a Go advisory is
	// matched only where the vulnerable function is present (grype's
	// symbol-scoped matching, as govulncheck does for binaries). They are
	// dropped again before the SBOM is written: see StripSymbols.
	pc := pkgcataloging.DefaultConfig()
	pc.Golang = pc.Golang.WithCaptureSymbols(cataloging.SymbolScopeAll)
	cfg = cfg.WithPackagesConfig(pc)
	refs := []pkgcataloging.CatalogerReference{pkgcataloging.NewAlwaysEnabledCatalogerReference(NewChiselCataloger())}
	if heuristics {
		refs = append(refs, pkgcataloging.NewAlwaysEnabledCatalogerReference(NewDebDocCataloger()))
	}
	return cfg.WithCatalogers(refs...)
}

// StripSymbols removes the Go symbol lists captured for matching: thousands
// of names per binary, which do not belong in an SBOM.
func StripSymbols(s *sbom.SBOM) {
	for _, p := range s.Artifacts.Packages.Sorted(pkg.GoModulePkg) {
		m, ok := p.Metadata.(pkg.GolangBinaryBuildinfoEntry)
		if !ok || m.Symbols == nil {
			continue
		}
		m.Symbols = nil
		id := p.ID()
		p.Metadata = m
		s.Artifacts.Packages.Delete(id)
		p.OverrideID(id)
		s.Artifacts.Packages.Add(p)
	}
}

// systemConfig looks for installed software only: lockfiles and manifests in
// checked-out source trees on a machine are not what it runs.
func systemConfig() *syft.CreateSBOMConfig {
	return baseConfig(cataloging.NewSelectionRequest().WithDefaults(pkgcataloging.InstalledTag), false)
}

// installedSnapConfig is for snaps already installed on a system: like the
// system scan it looks for installed software, and it also infers staged
// debs, which snaps record nowhere else unless built with a manifest.
func installedSnapConfig() *syft.CreateSBOMConfig {
	return baseConfig(cataloging.NewSelectionRequest().WithDefaults(pkgcataloging.InstalledTag), true)
}

// artifactConfig uses the engine's defaults for the source type (which
// include declared dependencies) and, for snaps and charms that carry no
// dpkg database, infers staged debs from their shipped documentation.
func artifactConfig(heuristics bool) *syft.CreateSBOMConfig {
	return baseConfig(cataloging.NewSelectionRequest(), heuristics)
}

// noise is content that never identifies software on its own: headers,
// kernel sources and modules, translations, artwork. On a system, the debs
// that ship them are already known from the package database, and skipping
// them removes a large share of the files to walk.
var noise = []string{
	"./usr/include/**", "./usr/src/**", "./usr/lib/modules/**", "./lib/modules/**",
	"./usr/share/locale/**", "./usr/share/icons/**", "./usr/share/fonts/**", "./usr/share/man/**",
	"./usr/share/help/**", "./usr/share/backgrounds/**", "./usr/share/themes/**", "./usr/share/sounds/**",
	"./usr/share/X11/locale/**", "./usr/share/i18n/**", "./usr/share/zoneinfo/**", "./usr/share/mime/**",
	"./usr/lib/firmware/**", "./lib/firmware/**",
}

// systemExcludes lists what is not part of the installed system image:
// virtual filesystems, caches, user data, and nested container runtimes
// (which are systems of their own and should be scanned as such).
func systemExcludes(h *platform.Host, opts Options) []string {
	ex := []string{
		"./proc/**", "./sys/**", "./dev/**", "./run/**", "./tmp/**", "./var/tmp/**",
		"./var/cache/**", "./var/log/**", "./var/crash/**", "./lost+found/**", "./swap.img",
		"./media/**", "./mnt/**",
		"./snap/**", "./var/snap/**", "./var/lib/snapd/**",
		"./var/lib/docker/**", "./var/lib/containerd/**", "./var/lib/containers/**",
		"./var/lib/lxd/**", "./var/lib/lxc/**", "./var/lib/libvirt/images/**",
		"./var/lib/apt/lists/**", "./var/lib/flatpak/repo/**",
	}
	ex = append(ex, noise...)
	if !opts.IncludeHome {
		ex = append(ex, "./home/**", "./root/**")
	}
	if h != nil && h.Variant == platform.Core {
		// /writable holds the data that is bind-mounted elsewhere.
		ex = append(ex, "./writable/**")
	}
	for _, e := range opts.Exclude {
		ex = append(ex, "./"+strings.TrimLeft(e, "./"))
	}
	return ex
}

// ---- system ---------------------------------------------------------------

func runSystem(ctx context.Context, t *target.Target, opts Options) (*Result, error) {
	h := opts.Host
	if t.Path != "" { // a mounted root rather than this machine
		h = platform.Detect(platform.Options{Root: t.Path})
	}
	if h == nil {
		return nil, fmt.Errorf("system scan needs host information")
	}
	t.Subject.Name = h.Hostname
	t.Subject.Version = h.OS.PrettyName
	t.Subject.Architectures = []string{h.Arch}

	res := &Result{Subject: t.Subject, Host: h, Release: map[artifact.ID]string{}, Snaps: map[artifact.ID]platform.Snap{}}
	slog.Info("scanning root filesystem", "root", h.Root, "variant", h.Variant)
	s, err := scanDir(ctx, h.Root, systemExcludes(h, opts), source.Alias{Name: h.Hostname, Version: h.UbuntuRelease}, systemConfig())
	if err != nil {
		return nil, err
	}
	res.SBOM = s
	normaliseDistro(s, h)
	if h.Variant == platform.Core {
		// The root is the boot base snap: fold its ELF packaging notes into
		// its debs as for any other snap (on classic systems dpkg's file
		// lists already do this).
		mergeDuplicateDebs(s)
		if n := mismatchNote("core"+strings.TrimSuffix(h.OS.VersionID, ".04"), foldSourcePackages(s, h.Root)); n != "" {
			res.Notes = append(res.Notes, n)
		}
	}

	// On Ubuntu Core the root filesystem *is* the boot base snap, so its
	// packages are attributed to that snap rather than scanned twice.
	bootBase := ""
	if h.Variant == platform.Core {
		bootBase = "core" + strings.TrimSuffix(h.OS.VersionID, ".04")
		if h.OS.VersionID == "16" {
			bootBase = "core"
		}
		if h.Model != nil && h.Model.Base != "" {
			bootBase = h.Model.Base
		}
	}
	rootPkgs := s.Artifacts.Packages.Sorted()
	for _, p := range rootPkgs {
		res.Release[p.ID()] = h.UbuntuRelease
	}

	if opts.SkipSnaps || len(h.Snaps) == 0 {
		return res, nil
	}
	type sub struct {
		snap       platform.Snap
		sbom       *sbom.SBOM
		mismatches []VersionMismatch
		err        error
	}
	results := make([]sub, len(h.Snaps))
	sem := make(chan struct{}, 2) // each scan is already parallel internally
	var wg sync.WaitGroup
	for i, sn := range h.Snaps {
		results[i].snap = sn
		if sn.Name == bootBase {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			slog.Info("scanning snap", "snap", sn.Name, "revision", sn.Revision)
			results[i].sbom, results[i].err = scanDir(ctx, sn.Dir, noise, source.Alias{Name: sn.Name, Version: sn.Version}, installedSnapConfig())
			if results[i].err == nil {
				mergeDuplicateDebs(results[i].sbom)
				if sn.Type == "kernel" {
					addKernelPackage(results[i].sbom, sn.Dir, sn.Version)
				}
				results[i].mismatches = foldSourcePackages(results[i].sbom, sn.Dir)
			}
		}()
	}
	wg.Wait()

	for _, r := range results {
		if n := mismatchNote(r.snap.Name, r.mismatches); n != "" {
			res.Notes = append(res.Notes, n)
		}
		snapPkg := newSnapPackage(r.snap)
		res.add(snapPkg, platform.SnapRelease(r.snap))
		res.Snaps[snapPkg.ID()] = r.snap
		switch {
		case r.snap.Name == bootBase:
			for _, p := range rootPkgs {
				s.Relationships = append(s.Relationships, contains(snapPkg, p))
			}
		case r.err != nil:
			res.Notes = append(res.Notes, fmt.Sprintf("snap %s: %v", r.snap.Name, r.err))
		default:
			res.adopt(snapPkg, r.sbom, "/snap/"+r.snap.Name+"/"+r.snap.Revision, platform.SnapRelease(r.snap))
		}
	}
	return res, nil
}

// normaliseDistro presents Ubuntu Core as the Ubuntu release it is built
// from, so that matching and downstream tools treat its debs as Ubuntu's.
func normaliseDistro(s *sbom.SBOM, h *platform.Host) {
	d := s.Artifacts.LinuxDistribution
	if d == nil || d.ID != "ubuntu-core" || h.UbuntuRelease == "" {
		return
	}
	cp := *d
	cp.ID, cp.IDLike, cp.VersionID = "ubuntu", []string{"ubuntu-core"}, h.UbuntuRelease
	s.Artifacts.LinuxDistribution = &cp
}

// ---- artifacts ------------------------------------------------------------

func runSnapArtifact(ctx context.Context, t *target.Target) (*Result, error) {
	s, err := scanDir(ctx, t.Path, append([]string{"./meta/gui/**"}, noise...), source.Alias{Name: t.Subject.Name, Version: t.Subject.Version}, artifactConfig(true))
	if err != nil {
		return nil, err
	}
	y, _ := platform.ReadSnapYAML(t.Path)
	mergeDuplicateDebs(s)
	if y.Type == "kernel" {
		addKernelPackage(s, t.Path, y.Version)
	}
	mismatches := foldSourcePackages(s, t.Path)
	res := &Result{SBOM: emptyLike(s), Subject: t.Subject, Release: map[artifact.ID]string{}, Snaps: map[artifact.ID]platform.Snap{}}
	if n := mismatchNote(t.Subject.Name, mismatches); n != "" {
		res.Notes = append(res.Notes, n)
	}
	sn := platform.Snap{Name: y.Name, Version: y.Version, Revision: t.Subject.Revision, SnapID: t.Subject.SnapID, Type: y.Type, Base: y.Base, Grade: y.Grade, Confinement: y.Confinement, License: y.License, Summary: y.Summary, Archs: y.Architectures}
	sn.Dir = t.Path
	rel := platform.SnapRelease(sn)
	snapPkg := newSnapPackage(sn)
	res.add(snapPkg, rel)
	res.Snaps[snapPkg.ID()] = sn
	res.adopt(snapPkg, s, "", rel)
	if res.SBOM.Artifacts.LinuxDistribution == nil && rel != "" {
		// The snap's debs come from its base; say so for consumers.
		res.SBOM.Artifacts.LinuxDistribution = &linux.Release{ID: "ubuntu", VersionID: rel, Name: "Ubuntu", PrettyName: "Ubuntu " + rel + snapBaseLabel(sn)}
	}
	return res, nil
}

func runSource(ctx context.Context, t *target.Target) (*Result, error) {
	src, err := syft.GetSource(ctx, t.SourceInput, syft.DefaultGetSourceConfig())
	if err != nil {
		return nil, err
	}
	defer src.Close()
	s, err := syft.CreateSBOM(ctx, src, artifactConfig(false))
	if err != nil {
		return nil, err
	}
	res := &Result{SBOM: s, Subject: t.Subject, Release: map[artifact.ID]string{}, Snaps: map[artifact.ID]platform.Snap{}}
	if m, ok := src.Describe().Metadata.(source.ImageMetadata); ok {
		if m.ManifestDigest != "" {
			if res.Subject.Digests == nil {
				res.Subject.Digests = map[string]string{}
			}
			alg, hex, _ := strings.Cut(m.ManifestDigest, ":")
			res.Subject.Digests["oci-manifest-"+alg] = hex
		}
		if len(res.Subject.Architectures) == 0 && m.Architecture != "" {
			res.Subject.Architectures = []string{m.Architecture}
		}
	}
	res.fillReleases()
	return res, nil
}

func runDirectory(ctx context.Context, t *target.Target, dir string, cfg *syft.CreateSBOMConfig) (*Result, error) {
	s, err := scanDir(ctx, dir, []string{"./.git/**"}, source.Alias{Name: t.Subject.Name, Version: t.Subject.Version}, cfg)
	if err != nil {
		return nil, err
	}
	res := &Result{SBOM: s, Subject: t.Subject, Release: map[artifact.ID]string{}, Snaps: map[artifact.ID]platform.Snap{}}
	res.fillReleases()
	return res, nil
}

// ---- helpers --------------------------------------------------------------

func scanDir(ctx context.Context, dir string, exclude []string, alias source.Alias, cfg *syft.CreateSBOMConfig) (*sbom.SBOM, error) {
	src, err := directorysource.New(directorysource.Config{
		Path:    dir,
		Base:    dir, // resolve absolute symlinks inside the tree, as if chrooted
		Exclude: source.ExcludeConfig{Paths: exclude},
		Alias:   alias,
	})
	if err != nil {
		return nil, err
	}
	defer src.Close()
	s, err := syft.CreateSBOM(ctx, src, cfg)
	if err != nil {
		return nil, err
	}
	dropShadowedHeuristics(s)
	return s, nil
}

func (r *Result) fillReleases() {
	rel := r.DefaultRelease()
	for _, p := range r.SBOM.Artifacts.Packages.Sorted() {
		r.Release[p.ID()] = rel
	}
}

func (r *Result) add(p pkg.Package, release string) {
	r.SBOM.Artifacts.Packages.Add(p)
	r.Release[p.ID()] = release
}

// adopt moves the packages of a sub-scan into the result, attributing them
// to parent. prefix relocates paths so identical files in different snaps
// remain distinct packages.
func (r *Result) adopt(parent pkg.Package, sub *sbom.SBOM, prefix, release string) {
	remap := map[artifact.ID]pkg.Package{}
	for _, p := range sub.Artifacts.Packages.Sorted() {
		old := p.ID()
		if prefix != "" {
			p.Locations = relocate(p.Locations, prefix)
		}
		if p.Type == pkg.DebPkg {
			p.PURL = withDistro(p.PURL, release)
		}
		p.SetID()
		remap[old] = p
		r.add(p, release)
		r.SBOM.Relationships = append(r.SBOM.Relationships, contains(parent, p))
	}
	for _, rel := range sub.Relationships {
		from, okF := rel.From.(pkg.Package)
		to, okT := rel.To.(pkg.Package)
		if !okF || !okT {
			continue
		}
		nf, okF := remap[from.ID()]
		nt, okT := remap[to.ID()]
		if okF && okT {
			r.SBOM.Relationships = append(r.SBOM.Relationships, artifact.Relationship{From: nf, To: nt, Type: rel.Type, Data: rel.Data})
		}
	}
}

func relocate(set file.LocationSet, prefix string) file.LocationSet {
	locs := set.ToSlice()
	for i := range locs {
		locs[i].RealPath = path.Join(prefix, locs[i].RealPath)
		if locs[i].AccessPath != "" {
			locs[i].AccessPath = path.Join(prefix, locs[i].AccessPath)
		}
	}
	return file.NewLocationSet(locs...)
}

// withDistro records the Ubuntu release on a deb purl (distro=ubuntu-22.04)
// so that the information survives in SPDX and CycloneDX output.
// withDistro adds the Ubuntu release to a deb purl, and the "ubuntu"
// namespace when it is missing (syft leaves it out when it does not know
// the distribution, as for a lone .deb).
func withDistro(purl, release string) string {
	if purl == "" || release == "" {
		return purl
	}
	p, err := packageurl.FromString(purl)
	if err != nil {
		return purl
	}
	if p.Type == packageurl.TypeDebian && p.Namespace == "" {
		p.Namespace = "ubuntu"
	}
	for i, q := range p.Qualifiers {
		if q.Key != "distro" {
			continue
		}
		if strings.Contains(q.Value, "-") {
			return p.ToString() // already names a release
		}
		// "distro=ubuntu" (from the packaging note in ELF files) names no
		// release; replace it.
		p.Qualifiers = append(p.Qualifiers[:i], p.Qualifiers[i+1:]...)
		break
	}
	p.Qualifiers = append(p.Qualifiers, packageurl.Qualifier{Key: "distro", Value: "ubuntu-" + release})
	sort.Slice(p.Qualifiers, func(i, j int) bool { return p.Qualifiers[i].Key < p.Qualifiers[j].Key })
	return p.ToString()
}

func contains(parent, child pkg.Package) artifact.Relationship {
	return artifact.Relationship{From: parent, To: child, Type: artifact.ContainsRelationship}
}

func emptyLike(s *sbom.SBOM) *sbom.SBOM {
	return &sbom.SBOM{
		Artifacts:  sbom.Artifacts{Packages: pkg.NewCollection(), LinuxDistribution: s.Artifacts.LinuxDistribution},
		Source:     s.Source,
		Descriptor: s.Descriptor,
	}
}

// newSnapPackage represents a snap as a package. The purl follows the form
// the scanning engine uses for snaps (pkg:generic/snap/<name>@<version>).
func newSnapPackage(s platform.Snap) pkg.Package {
	var q packageurl.Qualifiers
	add := func(k, v string) {
		if v != "" {
			q = append(q, packageurl.Qualifier{Key: k, Value: v})
		}
	}
	arch := ""
	if len(s.Archs) > 0 {
		arch = s.Archs[0]
	}
	add("arch", arch)
	add("base", s.Base)
	add("channel", s.Channel)
	add("revision", s.Revision)
	add("snap-id", s.SnapID)
	add("type", s.Type)
	loc := "/meta/snap.yaml"
	if s.Dir != "" { // installed, rather than a file being described
		loc = "/snap/" + s.Name + "/" + s.Revision + loc
	}
	p := pkg.Package{
		Name:      s.Name,
		Version:   s.Version,
		Type:      SnapPkgType,
		FoundBy:   "ubuntu-sbom-snap-inventory",
		Locations: file.NewLocationSet(file.NewLocation(loc)),
		PURL:      packageurl.NewPackageURL(packageurl.TypeGeneric, "snap", s.Name, s.Version, q, "").ToString(),
		Metadata:  pkg.SnapEntry{SnapType: s.Type, Base: s.Base, SnapName: s.Name, SnapVersion: s.Version, Architecture: arch},
	}
	if s.License != "" {
		p.Licenses = pkg.NewLicenseSet(pkg.NewLicense(s.License))
	}
	p.SetID()
	return p
}

func snapBaseLabel(sn platform.Snap) string {
	if b := sn.EffectiveBase(); b != "" {
		return " (snap base " + b + ")"
	}
	return " (snap build environment)"
}
