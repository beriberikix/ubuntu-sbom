package scan

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

const kernelSnapCatalogerName = "ubuntu-sbom-kernel-snap-cataloger"

// addKernelPackage records the kernel a kernel snap ships when nothing else
// does. Ubuntu's kernel snaps from 26 on stage the kernel with their own
// scripts rather than stage-packages, so the snap's manifest lists every
// deb but the kernel itself. The snap still says which kernel it is: its
// modules/<release> directory (7.0.0-44-generic) and its version, the
// kernel package's (7.0.0-44.44).
func addKernelPackage(s *sbom.SBOM, dir, version string) {
	for _, p := range s.Artifacts.Packages.Sorted(pkg.DebPkg) {
		if kernelSource(p.Name, p.Version) != "" {
			return // the manifest or a changelog already names it
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "modules"))
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := "linux-image-" + e.Name()
		src := kernelSource(name, version)
		if src == "" {
			continue // the snap's version is not this kernel's
		}
		s.Artifacts.Packages.Add(newDeb(name, version, "", src, "", kernelSnapCatalogerName, file.NewLocation("/modules/"+e.Name())))
	}
}

// mergeDuplicateDebs keeps one package per deb name and version. Syft's
// snap cataloger reads both a snap's manifest and the kernel changelogs
// under it, so a kernel snap's kernel can appear two or three times.
func mergeDuplicateDebs(s *sbom.SBOM) {
	best := map[string]pkg.Package{}
	folded := map[artifact.ID]artifact.ID{}
	for _, p := range s.Artifacts.Packages.Sorted(pkg.DebPkg) {
		if _, ok := p.Metadata.(pkg.ELFBinaryPackageNoteJSONPayload); ok {
			continue
		}
		k := p.Name + "@" + p.Version
		b, ok := best[k]
		if !ok {
			best[k] = p
			continue
		}
		keep, drop := b, p
		if !strings.Contains(b.PURL, "arch=") && strings.Contains(p.PURL, "arch=") {
			keep, drop = p, b // the manifest entry names the architecture
		}
		for _, l := range drop.Locations.ToSlice() {
			keep.Locations.Add(l.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation))
		}
		s.Artifacts.Packages.Delete(keep.ID())
		s.Artifacts.Packages.Delete(drop.ID())
		id := keep.ID()
		keep.OverrideID(id)
		s.Artifacts.Packages.Add(keep)
		folded[drop.ID()] = id
		for from, to := range folded {
			if to == drop.ID() {
				folded[from] = id
			}
		}
		best[k] = keep
	}
	if len(folded) > 0 {
		s.Relationships = remapRelationships(s.Relationships, folded, s.Artifacts.Packages)
	}
}
