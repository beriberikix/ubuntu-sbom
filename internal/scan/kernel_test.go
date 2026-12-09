package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

func TestAddKernelPackage(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "modules", "7.0.0-44-generic"), 0o755)
	s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(snapDeb("libc6", "2.43-0ubuntu1"))}}

	addKernelPackage(s, dir, "7.0.0-44.44")
	got := byName(s)["linux-image-7.0.0-44-generic"]
	if got.Version != "7.0.0-44.44" || !strings.Contains(got.PURL, "upstream=linux") {
		t.Fatalf("kernel package = %+v", got)
	}

	// Already listed (Core 20/24 kernel snaps): nothing added.
	s = &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(snapDeb("linux-modules-7.0.0-44-generic", "7.0.0-44.44"))}}
	addKernelPackage(s, dir, "7.0.0-44.44")
	if s.Artifacts.Packages.PackageCount() != 1 {
		t.Error("added a kernel the manifest already lists")
	}

	// A snap version that is not the kernel's: nothing added.
	s = &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	addKernelPackage(s, dir, "26-1.2")
	if s.Artifacts.Packages.PackageCount() != 0 {
		t.Error("added a kernel from an unrelated version")
	}
}

func TestMergeDuplicateDebs(t *testing.T) {
	fromManifest := snapDeb("linux-image-5.4.0-136-generic", "5.4.0-136.153") // has arch
	fromChangelog := newDeb("linux-image-5.4.0-136-generic", "5.4.0-136.153", "", "", "", "snap-cataloger", file.NewLocation("/usr/lib/modules/5.4.0-136-generic/changelog"))
	again := newDeb("linux-image-5.4.0-136-generic", "5.4.0-136.153", "", "", "", "snap-cataloger", file.NewLocation("/boot/changelog"))
	other := snapDeb("libc6", "2.31-0ubuntu9")
	s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(fromChangelog, fromManifest, again, other)}}
	s.Relationships = []artifact.Relationship{{From: fromChangelog, To: other, Type: artifact.DependencyOfRelationship}}

	mergeDuplicateDebs(s)
	if n := s.Artifacts.Packages.PackageCount(); n != 2 {
		t.Fatalf("%d packages, want 2", n)
	}
	k := byName(s)["linux-image-5.4.0-136-generic"]
	if !strings.Contains(k.PURL, "arch=amd64") || len(k.Locations.ToSlice()) != 2 {
		t.Errorf("kept %s with %d locations", k.PURL, len(k.Locations.ToSlice()))
	}
	if len(s.Relationships) != 1 || s.Relationships[0].From.ID() != k.ID() {
		t.Errorf("relationships = %+v", s.Relationships)
	}
}
