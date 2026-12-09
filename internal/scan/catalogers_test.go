package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"testing"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
	"github.com/klauspost/compress/zstd"
)

func reader(path string, b []byte) file.LocationReadCloser {
	return file.NewLocationReadCloser(file.NewLocation(path), io.NopCloser(bytes.NewReader(b)))
}

func TestChiselManifest(t *testing.T) {
	wall := `{"jsonwall":"1.0","schema":"1.0","count":4}
{"kind":"package","name":"base-files","version":"13ubuntu10","sha256":"aa","arch":"amd64"}
{"kind":"package","name":"libc6","version":"2.39-0ubuntu8.4","sha256":"bb","arch":"amd64"}
{"kind":"path","path":"/etc/os-release","mode":"0644","slices":["base-files_release-info"]}
{"kind":"slice","name":"libc6_libs"}
`
	var buf bytes.Buffer
	w, _ := zstd.NewWriter(&buf)
	w.Write([]byte(wall))
	w.Close()
	env := &generic.Environment{LinuxRelease: &linux.Release{ID: "ubuntu", VersionID: "24.04"}}
	pkgs, _, err := parseChiselManifest(context.Background(), nil, env, reader("/var/lib/chisel/manifest.wall", buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages", len(pkgs))
	}
	if p := pkgs[1]; p.Name != "libc6" || p.Type != pkg.DebPkg || p.PURL != "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.4?arch=amd64&distro=ubuntu-24.04" {
		t.Errorf("%+v", p)
	}
}

func TestDebChangelog(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte("openssl (3.0.2-0ubuntu1.15) jammy-security; urgency=medium\n\n  * fix\n"))
	gz.Close()
	pkgs, _, err := parseDebChangelog(context.Background(), nil, nil, reader("/usr/share/doc/libssl3/changelog.Debian.gz", buf.Bytes()))
	if err != nil || len(pkgs) != 1 {
		t.Fatalf("%v %v", pkgs, err)
	}
	p := pkgs[0]
	m := p.Metadata.(pkg.DpkgDBEntry)
	if p.Name != "libssl3" || p.Version != "3.0.2-0ubuntu1.15" || m.Source != "openssl" {
		t.Errorf("%+v", p)
	}
}

func TestWithDistro(t *testing.T) {
	if got := withDistro("pkg:deb/ubuntu/curl@8.5.0-2ubuntu10?arch=amd64", "22.04"); got != "pkg:deb/ubuntu/curl@8.5.0-2ubuntu10?arch=amd64&distro=ubuntu-22.04" {
		t.Error(got)
	}
	// An existing distro qualifier is authoritative.
	in := "pkg:deb/ubuntu/curl@1?arch=amd64&distro=ubuntu-24.04"
	if got := withDistro(in, "22.04"); got != in {
		t.Error(got)
	}
	if got := withDistro("", "22.04"); got != "" {
		t.Error(got)
	}
	// A qualifier without a release (from ELF packaging notes) is replaced.
	if got := withDistro("pkg:deb/ubuntu/aalib@1.4p5-51.1build1?distro=ubuntu", "26.04"); got != "pkg:deb/ubuntu/aalib@1.4p5-51.1build1?distro=ubuntu-26.04" {
		t.Error(got)
	}
	// A lone .deb has no namespace until the release is known.
	if got := withDistro("pkg:deb/ladybird@1-1?arch=amd64", "26.04"); got != "pkg:deb/ubuntu/ladybird@1-1?arch=amd64&distro=ubuntu-26.04" {
		t.Error(got)
	}
}

func TestDropShadowedHeuristics(t *testing.T) {
	s := newSBOM()
	authoritative := newDeb("libssl3", "3.0.2-0ubuntu1.15", "amd64", "openssl", "22.04", "snap-cataloger", file.NewLocation("/snap/manifest.yaml"))
	shadowed := newDeb("libssl3", "3.0.2-0ubuntu1.14", "", "openssl", "", debDocCatalogerName, file.NewLocation("/usr/share/doc/libssl3/changelog.Debian.gz"))
	extra := newDeb("zlib1g", "1:1.2.11", "", "zlib", "", debDocCatalogerName, file.NewLocation("/usr/share/doc/zlib1g/changelog.Debian.gz"))
	s.Artifacts.Packages.Add(authoritative, shadowed, extra)
	dropShadowedHeuristics(s)
	if s.Artifacts.Packages.PackageCount() != 2 || s.Artifacts.Packages.Package(shadowed.ID()) != nil {
		t.Errorf("unexpected packages: %v", s.Artifacts.Packages.Sorted())
	}
}

func TestDropKernelChangelogDuplicates(t *testing.T) {
	s := newSBOM()
	dpkg := newDeb("linux-image-7.0.0-44-generic", "7.0.0-44.44", "amd64", "linux-signed", "26.04", "dpkg-db-cataloger", file.NewLocation("/var/lib/dpkg/status"))
	dup := newDeb("linux-image-7.0.0-44-generic", "7.0.0-44.44", "amd64", "", "26.04", "snap-cataloger", file.NewLocation("/usr/lib/modules/7.0.0-44-generic/changelog"))
	other := newDeb("linux-image-7.0.0-45-generic", "7.0.0-45.45", "amd64", "", "26.04", "snap-cataloger", file.NewLocation("/usr/lib/modules/7.0.0-45-generic/changelog"))
	s.Artifacts.Packages.Add(dpkg, dup, other)
	dropShadowedHeuristics(s)
	if s.Artifacts.Packages.Package(dup.ID()) != nil {
		t.Error("kernel changelog entry duplicating an installed deb was kept")
	}
	if s.Artifacts.Packages.Package(dpkg.ID()) == nil || s.Artifacts.Packages.Package(other.ID()) == nil {
		t.Errorf("unexpected packages: %v", s.Artifacts.Packages.Sorted())
	}
}
