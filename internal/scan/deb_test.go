package scan

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/pkg"

	"github.com/beriberikix/ubuntu-sbom/internal/target"
	"github.com/beriberikix/ubuntu-sbom/internal/testutil"
)

func buildDeb(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "myapp.deb")
	testutil.Deb{
		Control: "Package: myapp\nVersion: " + version + "\nArchitecture: amd64\nSource: myapp-src\nMaintainer: X <x@example.com>\nDescription: test\n",
		Zstd:    true,
		Files: map[string]string{
			"./usr/bin/myapp": "#!/bin/sh\n",
			"./usr/share/doc/myapp/copyright": "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n" +
				"Files: *\nCopyright: 2026 X\nLicense: GPL-3+\n\nFiles: vendor/*\nCopyright: 2026 Y\nLicense: Expat\n",
			// a library bundled inside the deb
			"./usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache 2.0\n",
		},
	}.Write(t, p)
	return p
}

func scanDeb(t *testing.T, version string, opts Options) *Result {
	t.Helper()
	p := buildDeb(t, version)
	tg, err := target.Prepare(p, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	res, err := Run(context.Background(), tg, opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func debPkg(t *testing.T, res *Result) pkg.Package {
	t.Helper()
	for _, p := range res.SBOM.Artifacts.Packages.Sorted(pkg.DebPkg) {
		if p.Name == "myapp" {
			return p
		}
	}
	t.Fatal("deb package not found")
	return pkg.Package{}
}

func TestDebFromVersion(t *testing.T) {
	res := scanDeb(t, "1.0-1~24.04.1", Options{})
	p := debPkg(t, res)
	want := "pkg:deb/ubuntu/myapp@1.0-1~24.04.1?arch=amd64&distro=ubuntu-24.04&upstream=myapp-src"
	if p.PURL != want {
		t.Errorf("purl = %s\nwant   %s", p.PURL, want)
	}
	if res.Subject.Release != "24.04" || res.Subject.ReleaseFrom != "version" {
		t.Errorf("release = %q from %q", res.Subject.Release, res.Subject.ReleaseFrom)
	}
	if d := res.SBOM.Artifacts.LinuxDistribution; d == nil || d.ID != "ubuntu" || d.VersionID != "24.04" {
		t.Errorf("distribution = %+v", d)
	}
	var lic []string
	for _, l := range p.Licenses.ToSlice() {
		lic = append(lic, l.SPDXExpression)
	}
	if got := strings.Join(lic, ","); !strings.Contains(got, "GPL-3.0-or-later") || !strings.Contains(got, "MIT") {
		t.Errorf("licenses = %s (want GPL-3.0-or-later and MIT, from the copyright file)", got)
	}
	found := false
	for _, q := range res.SBOM.Artifacts.Packages.Sorted(pkg.PythonPkg) {
		found = found || (q.Name == "requests" && q.Version == "2.31.0")
	}
	if !found {
		t.Error("bundled Python package not found")
	}
	if len(res.Notes) != 0 {
		t.Errorf("notes = %v", res.Notes)
	}
}

func TestDebReleaseOptionWins(t *testing.T) {
	res := scanDeb(t, "1.0-1~24.04.1", Options{Release: "22.04", BuildRelease: "26.04"})
	if res.Subject.Release != "22.04" || res.Subject.ReleaseFrom != "option" {
		t.Errorf("release = %q from %q", res.Subject.Release, res.Subject.ReleaseFrom)
	}
	if !strings.Contains(debPkg(t, res).PURL, "distro=ubuntu-22.04") {
		t.Error(debPkg(t, res).PURL)
	}
}

func TestDebBuildEnvironment(t *testing.T) {
	res := scanDeb(t, "1.0-1", Options{BuildRelease: "26.04"})
	if res.Subject.Release != "26.04" || res.Subject.ReleaseFrom != "build-environment" {
		t.Errorf("release = %q from %q", res.Subject.Release, res.Subject.ReleaseFrom)
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "--release") {
		t.Errorf("notes = %v", res.Notes)
	}
}

func TestDebUnknownRelease(t *testing.T) {
	res := scanDeb(t, "1.0-1", Options{})
	if res.Subject.Release != "" {
		t.Errorf("release = %q", res.Subject.Release)
	}
	if p := debPkg(t, res); strings.Contains(p.PURL, "distro=") {
		t.Errorf("purl claims a release: %s", p.PURL)
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "--release") {
		t.Errorf("notes = %v", res.Notes)
	}
}
