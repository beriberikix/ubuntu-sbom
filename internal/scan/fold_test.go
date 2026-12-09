package scan

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// snapDeb is a deb as syft reports it from a snap's build manifest.
func snapDeb(name, version string) pkg.Package {
	p := pkg.Package{Name: name, Version: version, Type: pkg.DebPkg, FoundBy: "snap-cataloger",
		PURL:     "pkg:deb/ubuntu/" + name + "@" + version + "?arch=amd64",
		Metadata: pkg.SnapEntry{SnapType: "app", SnapName: "s", Architecture: "amd64"}}
	p.SetID()
	return p
}

// elfDeb is a package syft reports from an ELF packaging note.
func elfDeb(source, version string, files ...string) pkg.Package {
	var locs []file.Location
	for _, f := range files {
		locs = append(locs, file.NewLocation(f).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation))
	}
	p := pkg.Package{Name: source, Version: version, Type: pkg.DebPkg, FoundBy: "elf-binary-package-cataloger",
		PURL:      "pkg:deb/ubuntu/" + source + "@" + version + "?distro=ubuntu",
		Locations: file.NewLocationSet(locs...),
		Metadata:  pkg.ELFBinaryPackageNoteJSONPayload{Type: "deb", OS: "ubuntu"}}
	p.SetID()
	return p
}

func changelog(t *testing.T, dir, deb, head string) {
	t.Helper()
	d := filepath.Join(dir, "usr/share/doc", deb)
	os.MkdirAll(d, 0o755)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write([]byte(head + "\n\n  * change\n"))
	z.Close()
	os.WriteFile(filepath.Join(d, "changelog.Debian.gz"), b.Bytes(), 0o644)
}

func byName(s *sbom.SBOM) map[string]pkg.Package {
	m := map[string]pkg.Package{}
	for _, p := range s.Artifacts.Packages.Sorted() {
		m[p.Name] = p
	}
	return m
}

func TestFoldSourcePackages(t *testing.T) {
	dir := t.TempDir()
	changelog(t, dir, "foo-tools", "foo (2.0-1ubuntu1) resolute; urgency=medium")
	changelog(t, dir, "stale-doc", "stale (0.9-1) resolute; urgency=medium") // version differs: ignored

	asound := elfDeb("alsa-lib", "1.2.15.3-1ubuntu1.1", "/usr/lib/x86_64-linux-gnu/libasound.so.2.0.0")
	avahiClient := elfDeb("avahi", "0.8-18ubuntu1.1", "/usr/lib/x86_64-linux-gnu/libavahi-client.so.3.2.9")
	avahiCommon := elfDeb("avahi", "0.8-18ubuntu1.1", "/usr/lib/x86_64-linux-gnu/libavahi-common.so.3.5.4")
	dee := elfDeb("dee", "1.2.7-8build1", "/usr/lib/x86_64-linux-gnu/libdee-1.0.so.4.2.1")
	// two sources noted at one plain version, with no other evidence
	amb1 := elfDeb("one", "1.0-1", "/usr/lib/plugins/a.so")
	amb2 := elfDeb("two", "1.0-1", "/usr/lib/plugins/b.so")
	other := snapDeb("libc6", "2.43-0ubuntu1")
	// 26.04: a transitional "coreutils" deb from another source, next to
	// gnu-coreutils at the version the binaries were built from.
	gnuNote := elfDeb("coreutils", "9.7-3ubuntu2.1", "/usr/bin/gnudate")
	// binaries versioned separately from their source (not a mismatch)
	nocsd := elfDeb("gtk-nocsd", "0~20260321+0b77e1b-1", "/usr/lib/x86_64-linux-gnu/libgtk-nocsd.so.0")

	s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(
		snapDeb("libasound2t64", "1.2.15.3-1ubuntu1.2"), // manifest is ahead of the built library
		snapDeb("libavahi-client3", "0.8-18ubuntu1.1"),
		snapDeb("libavahi-common3", "0.8-18ubuntu1.1"),
		snapDeb("libavahi-common-data", "0.8-18ubuntu1.1"),
		snapDeb("libdee-1.0-4", "1.2.7-8build1"),
		snapDeb("foo-tools", "2.0-1ubuntu1"),
		snapDeb("stale-doc", "1.0-1"),
		snapDeb("libone", "1.0-1"),
		snapDeb("coreutils", "9.5-1ubuntu2+0.0.0~ubuntu25"),
		snapDeb("gnu-coreutils", "9.7-3ubuntu2.1"),
		snapDeb("libgtk-nocsd0", "3+0~20260321+0b77e1b-1"),
		other, gnuNote, nocsd,
		asound, avahiClient, avahiCommon, dee, amb1, amb2,
	)}}
	s.Relationships = []artifact.Relationship{
		{From: asound, To: other, Type: artifact.DependencyOfRelationship},
		{From: avahiClient, To: avahiCommon, Type: artifact.DependencyOfRelationship}, // both fold into avahi debs
	}

	ms := foldSourcePackages(s, dir)
	got := byName(s)

	for deb, want := range map[string]string{
		"libasound2t64":        "upstream=alsa-lib%401.2.15.3-1ubuntu1.1", // SONAME + t64; built version recorded
		"libavahi-client3":     "upstream=avahi",
		"libavahi-common3":     "upstream=avahi",
		"libavahi-common-data": "upstream=avahi", // same version, the only source noted at it
		"libdee-1.0-4":         "upstream=dee",   // libdee-1.0.so.4 -> libdee-1.0-4
		"foo-tools":            "upstream=foo",   // changelog
		"libgtk-nocsd0":        "upstream=gtk-nocsd%400~20260321%2B0b77e1b-1",
		"gnu-coreutils":        "upstream=coreutils", // exact version beats the same-named deb
	} {
		if !strings.Contains(got[deb].PURL, want) {
			t.Errorf("%s purl = %s, want %s", deb, got[deb].PURL, want)
		}
	}
	for _, deb := range []string{"stale-doc", "libone", "libc6", "coreutils"} {
		if strings.Contains(got[deb].PURL, "upstream=") {
			t.Errorf("%s should have no source attributed: %s", deb, got[deb].PURL)
		}
	}
	for _, folded := range []string{"alsa-lib", "avahi", "dee"} {
		if _, ok := got[folded]; ok {
			t.Errorf("ELF entry %s was not folded", folded)
		}
	}
	for _, kept := range []string{"one", "two"} {
		if _, ok := got[kept]; !ok {
			t.Errorf("ambiguous ELF entry %s should be kept", kept)
		}
	}
	// the library file is now evidence on the deb
	var paths []string
	for _, l := range got["libasound2t64"].Locations.ToSlice() {
		paths = append(paths, l.RealPath)
	}
	if !strings.Contains(strings.Join(paths, ","), "libasound.so.2.0.0") {
		t.Errorf("libasound2t64 locations = %v", paths)
	}
	if got["libasound2t64"].ID() != snapDeb("libasound2t64", "1.2.15.3-1ubuntu1.2").ID() {
		t.Error("folding changed the deb's identity")
	}

	if len(ms) != 1 || ms[0].Source != "alsa-lib" || ms[0].Manifest != "1.2.15.3-1ubuntu1.2" || ms[0].Built != "1.2.15.3-1ubuntu1.1" || !ms[0].Older {
		t.Errorf("mismatches = %+v", ms)
	}
	if n := mismatchNote("gnome-core26", ms); !strings.Contains(n, "1 of its source packages ship an older build") || !strings.Contains(n, "alsa-lib built from 1.2.15.3-1ubuntu1.1, manifest lists 1.2.15.3-1ubuntu1.2") {
		t.Errorf("note = %s", n)
	}

	// relationships now point at the debs; the avahi self-reference is gone
	if len(s.Relationships) != 1 || s.Relationships[0].From.ID() != got["libasound2t64"].ID() || s.Relationships[0].To.ID() != other.ID() {
		t.Errorf("relationships = %+v", s.Relationships)
	}
}

func TestOwnsLibrary(t *testing.T) {
	for _, c := range []struct {
		deb, file string
		want      bool
	}{
		{"libasound2", "/usr/lib/libasound.so.2.0.0", true},
		{"libasound2t64", "/usr/lib/libasound.so.2.0.0", true},
		{"libgck-1-0", "/usr/lib/libgck-1.so.0.0.0", true},
		{"libgoa-1.0-0b", "/usr/lib/libgoa-1.0.so.0.0.0", true},
		{"libcdt6", "/usr/lib/libcdt.so.6.0.2", true},
		{"libasound2-data", "/usr/lib/libasound.so.2.0.0", false},
		{"libcdt5", "/usr/lib/libcdt.so.6.0.2", false},
		{"libfoo1", "/usr/lib/libfoo.so", false},
	} {
		if got := ownsLibrary(c.deb, []string{c.file}); got != c.want {
			t.Errorf("ownsLibrary(%s, %s) = %v", c.deb, c.file, got)
		}
	}
}

func TestKernelSource(t *testing.T) {
	for _, c := range []struct{ name, version, want string }{
		{"linux-modules-6.8.0-31-generic", "6.8.0-31.31", "linux"},
		{"linux-image-uc-6.8.0-31-generic", "6.8.0-31.31", "linux"},
		{"linux-modules-extra-6.8.0-31-generic", "6.8.0-31.31", "linux"},
		{"linux-image-6.8.0-1004-raspi", "6.8.0-1004.4", "linux-raspi"},
		{"linux-modules-6.8.0-1008-nvidia-64k", "6.8.0-1008.8", "linux-nvidia"},
		{"linux-modules-6.8.0-1006-oem", "6.8.0-1006.6", "linux-oem-6.8"},
		{"linux-image-uc-generic", "6.8.0-31.31", ""}, // meta package
		{"linux-firmware", "20240318.git3b128b60-0ubuntu2", ""},
		{"linux-modules-6.8.0-31-generic", "1.0", ""}, // version is not the kernel's
	} {
		if got := kernelSource(c.name, c.version); got != c.want {
			t.Errorf("kernelSource(%s) = %q, want %q", c.name, got, c.want)
		}
	}
}
