package licenses

import (
	"testing"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"Expat":                        "MIT",
		"MIT/X11":                      "MIT",
		"mit":                          "MIT",
		"Apache License, Version 2.0":  "Apache-2.0",
		"apache-2.0":                   "Apache-2.0",
		"APACHE-2-LLVM-EXCEPTIONS":     "Apache-2.0 WITH LLVM-exception",
		"BSD3":                         "BSD-3-Clause",
		"BSD-3-clause":                 "BSD-3-Clause",
		"BSD-2-clause":                 "BSD-2-Clause",
		"GPL-2":                        "GPL-2.0-only",
		"GPL-2+":                       "GPL-2.0-or-later",
		"GPL-3.0+":                     "GPL-3.0-or-later",
		"LGPL-2.1+":                    "LGPL-2.1-or-later",
		"LGPL-2.1":                     "LGPL-2.1-only",
		"AGPL-3":                       "AGPL-3.0-only",
		"GFDL-NIV-1.3":                 "GFDL-1.3-no-invariants-only",
		"GFDL-NIV-1.3+":                "GFDL-1.3-no-invariants-or-later",
		"GFDL-1.2+":                    "GFDL-1.2-or-later",
		"Python":                       "PSF-2.0",
		"CC0":                          "CC0-1.0",
		"zlib/libpng":                  "Zlib",
		"Boost-1.0":                    "BSL-1.0",
		"public-domain":                "LicenseRef-public-domain",
		"BSD-3-clause-Google":          "BSD-3-Clause",
		"BSD3_DEShaw":                  "BSD-3-Clause",
		"BSD-2-clause-NetBSD":          "BSD-2-Clause",
		"GPL":                          "GPL-1.0-or-later",
		"LGPL":                         "LGPL-2.0-or-later",
		"Kuchling-PD":                  "LicenseRef-public-domain",
		"solar-public-domain":          "LicenseRef-public-domain",
		"GPL-2+ or Artistic":           "GPL-2.0-or-later OR Artistic-1.0-Perl",
		"MIT and BSD-3-clause":         "MIT AND BSD-3-Clause",
		"GPL-1+ or Artistic, and BSD3": "(GPL-1.0-or-later OR Artistic-1.0-Perl) AND BSD-3-Clause",
	} {
		got, ok := Normalize(in)
		if !ok || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "other", "UNKNOWN", "permissive", "Caramel", "BSD", "Hybrid-BSD", "BSD License", "BSD-2-Clause-alike", "BSD-3-style", "BSD-2-Clause-Mark-Modifications"} {
		if got, ok := Normalize(in); ok {
			t.Errorf("Normalize(%q) = %q; want no confident answer", in, got)
		}
	}
}

func TestCategory(t *testing.T) {
	for id, want := range map[string]string{
		"MIT": "permissive", "Apache-2.0": "permissive", "GPL-2.0-only": "copyleft", "LGPL-2.1-or-later": "weak-copyleft",
		"AGPL-3.0-only": "network-copyleft", "LicenseRef-public-domain": "public-domain", "CC0-1.0": "public-domain",
		"LicenseRef-foo": "unknown", "Caramel": "unknown",
	} {
		if got := Category(id); got != want {
			t.Errorf("Category(%s) = %s, want %s", id, got, want)
		}
	}
}

func TestInventoryGroupsSpellings(t *testing.T) {
	s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	mk := func(name string, lic ...string) pkg.Package {
		var ls []pkg.License
		for _, l := range lic {
			ls = append(ls, pkg.License{Value: l})
		}
		p := pkg.Package{Name: name, Version: "1", Type: pkg.DebPkg, Licenses: pkg.NewLicenseSet(ls...)}
		p.SetID()
		return p
	}
	a, b, c := mk("a", "Expat"), mk("b", "MIT"), mk("c", "Expat", "MIT/X11", "GPL-2+")
	s.Artifacts.Packages.Add(a, b, c, mk("d", "Caramel"), mk("e"), mk("f", "sha256:abcd"))
	if n := NormalizeSBOM(s); n == 0 {
		t.Fatal("nothing normalised")
	}
	if s.Artifacts.Packages.Package(a.ID()) == nil {
		t.Fatal("package identity changed")
	}
	sum, err := Summarise(s, "")
	if err != nil {
		t.Fatal(err)
	}
	if sum.Licenses[0].License != "MIT" || sum.Licenses[0].Packages != 3 || len(sum.Licenses[0].Aliases) != 2 {
		t.Errorf("MIT entry = %+v", sum.Licenses[0])
	}
	if sum.UnidentifiedText != 1 {
		t.Errorf("unidentified text = %d", sum.UnidentifiedText)
	}
	if sum.Unrecognised != 1 || sum.Unlicensed != 1 || sum.ByCategory["permissive"] != 3 || sum.ByCategory["copyleft"] != 1 {
		t.Errorf("summary = %+v", sum)
	}
	if last := sum.Licenses[len(sum.Licenses)-1]; last.License != "Caramel" || last.SPDX {
		t.Errorf("unrecognised should sort last: %+v", last)
	}
}
