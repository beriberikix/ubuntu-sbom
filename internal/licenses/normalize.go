package licenses

import (
	"regexp"
	"strings"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/github/go-spdx/v2/spdxexp"
)

// Debian copyright files (DEP-5) and package metadata name licenses in many
// ways that are not SPDX identifiers: "Expat", "GPL-2+", "BSD3",
// "Apache License, Version 2.0". Normalize maps the common ones to SPDX so
// that the inventory groups them, policies match them, and SPDX/CycloneDX
// output carries real identifiers. The original text is always kept.

// aliases maps lower-cased spellings to SPDX expressions.
var aliases = map[string]string{
	"expat": "MIT", "mit/x11": "MIT", "x11": "X11", "mit license": "MIT", "the mit license": "MIT", "mit-style": "MIT",
	"apache": "Apache-2.0", "apache 2": "Apache-2.0", "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache2": "Apache-2.0",
	"apache license 2.0": "Apache-2.0", "apache license, version 2.0": "Apache-2.0", "apache software license": "Apache-2.0",
	"apache license version 2.0": "Apache-2.0", "asl 2.0": "Apache-2.0", "apache-2.0+": "Apache-2.0",
	"apache-2-llvm-exceptions":       "Apache-2.0 WITH LLVM-exception",
	"apache-2.0-with-llvm-exception": "Apache-2.0 WITH LLVM-exception",
	"bsd2":                           "BSD-2-Clause", "bsd-2": "BSD-2-Clause", "bsd 2-clause": "BSD-2-Clause", "simplified bsd": "BSD-2-Clause", "freebsd": "BSD-2-Clause-FreeBSD",
	"bsd3": "BSD-3-Clause", "bsd-3": "BSD-3-Clause", "bsd 3-clause": "BSD-3-Clause", "new bsd": "BSD-3-Clause", "modified bsd": "BSD-3-Clause",
	"bsd-4": "BSD-4-Clause", "bsd4": "BSD-4-Clause",
	"isc license": "ISC", "isc-license": "ISC",
	"python": "PSF-2.0", "psf": "PSF-2.0", "psfl": "PSF-2.0", "psf-2": "PSF-2.0", "python software foundation license": "PSF-2.0", "psf license": "PSF-2.0",
	"zlib/libpng": "Zlib", "zlib-license": "Zlib",
	"boost": "BSL-1.0", "boost-1.0": "BSL-1.0", "bsl": "BSL-1.0", "boost software license": "BSL-1.0",
	"cc0": "CC0-1.0", "cc0-1": "CC0-1.0", "unlicense": "Unlicense", "wtfpl": "WTFPL",
	"artistic": "Artistic-1.0-Perl", "artistic-1": "Artistic-1.0-Perl", "artistic-2": "Artistic-2.0",
	"perl":     "Artistic-1.0-Perl OR GPL-1.0-or-later",
	"mpl-1.1+": "MPL-1.1", "mpl-2": "MPL-2.0", "mozilla public license 2.0": "MPL-2.0",
	"ofl-1.1": "OFL-1.1", "sil-ofl-1.1": "OFL-1.1", "openssl": "OpenSSL", "ssleay": "OpenSSL",
	"libpng": "Libpng", "libjpeg": "IJG", "ijg": "IJG", "curl": "curl", "ruby": "Ruby", "unicode": "Unicode-DFS-2016",
	// Unversioned GNU licenses mean "any version" (GPL section 9 / 14).
	"gpl": "GPL-1.0-or-later", "lgpl": "LGPL-2.0-or-later", "gfdl": "GFDL-1.1-or-later", "gfdl-niv": "GFDL-1.1-no-invariants-or-later",
	"tcl": "TCL", "sgi": "SGI-B-2.0", "w3c": "W3C", "lppl": "LPPL-1.3c", "eclipse": "EPL-1.0", "epl": "EPL-1.0",
	"gpl-2.0-with-classpath-exception": "GPL-2.0-only WITH Classpath-exception-2.0",
	"gpl-2 with font exception":        "GPL-2.0-only WITH Font-exception-2.0",
	"gpl-3+ with autoconf exception":   "GPL-3.0-or-later WITH Autoconf-exception-3.0",
	"gpl-3+ with bison exception":      "GPL-3.0-or-later WITH Bison-exception-2.2",
	"gpl-2+ with libtool exception":    "GPL-2.0-or-later WITH Libtool-exception",
	"gpl-3+ with gcc exception":        "GPL-3.0-or-later WITH GCC-exception-3.1",
	"lgpl-2.1 with ocaml exception":    "LGPL-2.1-only WITH OCaml-LGPL-linking-exception",
}

// "GPL-2", "GPL-2+", "LGPL-2.1+", "AGPL-3", "GFDL-NIV-1.3+", "GPL-2.0+": the
// DEP-5 spelling of the GNU licenses, where "+" means "or any later".
var gnu = regexp.MustCompile(`(?i)^(a?gpl|lgpl|gfdl|gfdl-niv)[ -]?v?(\d(?:\.\d)?)(\.0)?(\+| or later| or any later version|-or-later|-only)?$`)

// DEP-5 files often suffix a BSD license with its copyright holder to tell
// copies apart: "BSD-3-clause-Google", "BSD3_DEShaw".
var bsdHolder = regexp.MustCompile(`(?i)^bsd[-_ ]?([234])(?:[-_ ]?clause)?[-_ ].+$`)

// "BSD-2-Clause-alike", "BSD-3-style-modified": not the license itself.
var looseVariant = regexp.MustCompile(`(?i)(alike|like|style|variant|modif|similar|except)`)

// Public domain is a statement, not a license; it gets a stable reference.
var publicDomain = regexp.MustCompile(`(?i)^([a-z]+[-_])*(pd|public[- _]domain)([-_][a-z]+)*$`)

// Normalize turns one license string into an SPDX expression. It reports
// false if it cannot do so with confidence.
func Normalize(raw string) (string, bool) {
	s := strings.TrimSpace(strings.Trim(raw, " .;"))
	if s == "" {
		return "", false
	}
	if v, ok := aliases[strings.ToLower(s)]; ok {
		return v, true
	}
	if ok, id := spdxexp.ActiveLicense(s); ok {
		return id, true
	}
	if m := gnu.FindStringSubmatch(s); m != nil {
		return gnuID(m[1], m[2], m[4]), true
	}
	if m := bsdHolder.FindStringSubmatch(s); m != nil && !looseVariant.MatchString(s) {
		return "BSD-" + m[1] + "-Clause", true
	}
	if publicDomain.MatchString(s) {
		return "LicenseRef-public-domain", true
	}
	// Compound DEP-5 or free-text expressions: "GPL-2+ or Artistic",
	// "MIT and BSD-3-clause", "GPL-2 | LGPL-2.1".
	// DEP-5 precedence, loosest first: a comma, then "or", then "and".
	for _, op := range []struct{ sep, spdx string }{{", and ", " AND "}, {", or ", " OR "}, {" or ", " OR "}, {" | ", " OR "}, {" and ", " AND "}, {" & ", " AND "}} {
		parts := splitFold(s, op.sep)
		if len(parts) < 2 {
			continue
		}
		var out []string
		for _, p := range parts {
			n, ok := Normalize(p)
			if !ok {
				return "", false
			}
			if strings.Contains(n, " ") && !strings.Contains(n, " WITH ") {
				n = "(" + n + ")"
			}
			out = append(out, n)
		}
		return strings.Join(out, op.spdx), true
	}
	// Already a valid expression with odd casing, e.g. "mit OR apache-2.0".
	if ok, _ := spdxexp.ValidateLicenses([]string{s}); ok {
		return s, true
	}
	return "", false
}

func gnuID(family, version, suffix string) string {
	family = strings.ToUpper(family)
	if !strings.Contains(version, ".") {
		version += ".0"
	}
	later := strings.Contains(strings.ToLower(suffix), "later") || suffix == "+"
	if strings.HasPrefix(family, "GFDL") {
		id := "GFDL-" + version
		if family == "GFDL-NIV" {
			id += "-no-invariants"
		}
		if later {
			return id + "-or-later"
		}
		return id + "-only"
	}
	if later {
		return family + "-" + version + "-or-later"
	}
	return family + "-" + version + "-only"
}

func splitFold(s, sep string) []string {
	lower := strings.ToLower(s)
	var out []string
	for {
		i := strings.Index(lower, sep)
		if i < 0 {
			return append(out, s)
		}
		out = append(out, s[:i])
		s, lower = s[i+len(sep):], lower[i+len(sep):]
	}
}

// Category is a coarse grouping for display and triage, not legal advice.
func Category(id string) string {
	u := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(u, "LICENSEREF-PUBLIC-DOMAIN"), u == "CC0-1.0", u == "UNLICENSE", u == "0BSD", u == "WTFPL":
		return "public-domain"
	case strings.HasPrefix(u, "AGPL"), strings.HasPrefix(u, "SSPL"):
		return "network-copyleft"
	case strings.HasPrefix(u, "GPL"), strings.HasPrefix(u, "OSL"), strings.HasPrefix(u, "EUPL"), strings.HasPrefix(u, "CC-BY-SA"), strings.HasPrefix(u, "GFDL"):
		return "copyleft"
	case strings.HasPrefix(u, "LGPL"), strings.HasPrefix(u, "MPL"), strings.HasPrefix(u, "EPL"), strings.HasPrefix(u, "CDDL"), strings.HasPrefix(u, "CPL"), strings.HasPrefix(u, "ARTISTIC"):
		return "weak-copyleft"
	case strings.HasPrefix(u, "LICENSEREF-"):
		return "unknown"
	}
	if ok, _ := spdxexp.ActiveLicense(id); ok {
		return "permissive" // most remaining SPDX licenses are permissive (MIT, BSD-*, Apache-2.0, ISC, Zlib, …)
	}
	return "unknown"
}

// NormalizeSBOM fills in SPDX expressions for package licenses that only
// carry free text, keeping the original text as the license value.
func NormalizeSBOM(s *sbom.SBOM) (changed int) {
	for _, p := range s.Artifacts.Packages.Sorted() {
		ls := p.Licenses.ToSlice()
		dirty := false
		for i, l := range ls {
			if l.SPDXExpression != "" {
				continue
			}
			if n, ok := Normalize(l.Value); ok {
				ls[i].SPDXExpression = n
				dirty = true
			}
		}
		if !dirty {
			continue
		}
		id := p.ID()
		s.Artifacts.Packages.Delete(id)
		p.Licenses = pkg.NewLicenseSet(ls...)
		p.OverrideID(id) // licenses are not identity; keep relationships intact
		s.Artifacts.Packages.Add(p)
		changed++
	}
	return changed
}
