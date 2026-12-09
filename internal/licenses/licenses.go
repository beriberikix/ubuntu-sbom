// Package licenses summarises the licenses declared by packages in an SBOM
// and, when a policy is given, evaluates them against it.
package licenses

import (
	"slices"
	"sort"
	"strings"

	"github.com/anchore/grant/grant"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// Entry is one license and the packages that declare it.
type Entry struct {
	License  string   `json:"license"` // SPDX identifier when recognised, otherwise the text as found
	SPDX     bool     `json:"spdx"`
	Category string   `json:"category"` // permissive, weak-copyleft, copyleft, network-copyleft, public-domain, unknown
	Packages int      `json:"packages"`
	Aliases  []string `json:"aliases,omitempty"`  // other spellings found that mean this license (e.g. Expat for MIT)
	Examples []string `json:"examples,omitempty"` // a few package names
}

// Violation is a package whose licenses the policy does not allow.
type Violation struct {
	Package  string   `json:"package"`
	Version  string   `json:"version"`
	Type     string   `json:"type"`
	Licenses []string `json:"licenses"`
	Reason   string   `json:"reason"`
}

// Summary is the license view of an SBOM.
type Summary struct {
	Licenses     []Entry `json:"licenses"`
	Unlicensed   int     `json:"packagesWithoutLicense"`
	Unrecognised int     `json:"unrecognisedLicenses"` // distinct license names that are not SPDX
	// Packages with license text that could not be identified; syft records
	// such text by its hash (sha256:…), which is not a name worth listing.
	UnidentifiedText int            `json:"packagesWithUnidentifiedText"`
	ByCategory       map[string]int `json:"packagesByCategory"`
	Policy           string         `json:"policy,omitempty"` // path of the policy evaluated
	Violations       []Violation    `json:"violations,omitempty"`
}

// Summarise builds the license inventory and, if policyPath is set,
// evaluates the policy (grant's allow-list format). Run NormalizeSBOM first
// so that Debian and free-text license names are grouped under SPDX IDs.
func Summarise(s *sbom.SBOM, policyPath string) (*Summary, error) {
	out := &Summary{ByCategory: map[string]int{}}
	type acc struct {
		Entry
		pkgs    map[string]bool
		aliases map[string]bool
	}
	byKey := map[string]*acc{}
	for _, p := range s.Artifacts.Packages.Sorted() {
		ls := p.Licenses.ToSlice()
		if len(ls) == 0 {
			out.Unlicensed++
			continue
		}
		pkgKey := string(p.ID())
		cats := map[string]bool{}
		unidentified := false
		for _, l := range ls {
			if l.SPDXExpression == "" && strings.HasPrefix(l.Value, "sha256:") {
				unidentified = true
				cats["unknown"] = true
				continue
			}
			for _, id := range components(l) {
				a := byKey[id]
				if a == nil {
					spdx := l.SPDXExpression != ""
					a = &acc{Entry: Entry{License: id, SPDX: spdx}, pkgs: map[string]bool{}, aliases: map[string]bool{}}
					if spdx {
						a.Category = Category(id)
					} else {
						a.Category = "unknown"
					}
					byKey[id] = a
				}
				if l.SPDXExpression != "" && l.Value != "" && l.Value != id && l.Value != l.SPDXExpression {
					a.aliases[l.Value] = true
				}
				if !a.pkgs[pkgKey] {
					a.pkgs[pkgKey] = true
					if len(a.Examples) < 5 && !slices.Contains(a.Examples, p.Name) {
						a.Examples = append(a.Examples, p.Name)
					}
				}
				cats[a.Category] = true
			}
		}
		if unidentified {
			out.UnidentifiedText++
		}
		for c := range cats {
			out.ByCategory[c]++
		}
	}
	for _, a := range byKey {
		a.Packages = len(a.pkgs)
		for al := range a.aliases {
			a.Aliases = append(a.Aliases, al)
		}
		sort.Strings(a.Aliases)
		if !a.SPDX {
			out.Unrecognised++
		}
		out.Licenses = append(out.Licenses, a.Entry)
	}
	sort.Slice(out.Licenses, func(i, j int) bool {
		a, b := out.Licenses[i], out.Licenses[j]
		if a.SPDX != b.SPDX {
			return a.SPDX // recognised licenses first
		}
		if a.Packages != b.Packages {
			return a.Packages > b.Packages
		}
		return a.License < b.License
	})
	c := grant.Case{SBOMS: []sbom.SBOM{*s}}

	if policyPath == "" {
		return out, nil
	}
	policy, err := grant.LoadPolicyFromFile(policyPath)
	if err != nil {
		return nil, err
	}
	out.Policy = policyPath
	res, err := c.Evaluate(policy)
	if err != nil {
		return nil, err
	}
	for _, d := range res.DeniedPackages {
		v := Violation{Package: d.Package.Name, Version: d.Package.Version, Type: d.Package.Type, Reason: d.Reason}
		for _, l := range d.DeniedLicenses {
			v.Licenses = append(v.Licenses, l.String())
		}
		out.Violations = append(out.Violations, v)
	}
	return out, nil
}

// components splits a license into the individual licenses it mentions: an
// SPDX expression "MIT OR Apache-2.0" mentions two. Exceptions stay attached
// ("GPL-2.0-only WITH Classpath-exception-2.0").
func components(l pkg.License) []string {
	if l.SPDXExpression == "" {
		return []string{strings.TrimSpace(l.Value)}
	}
	expr := strings.NewReplacer("(", " ", ")", " ").Replace(l.SPDXExpression)
	var out []string
	for _, or := range strings.Split(expr, " OR ") {
		for _, and := range strings.Split(or, " AND ") {
			if id := strings.TrimSpace(and); id != "" && !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}
