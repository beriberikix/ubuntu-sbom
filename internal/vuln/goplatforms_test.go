package vuln

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/match"
	grypePkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func testVulnDB(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, body := range entries {
		f, _ := w.Create(name)
		f.Write([]byte(body))
	}
	w.Close()
	return b.Bytes()
}

func TestParseGoVulnDB(t *testing.T) {
	g, err := parseGoVulnDB(testVulnDB(t, map[string]string{
		"index/db.json":        `{}`,
		"ID/GO-2022-0533.json": `{"id":"GO-2022-0533","aliases":["CVE-2022-29804"],"affected":[{"ecosystem_specific":{"imports":[{"path":"path/filepath","goos":["windows"]}]}}]}`,
		// one import everywhere: not restricted
		"ID/GO-2023-0001.json": `{"id":"GO-2023-0001","affected":[{"ecosystem_specific":{"imports":[{"path":"os","goos":["windows"]},{"path":"net"}]}}]}`,
		// no import data: not restricted
		"ID/GO-2023-0002.json": `{"id":"GO-2023-0002","affected":[{}]}`,
		"ID/GO-2023-0003.json": `{"id":"GO-2023-0003","affected":[{"ecosystem_specific":{"imports":[{"path":"os","goos":["darwin","windows"]}]}}]}`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Advisory) != 2 || strings.Join(g.Advisory["GO-2023-0003"], ",") != "darwin,windows" {
		t.Errorf("advisories = %v", g.Advisory)
	}
	if id, goos := g.goos("CVE-2022-29804"); id != "GO-2022-0533" || goos[0] != "windows" {
		t.Errorf("alias lookup = %s %v", id, goos)
	}
}

func goMatch(id, goos string, related ...string) match.Match {
	md := grypePkg.GolangBinMetadata{}
	if goos != "" {
		md.BuildSettings = syftPkg.KeyValues{{Key: "GOOS", Value: goos}}
	}
	v := vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: id}}
	for _, r := range related {
		v.RelatedVulnerabilities = append(v.RelatedVulnerabilities, vulnerability.Reference{ID: r})
	}
	return match.Match{Vulnerability: v, Package: grypePkg.Package{ID: grypePkg.ID(id + goos), Name: "stdlib", Type: syftPkg.GoModulePkg, Metadata: md}}
}

func TestDropOtherPlatforms(t *testing.T) {
	g := &goPlatforms{Advisory: map[string][]string{"GO-2022-0533": {"windows"}}, Aliases: map[string]string{"CVE-2022-29804": "GO-2022-0533", "GHSA-xxxx": "GO-2022-0533"}}
	deb := match.Match{Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: "CVE-2022-29804"}}, Package: grypePkg.Package{ID: "deb", Type: syftPkg.DebPkg}}
	kept, ignored := dropOtherPlatforms([]match.Match{
		goMatch("GO-2022-0533", ""),                   // linux by default: dropped
		goMatch("GHSA-xxxx", "linux"),                 // through an alias: dropped
		goMatch("GO-2022-0533", "windows"),            // a Windows binary: kept
		goMatch("GO-2024-1111", ""),                   // not OS-specific: kept
		goMatch("GO-2024-2222", "", "CVE-2022-29804"), // related ID is OS-specific: dropped
		deb, // not Go: kept
	}, g)
	if len(kept) != 3 || len(ignored) != 3 {
		t.Fatalf("kept %d, ignored %d", len(kept), len(ignored))
	}
	if r := ignored[0].AppliedIgnoreRules[0].Reason; r != "GO-2022-0533 affects only windows; the binary is built for linux" {
		t.Errorf("reason = %q", r)
	}
	if k, _ := dropOtherPlatforms([]match.Match{goMatch("GO-2022-0533", "")}, nil); len(k) != 1 {
		t.Error("no table must keep everything")
	}
}
