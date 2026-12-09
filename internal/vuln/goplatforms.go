package vuln

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/anchore/grype/grype/match"
	grypePkg "github.com/anchore/grype/grype/pkg"
)

// Go's vulnerability database says, per advisory, which operating systems
// the vulnerable code is built for (filepath.Clean's Windows path handling,
// say). Grype's database does not keep that, so a Windows-only advisory is
// reported against every Linux binary of an affected Go version. This file
// keeps the OS restrictions in a small table next to grype's database and
// drops those findings, recording them as ignored with the reason.

const (
	goVulnDBURL       = "https://vuln.go.dev/vulndb.zip"
	goPlatformsFile   = "go-platforms.json"
	goPlatformsMaxAge = 24 * time.Hour
)

// goPlatforms maps advisory IDs and their aliases (CVE, GHSA) to the
// operating systems an OS-specific Go advisory affects.
type goPlatforms struct {
	Fetched  time.Time           `json:"fetched"`
	Advisory map[string][]string `json:"advisories"` // GO-ID -> goos
	Aliases  map[string]string   `json:"aliases"`    // CVE/GHSA -> GO-ID
}

func (g *goPlatforms) goos(ids ...string) (string, []string) {
	for _, id := range ids {
		if a, ok := g.Aliases[id]; ok {
			id = a
		}
		if os, ok := g.Advisory[id]; ok {
			return id, os
		}
	}
	return "", nil
}

// loadGoPlatforms reads the table, refreshing it first when online and it
// is missing or a day old. Failures leave matching as it was, with a
// warning: the table only removes findings.
func loadGoPlatforms(dir string, offline bool) *goPlatforms {
	path := filepath.Join(dir, goPlatformsFile)
	cached := readGoPlatforms(path)
	if offline || (cached != nil && time.Since(cached.Fetched) < goPlatformsMaxAge) {
		return cached
	}
	if fresh := refreshGoPlatforms(dir); fresh != nil {
		return fresh
	}
	return cached
}

// refreshGoPlatforms downloads the table and stores it in dir.
func refreshGoPlatforms(dir string) *goPlatforms {
	fresh, err := fetchGoPlatforms(goVulnDBURL)
	if err != nil {
		slog.Warn("could not update Go advisory platforms; OS-specific Go advisories may be reported for Linux binaries", "error", err)
		return nil
	}
	if b, err := json.Marshal(fresh); err == nil {
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, goPlatformsFile), b, 0o644)
	}
	return fresh
}

func readGoPlatforms(path string) *goPlatforms {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var g goPlatforms
	if json.Unmarshal(b, &g) != nil {
		return nil
	}
	return &g
}

func fetchGoPlatforms(url string) (*goPlatforms, error) {
	c := &http.Client{Timeout: 2 * time.Minute}
	resp, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, err
	}
	return parseGoVulnDB(b)
}

// osvEntry is the part of an OSV record (Go's flavour) used here.
type osvEntry struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Affected []struct {
		EcosystemSpecific struct {
			Imports []struct {
				GOOS []string `json:"goos"`
			} `json:"imports"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

func parseGoVulnDB(zipped []byte) (*goPlatforms, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		return nil, err
	}
	g := &goPlatforms{Fetched: time.Now().UTC(), Advisory: map[string][]string{}, Aliases: map[string]string{}}
	for _, f := range zr.File {
		if !strings.HasPrefix(f.Name, "ID/") || !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		var e osvEntry
		err = json.NewDecoder(r).Decode(&e)
		r.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		if goos := restrictedGOOS(e); goos != nil {
			g.Advisory[e.ID] = goos
			for _, a := range e.Aliases {
				g.Aliases[a] = e.ID
			}
		}
	}
	if len(zr.File) == 0 {
		return nil, fmt.Errorf("empty Go vulnerability database")
	}
	return g, nil
}

// restrictedGOOS returns the operating systems an advisory is limited to,
// or nil when any part of it applies everywhere.
func restrictedGOOS(e osvEntry) []string {
	var goos []string
	imports := 0
	for _, a := range e.Affected {
		for _, imp := range a.EcosystemSpecific.Imports {
			imports++
			if len(imp.GOOS) == 0 {
				return nil
			}
			for _, o := range imp.GOOS {
				if !slices.Contains(goos, o) {
					goos = append(goos, o)
				}
			}
		}
	}
	if imports == 0 {
		return nil
	}
	slices.Sort(goos)
	return goos
}

// binaryGOOS is the operating system a Go binary was built for.
func binaryGOOS(p grypePkg.Package) string {
	if m, ok := p.Metadata.(grypePkg.GolangBinMetadata); ok {
		for _, kv := range m.BuildSettings {
			if kv.Key == "GOOS" && kv.Value != "" {
				return kv.Value
			}
		}
	}
	return "linux" // what ubuntu-sbom scans
}

// dropOtherPlatforms removes Go findings whose advisory affects only other
// operating systems than the binary's, returning the kept matches and the
// removed ones as ignored matches.
func dropOtherPlatforms(ms []match.Match, g *goPlatforms) ([]match.Match, []match.IgnoredMatch) {
	if g == nil {
		return ms, nil
	}
	var kept []match.Match
	var ignored []match.IgnoredMatch
	for _, m := range ms {
		if string(m.Package.Type) != "go-module" {
			kept = append(kept, m)
			continue
		}
		ids := []string{m.Vulnerability.ID}
		for _, r := range m.Vulnerability.RelatedVulnerabilities {
			ids = append(ids, r.ID)
		}
		adv, goos := g.goos(ids...)
		target := binaryGOOS(m.Package)
		if goos == nil || slices.Contains(goos, target) {
			kept = append(kept, m)
			continue
		}
		ignored = append(ignored, match.IgnoredMatch{Match: m, AppliedIgnoreRules: []match.IgnoreRule{{
			Vulnerability: m.Vulnerability.ID,
			Reason:        fmt.Sprintf("%s affects only %s; the binary is built for %s", adv, strings.Join(goos, ", "), target),
		}}})
	}
	return kept, ignored
}
