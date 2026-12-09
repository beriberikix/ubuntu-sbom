package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/beriberikix/ubuntu-sbom/internal/platform"
	"github.com/beriberikix/ubuntu-sbom/internal/report"
	"github.com/beriberikix/ubuntu-sbom/internal/version"
	"github.com/beriberikix/ubuntu-sbom/internal/vuln"
)

func describeSubject(r *report.Report) string {
	s := r.Subject
	switch {
	case r.Host != nil:
		return fmt.Sprintf("%s — %s (%s)", s.Name, r.Host.OS.PrettyName, r.Host.Variant)
	case s.Version != "":
		return fmt.Sprintf("%s %s %s", s.Kind, s.Name, s.Version)
	}
	return fmt.Sprintf("%s %s", s.Kind, s.Name)
}

func severityLine(counts map[string]int) string {
	if counts == nil {
		return "not checked"
	}
	var parts []string
	for i := len(vuln.Severities) - 1; i >= 0; i-- {
		s := vuln.Severities[i]
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	if counts["unknown"] > 0 {
		parts = append(parts, fmt.Sprintf("%d unknown", counts["unknown"]))
	}
	if len(parts) == 0 {
		return "none found"
	}
	return strings.Join(parts, ", ")
}

func printSummary(w io.Writer, res *runResult, failOn string, onlyFixed bool) {
	r := res.Report
	fmt.Fprintf(w, "\n%s\n", describeSubject(r))
	if r.Host != nil && r.Host.Pro.Attached {
		fmt.Fprintf(w, "  Ubuntu Pro:       attached (%s)\n", strings.Join(r.Host.Pro.Services, ", "))
	}

	types := make([]string, 0, len(r.Summary.ByType))
	for t := range r.Summary.ByType {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return r.Summary.ByType[types[i]] > r.Summary.ByType[types[j]] })
	var tparts []string
	for _, t := range types {
		tparts = append(tparts, fmt.Sprintf("%d %s", r.Summary.ByType[t], t))
	}
	fmt.Fprintf(w, "  Packages:         %d (%s)\n", r.Summary.Packages, strings.Join(tparts, ", "))
	if r.Summary.Snaps > 0 {
		fmt.Fprintf(w, "  Snaps:            %d\n", r.Summary.Snaps)
	}
	fmt.Fprintf(w, "  Vulnerabilities:  %s\n", severityLine(r.Summary.Vulnerabilities))
	if r.Summary.Vulnerabilities != nil {
		fmt.Fprintf(w, "  Fixable:          %d%s\n", r.Summary.Fixable, fixHint(r))
	}
	if n := r.Summary.InactiveKernelFindings; n > 0 {
		fmt.Fprintf(w, "  Old kernels:      %d findings are in kernels that are installed but not running (sudo apt autoremove)\n", n)
	}
	if r.Licenses != nil {
		l := r.Licenses
		var cats []string
		for _, c := range []string{"permissive", "weak-copyleft", "copyleft", "network-copyleft", "public-domain", "unknown"} {
			if n := l.ByCategory[c]; n > 0 {
				cats = append(cats, fmt.Sprintf("%d %s", n, c))
			}
		}
		fmt.Fprintf(w, "  Licenses:         %d recognised (packages: %s)\n", len(l.Licenses)-l.Unrecognised, strings.Join(cats, ", "))
		fmt.Fprintf(w, "                    %d packages declare none; %d names not recognised; %d packages have unidentified license text\n", l.Unlicensed, l.Unrecognised, l.UnidentifiedText)
	}

	if res.Vulns != nil {
		var top []vuln.Issue
		for _, is := range res.Vulns.Issues() {
			if vuln.SeverityRank(is.Severity) >= vuln.SeverityRank("high") && !is.InactiveKernel {
				top = append(top, is)
			}
		}
		if len(top) > 0 {
			fmt.Fprintf(w, "\n  Most important (%d high or critical, grouped by source package):\n", len(top))
			for i, is := range top {
				if i == 10 {
					fmt.Fprintf(w, "    … see vulnerabilities in the report, or run %s serve\n", version.Command())
					break
				}
				fmt.Fprintf(w, "    %-9s %-20s %s\n", is.Severity, is.ID, issueLine(is))
			}
		}
	}
	if r.Licenses != nil && len(r.Licenses.Violations) > 0 {
		fmt.Fprintf(w, "\n  License policy violations:\n")
		for i, v := range r.Licenses.Violations {
			if i == 10 {
				fmt.Fprintf(w, "    … and %d more\n", len(r.Licenses.Violations)-10)
				break
			}
			fmt.Fprintf(w, "    %s %s: %s\n", v.Package, v.Version, strings.Join(v.Licenses, ", "))
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "  note: %s\n", n)
	}
	fmt.Fprintf(w, "\n  Report written to %s\n", res.Dir)
	if r.Provenance == nil {
		fmt.Fprintf(w, "  Browse it with:   %s serve --report %s\n", version.Command(), res.Dir)
	}
	fmt.Fprintln(w)
}

func fixHint(r *report.Report) string {
	by := r.Summary.FixableBy
	if r.Summary.Fixable == 0 || by == nil {
		return ""
	}
	var parts []string
	if n := by["os"]; n > 0 {
		if r.Host != nil {
			parts = append(parts, fmt.Sprintf("%d in Ubuntu packages: sudo apt upgrade", n))
		} else {
			parts = append(parts, fmt.Sprintf("%d in Ubuntu packages: rebuild", n))
		}
	}
	if n := by["snaps"]; n > 0 {
		switch {
		case r.Host != nil && r.Host.Variant == platform.Core:
			// On Core the OS itself (kernel, base, snapd, gadget) ships as
			// snaps: fixes arrive as revisions, usually already published.
			parts = append(parts, fmt.Sprintf("%d inside snaps: sudo snap refresh (fixes to the kernel, base and snapd ship as new revisions)", n))
		case r.Host != nil:
			parts = append(parts, fmt.Sprintf("%d inside snaps: sudo snap refresh, or new revisions from their publishers", n))
		default:
			parts = append(parts, fmt.Sprintf("%d inside snaps: need new revisions from their publishers", n))
		}
	}
	if n := by["other"]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d in software installed outside packages", n))
	}
	return "\n                    " + strings.Join(parts, "\n                    ")
}

func issueLine(is vuln.Issue) string {
	var b strings.Builder
	b.WriteString(is.Package + " " + is.Version)
	if len(is.Packages) > 1 {
		fmt.Fprintf(&b, " (%d packages)", len(is.Packages))
	}
	if is.Snap != "" {
		b.WriteString(" in snap " + is.Snap)
	}
	if is.FixState == "fixed" && len(is.FixVersions) > 0 {
		b.WriteString(" — fixed in " + strings.Join(is.FixVersions, ", "))
	} else {
		b.WriteString(" — no fix yet")
	}
	if is.KEV {
		b.WriteString(" [known exploited]")
	}
	return b.String()
}

// githubIntegration publishes outputs and a job summary when running in
// GitHub Actions. It is a no-op elsewhere.
func githubIntegration(res *runResult, failOn string, onlyFixed bool, sarif string, gateErr error) error {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return nil
	}
	r := res.Report
	if path := os.Getenv("GITHUB_OUTPUT"); path != "" {
		abs, _ := filepath.Abs(res.Dir)
		out := map[string]string{
			"report-dir": abs,
			"report":     filepath.Join(abs, "report.json"),
			"packages":   fmt.Sprint(r.Summary.Packages),
		}
		for _, f := range r.Files {
			switch f.Format {
			case "spdx":
				out["spdx"] = filepath.Join(abs, f.Path)
			case "cyclonedx":
				out["cyclonedx"] = filepath.Join(abs, f.Path)
			case "syft":
				out["syft"] = filepath.Join(abs, f.Path)
			}
		}
		if sarif != "" {
			out["sarif"], _ = filepath.Abs(sarif)
		}
		for _, s := range vuln.Severities {
			out[s] = fmt.Sprint(r.Summary.Vulnerabilities[s])
		}
		if err := appendKV(path, out); err != nil {
			return err
		}
	}
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		writeMarkdown(f, res, failOn, onlyFixed, gateErr)
	}
	return nil
}

func appendKV(path string, kv map[string]string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, err := fmt.Fprintf(f, "%s=%s\n", k, kv[k]); err != nil {
			return err
		}
	}
	return nil
}

func writeMarkdown(w io.Writer, res *runResult, failOn string, onlyFixed bool, gateErr error) {
	r := res.Report
	status := "✅"
	if gateErr != nil {
		status = "❌"
	}
	fmt.Fprintf(w, "### %s SBOM: %s\n\n", status, describeSubject(r))
	fmt.Fprintf(w, "| | |\n|---|---|\n")
	fmt.Fprintf(w, "| Packages | %d |\n", r.Summary.Packages)
	if r.Summary.Snaps > 0 {
		fmt.Fprintf(w, "| Snaps | %d |\n", r.Summary.Snaps)
	}
	fmt.Fprintf(w, "| Vulnerabilities | %s |\n", severityLine(r.Summary.Vulnerabilities))
	if r.Summary.Vulnerabilities != nil {
		fmt.Fprintf(w, "| Fixable | %d |\n", r.Summary.Fixable)
	}
	if r.Licenses != nil {
		fmt.Fprintf(w, "| Licenses | %d recognised, %d unrecognised names |\n", len(r.Licenses.Licenses)-r.Licenses.Unrecognised, r.Licenses.Unrecognised)
	}
	if d := r.Subject.Digests["sha3-384"]; d != "" {
		fmt.Fprintf(w, "| sha3-384 | `%s` |\n", d)
	} else if d := r.Subject.Digests["sha256"]; d != "" {
		fmt.Fprintf(w, "| sha256 | `%s` |\n", d)
	}
	if failOn != "" {
		gateDesc := "≥ " + failOn
		if onlyFixed {
			gateDesc += " (fixable only)"
		}
		fmt.Fprintf(w, "| Gate | %s |\n", gateDesc)
	}
	fmt.Fprintln(w)
	if res.Vulns != nil {
		var top []vuln.Issue
		for _, is := range res.Vulns.Issues() {
			if vuln.SeverityRank(is.Severity) >= vuln.SeverityRank("high") {
				top = append(top, is)
			}
		}
		if len(top) > 0 {
			fmt.Fprintf(w, "<details><summary>High and critical vulnerabilities (%d)</summary>\n\n", len(top))
			fmt.Fprintf(w, "| Severity | ID | Package | Version | Fix |\n|---|---|---|---|---|\n")
			for i, is := range top {
				if i == 50 {
					fmt.Fprintf(w, "\n%d more in the uploaded report.\n", len(top)-50)
					break
				}
				fix := ""
				if is.FixState == "fixed" {
					fix = strings.Join(is.FixVersions, ", ")
				}
				fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", is.Severity, is.ID, is.Package, is.Version, fix)
			}
			fmt.Fprintf(w, "\n</details>\n\n")
		}
	}
	if gateErr != nil {
		fmt.Fprintf(w, "> %s\n\n", gateErr)
	}
}
