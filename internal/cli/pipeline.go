package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/anchore/syft/syft/sbom"

	"github.com/beriberikix/ubuntu-sbom/internal/licenses"
	"github.com/beriberikix/ubuntu-sbom/internal/platform"
	"github.com/beriberikix/ubuntu-sbom/internal/report"
	"github.com/beriberikix/ubuntu-sbom/internal/scan"
	"github.com/beriberikix/ubuntu-sbom/internal/target"
	"github.com/beriberikix/ubuntu-sbom/internal/vuln"
)

// runOptions is everything a run can be told. Most users set none of it.
type runOptions struct {
	Input         string
	OutputDir     string
	Formats       []string
	NoVulns       bool
	Offline       bool
	ESM           bool
	LicensePolicy string
	IncludeHome   bool
	SkipSnaps     bool
	Exclude       []string
	Release       string // Ubuntu release an artifact targets ("" = work it out)
}

type runResult struct {
	Report *report.Report
	SBOM   *sbom.SBOM
	Vulns  *vuln.Result
	Dir    string
}

// run is the pipeline shared by every mode: prepare, scan, match, evaluate,
// write the bundle.
func run(ctx context.Context, o runOptions) (*runResult, error) {
	work, err := os.MkdirTemp("", "ubuntu-sbom-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)

	t, err := target.Prepare(o.Input, work)
	if err != nil {
		return nil, err
	}
	defer t.Close()

	var host *platform.Host
	if t.Subject.Kind == target.System && t.Path == "" {
		host = platform.Detect(platform.Options{})
		slog.Info("detected platform", "variant", host.Variant, "release", host.UbuntuRelease, "snaps", len(host.Snaps), "why", strings.Join(host.Signals, "; "))
		if os.Geteuid() != 0 {
			slog.Info("not running as root: some files and snap store metadata will be unreadable (use sudo for a complete inventory)")
		}
	}

	start := time.Now()
	so := scan.Options{Host: host, IncludeHome: o.IncludeHome, SkipSnaps: o.SkipSnaps, Exclude: o.Exclude, Release: o.Release}
	if report.DetectProvenance() != nil {
		// In CI, an artifact was most likely built for the release of the
		// machine building it. Used only when nothing better is known.
		so.BuildRelease = platform.LocalRelease()
	}
	res, err := scan.Run(ctx, t, so)
	if err != nil {
		return nil, fmt.Errorf("scan failed: %w", err)
	}
	slog.Info("catalogued packages", "count", res.SBOM.Artifacts.Packages.PackageCount(), "took", time.Since(start).Round(time.Second))

	var v *vuln.Result
	if !o.NoVulns {
		v, err = vuln.Match(ctx, res, vuln.Options{Offline: o.Offline, ESM: o.ESM})
		if err != nil {
			// An SBOM is still useful without vulnerability data.
			res.Notes = append(res.Notes, "vulnerabilities not checked: "+err.Error())
			slog.Warn("vulnerability matching skipped", "error", err)
			v = nil
		}
	}

	l, err := licenses.Summarise(res.SBOM, o.LicensePolicy)
	if err != nil {
		return nil, fmt.Errorf("license evaluation: %w", err)
	}

	scan.StripSymbols(res.SBOM)
	r := report.New(res, v, l)
	dir := o.OutputDir
	if dir == "" {
		dir = defaultOutputDir(r)
	}
	if err := report.Write(dir, r, res.SBOM, o.Formats, v); err != nil {
		return nil, confinementHint(err, dir)
	}
	return &runResult{Report: r, SBOM: res.SBOM, Vulns: v, Dir: dir}, nil
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// defaultOutputDir puts reports somewhere the user will find them: their
// real home when running as a snap, otherwise the working directory.
func defaultOutputDir(r *report.Report) string {
	base := "ubuntu-sbom"
	if home := os.Getenv("SNAP_REAL_HOME"); home != "" {
		base = filepath.Join(home, "ubuntu-sbom")
		if os.MkdirAll(base, 0o755) != nil {
			base = filepath.Join(os.Getenv("SNAP_USER_COMMON"), "reports")
		}
	}
	name := unsafeChars.ReplaceAllString(r.Subject.Name, "_")
	if name == "" {
		name = string(r.Subject.Kind)
	}
	return filepath.Join(base, name+"-"+r.GeneratedAt.Format("20060102-150405"))
}

// confinementHint explains a permission error writing the report from
// inside the snap, where only some paths are writable.
func confinementHint(err error, dir string) error {
	if !errors.Is(err, fs.ErrPermission) || os.Getenv("SNAP_NAME") == "" {
		return err
	}
	home, _ := os.UserHomeDir()
	if real := os.Getenv("SNAP_REAL_HOME"); real != "" {
		home = real
	}
	hint := "the snap can write to $SNAP_USER_COMMON (the default, " + os.Getenv("SNAP_USER_COMMON") + ")"
	if home != "" && (dir == home || strings.HasPrefix(dir, home+"/")) && !strings.HasPrefix(dir, home+"/.") {
		hint = "to write to your home directory, connect the home interface: sudo snap connect " + os.Getenv("SNAP_NAME") + ":home (Ubuntu Core does not connect it automatically); or " + hint
	} else if strings.HasPrefix(dir, "/media/") || strings.HasPrefix(dir, "/mnt/") || strings.HasPrefix(dir, "/run/media/") {
		hint = "to write to removable media, connect: sudo snap connect " + os.Getenv("SNAP_NAME") + ":removable-media; or " + hint
	} else {
		hint = "snap confinement does not allow writing to " + dir + "; " + hint + ", your home directory or removable media"
	}
	return fmt.Errorf("%w\n  %s", err, hint)
}
