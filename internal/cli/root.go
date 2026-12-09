// Package cli implements the ubuntu-sbom command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/anchore/go-logger"
	logrusadapter "github.com/anchore/go-logger/adapter/logrus"
	"github.com/anchore/grype/grype"
	"github.com/anchore/syft/syft"
	"github.com/spf13/cobra"

	"github.com/beriberikix/ubuntu-sbom/internal/platform"
	"github.com/beriberikix/ubuntu-sbom/internal/version"
	"github.com/beriberikix/ubuntu-sbom/internal/vuln"
)

// ErrPolicy is returned when a scan succeeded but failed a gate; it maps to
// exit status 2 so CI can tell "found problems" from "could not run".
var ErrPolicy = errors.New("policy check failed")

// Execute runs the CLI and returns the process exit code.
func Execute(ctx context.Context) int {
	err := newRoot().ExecuteContext(ctx)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrPolicy):
		fmt.Fprintln(os.Stderr, "ubuntu-sbom:", err)
		return 2
	default:
		fmt.Fprintln(os.Stderr, "ubuntu-sbom:", err)
		return 1
	}
}

func newRoot() *cobra.Command {
	var quiet, debug bool
	scan := newScanCmd()
	root := &cobra.Command{
		Use:   version.Command() + " [TARGET]",
		Short: "Software bill of materials for Ubuntu systems, snaps, rocks and charms",
		Long: `ubuntu-sbom inventories the software on an Ubuntu Core, Desktop or Server system,
or in a snap, rock, charm or deb, and reports known vulnerabilities and licenses.

Run with no arguments to scan this machine. Everything is detected
automatically: the kind of system, the installed snaps and the Ubuntu
release each of them is built on, and whether Ubuntu Pro fixes apply.`,
		Example: strings.ReplaceAll(`  ubuntu-sbom                      # scan this machine
  ubuntu-sbom serve                # scan and browse results at http://localhost:8099
  ubuntu-sbom ./my-app_1.0_amd64.snap
  ubuntu-sbom ./my-rock_1.0_amd64.rock --fail-on high`, "ubuntu-sbom", version.Command()),
		Args:          cobra.MaximumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			level := slog.LevelInfo
			var w io.Writer = os.Stderr
			if quiet {
				w = io.Discard
			}
			if debug {
				level = slog.LevelDebug
				enableEngineLogs()
			}
			slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level, ReplaceAttr: dropTime})))
		},
		// Bare invocation behaves as "scan".
		RunE: scan.RunE,
	}
	root.Flags().AddFlagSet(scan.Flags())
	root.PersistentFlags().BoolVarP(&quiet, "quiet", "q", false, "only print the summary")
	root.PersistentFlags().BoolVar(&debug, "debug", false, "log scanning and matching details")
	_ = root.PersistentFlags().MarkHidden("debug")
	root.AddCommand(scan, newServeCmd(), newDBCmd(), newVersionCmd())
	return root
}

// enableEngineLogs routes the scanning and matching engines' own logs to
// stderr. Their debug level is per-file and can run to gigabytes on a full
// system, so info is used.
func enableEngineLogs() {
	l, err := logrusadapter.New(logrusadapter.Config{EnableConsole: true, Level: logger.InfoLevel})
	if err != nil {
		return
	}
	syft.SetLogger(l)
	grype.SetLogger(l)
}

func dropTime(_ []string, a slog.Attr) slog.Attr {
	if a.Key == slog.TimeKey {
		return slog.Attr{}
	}
	return a
}

func newScanCmd() *cobra.Command {
	var (
		o         runOptions
		failOn    string
		onlyFixed bool
		sarifPath string
	)
	cmd := &cobra.Command{
		Use:   "scan [TARGET]",
		Short: "Scan this machine or an artifact and write a report bundle",
		Long: `Scan writes a report bundle to a directory:

  sbom.spdx.json         SPDX 2.3 SBOM
  sbom.cdx.json          CycloneDX SBOM
  vulnerabilities.json   vulnerability matches (unless --no-vulns)
  report.json            what was scanned, where, by which build, and a summary

TARGET may be omitted (this machine), or be a .snap, .rock, .charm or .deb
file, an unpacked snap or prime/ directory, a mounted root filesystem, any
other directory, or an image reference prefixed with registry:, docker: or
oci-archive:.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				o.Input = args[0]
			}
			if o.Release != "" {
				r, ok := platform.ParseRelease(o.Release)
				if !ok {
					return fmt.Errorf("--release %q: expected an Ubuntu release such as 24.04 or noble", o.Release)
				}
				o.Release = r
			}
			if failOn != "" && vuln.SeverityRank(failOn) == 0 {
				return fmt.Errorf("--fail-on must be one of %s", strings.Join(vuln.Severities, ", "))
			}
			if failOn != "" && o.NoVulns {
				return errors.New("--fail-on needs vulnerability checking; drop --no-vulns")
			}
			res, err := run(cmd.Context(), o)
			if err != nil {
				return err
			}
			if sarifPath != "" && res.Vulns != nil {
				b, err := res.Vulns.SARIF()
				if err != nil {
					return err
				}
				if err := os.WriteFile(sarifPath, b, 0o644); err != nil {
					return err
				}
			}
			printSummary(cmd.OutOrStdout(), res, failOn, onlyFixed)
			gateErr := gate(res, failOn, onlyFixed)
			if err := githubIntegration(res, failOn, onlyFixed, sarifPath, gateErr); err != nil {
				slog.Warn("could not write GitHub Actions outputs", "error", err)
			}
			return gateErr
		},
	}
	f := cmd.Flags()
	f.StringVarP(&o.OutputDir, "output", "o", "", "directory for the report bundle (default: ./ubuntu-sbom/<name>-<time>, or ~/ubuntu-sbom/... for the snap)")
	f.StringSliceVar(&o.Formats, "format", nil, "SBOM formats to write: spdx, cyclonedx, syft (default spdx,cyclonedx)")
	f.BoolVar(&o.NoVulns, "no-vulns", false, "do not check for vulnerabilities")
	f.BoolVar(&o.Offline, "offline", false, "use the cached vulnerability database without checking for updates")
	f.BoolVar(&o.ESM, "esm", false, "consider Ubuntu Pro (ESM) fixes even if this machine does not have them enabled")
	f.StringVar(&o.LicensePolicy, "license-policy", "", "license allow-list policy file; violations fail the run")
	f.StringVar(&failOn, "fail-on", "", "exit with status 2 if a vulnerability at or above this severity is found ("+strings.Join(vuln.Severities, ", ")+")")
	f.BoolVar(&onlyFixed, "only-fixed", false, "with --fail-on, only count vulnerabilities that have a fix available")
	f.StringVar(&sarifPath, "sarif", "", "also write vulnerabilities as SARIF to this file (for code scanning)")
	f.BoolVar(&o.IncludeHome, "include-home", false, "system scans: also scan /home and /root")
	f.BoolVar(&o.SkipSnaps, "skip-snaps", false, "system scans: do not look inside installed snaps")
	_ = f.MarkHidden("skip-snaps")
	f.StringSliceVar(&o.Exclude, "exclude", nil, "system scans: extra paths to skip (globs, e.g. /opt/vendor/**)")
	f.StringVar(&o.Release, "release", "", "artifacts: the Ubuntu release they target (e.g. 24.04 or noble), when it can't be worked out")
	return cmd
}

func gate(res *runResult, failOn string, onlyFixed bool) error {
	var reasons []string
	if failOn != "" && res.Vulns != nil {
		if n := len(res.Vulns.AtOrAbove(failOn, onlyFixed)); n > 0 {
			reasons = append(reasons, fmt.Sprintf("%d vulnerabilities at or above %s", n, failOn))
		}
	}
	if failOn != "" && res.Vulns == nil {
		reasons = append(reasons, "vulnerabilities could not be checked")
	}
	if l := res.Report.Licenses; l != nil && len(l.Violations) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d packages violate the license policy", len(l.Violations)))
	}
	if len(reasons) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrPolicy, strings.Join(reasons, "; "))
}

func newDBCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "db", Short: "Manage the cached vulnerability database"}
	cmd.AddCommand(&cobra.Command{
		Use:   "update",
		Short: "Download the latest vulnerability database",
		RunE: func(cmd *cobra.Command, _ []string) error {
			updated, st, err := vuln.UpdateDB(vuln.Options{})
			if err != nil {
				return err
			}
			state := "already current"
			if updated {
				state = "updated"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Vulnerability database %s (built %s) in %s\n", state, st.Built.Format("2006-01-02 15:04 MST"), vuln.DefaultDBDir())
			return nil
		},
	})
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, _ []string) {
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "%s %s", version.Name, version.Version)
			if version.Commit != "" {
				fmt.Fprintf(w, " (%s %s)", version.Commit, version.Date)
			}
			fmt.Fprintln(w)
			for _, m := range []string{"syft", "grype", "grant"} {
				fmt.Fprintf(w, "  %-6s %s\n", m, version.Dependency("github.com/anchore/"+m))
			}
		},
	}
}
