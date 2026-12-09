package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/adrg/xdg"
	"github.com/spf13/cobra"

	"github.com/beriberikix/ubuntu-sbom/internal/report"
	"github.com/beriberikix/ubuntu-sbom/internal/web"
)

// DefaultListen is loopback-only: the page describes the whole machine.
const DefaultListen = "127.0.0.1:8099"

// stateDir is where serve keeps its report history.
func stateDir() string {
	if os.Getenv("SNAP_NAME") != "" {
		if os.Geteuid() == 0 {
			return filepath.Join(os.Getenv("SNAP_COMMON"), "reports")
		}
		return filepath.Join(os.Getenv("SNAP_USER_COMMON"), "reports")
	}
	return filepath.Join(xdg.StateHome, "ubuntu-sbom", "reports")
}

func newServeCmd() *cobra.Command {
	var (
		listen     string
		reportPath string
		every      time.Duration
		keep       int
		o          runOptions
	)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Scan this machine and browse the results in a web browser",
		Long: `Serve scans this machine (unless it has been scanned before) and serves the
results at http://localhost:8099. Past scans are kept so you can compare them.

Use --report to browse bundles written by "ubuntu-sbom scan" or by CI
instead of scanning.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			srv := &web.Server{DataDir: stateDir(), Keep: keep}
			if reportPath != "" {
				srv.DataDir = reportPath
				if _, err := os.Stat(filepath.Join(reportPath, "report.json")); err == nil {
					srv.DataDir = filepath.Dir(filepath.Clean(reportPath))
				}
				srv.Keep = 0 // never delete someone else's bundles
			} else {
				if err := os.MkdirAll(srv.DataDir, 0o755); err != nil {
					return err
				}
				srv.Scan = func(ctx context.Context, dir string) (*report.Report, error) {
					ro := o
					ro.OutputDir = dir
					res, err := run(ctx, ro)
					if err != nil {
						return nil, err
					}
					return res.Report, nil
				}
			}

			host, _, err := net.SplitHostPort(listen)
			if err != nil {
				return fmt.Errorf("--listen: %w", err)
			}
			if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				slog.Warn("serving beyond this machine: the page has no authentication, so restrict access with a firewall or an SSH tunnel", "listen", listen)
				srv.Hosts = append(srv.Hosts, allHostNames(host)...)
			}

			ctx := cmd.Context()
			if srv.Scan != nil && len(srv.Reports()) == 0 {
				_ = srv.StartScan(ctx)
			}
			go srv.Periodic(ctx, every)

			hs := &http.Server{Addr: listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
			go func() {
				<-ctx.Done()
				shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = hs.Shutdown(shutdown)
			}()
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "ubuntu-sbom is serving reports from %s at http://%s/\n", srv.DataDir, displayAddr(ln.Addr()))
			if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&listen, "listen", DefaultListen, "address to listen on")
	f.StringVar(&reportPath, "report", "", "browse existing report bundle(s) at this path instead of scanning")
	f.DurationVar(&every, "rescan-every", 0, "rescan periodically (e.g. 24h); 0 rescans only on request")
	f.IntVar(&keep, "keep", 20, "number of past scans to keep")
	f.BoolVar(&o.IncludeHome, "include-home", false, "also scan /home and /root")
	f.BoolVar(&o.NoVulns, "no-vulns", false, "do not check for vulnerabilities")
	return cmd
}

func displayAddr(a net.Addr) string {
	if t, ok := a.(*net.TCPAddr); ok && t.IP.IsLoopback() {
		return fmt.Sprintf("localhost:%d", t.Port)
	}
	return a.String()
}

// allHostNames lists the names a browser might use to reach a non-loopback
// listener: the bound address, or every local address and the hostname
// when bound to all interfaces.
func allHostNames(host string) []string {
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
		return []string{host}
	}
	out := []string{}
	if h, err := os.Hostname(); err == nil {
		out = append(out, h, h+".local")
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP.String())
		}
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		out = append(out, host)
	}
	return out
}
