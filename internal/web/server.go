// Package web serves report bundles to a browser. It is meant for the
// machine's own administrator: it binds to localhost by default, rejects
// requests for other host names (DNS rebinding) and only accepts rescans
// from its own page.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/beriberikix/ubuntu-sbom/internal/report"
)

//go:embed ui
var uiFS embed.FS

// ScanFunc produces a new bundle in dir and returns its report.
type ScanFunc func(ctx context.Context, dir string) (*report.Report, error)

// Server holds the reports and the scan state.
type Server struct {
	DataDir string   // bundles live in DataDir/<report id>/
	Keep    int      // how many bundles to keep
	Scan    ScanFunc // nil serves existing reports only
	Hosts   []string // extra Host header values to accept

	mu        sync.Mutex
	scanning  bool
	startedAt time.Time
	lastErr   string
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	ui, _ := fs.Sub(uiFS, "ui")
	mux.Handle("GET /", http.FileServerFS(ui))
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("GET /api/reports", s.list)
	mux.HandleFunc("GET /api/reports/{id}", s.get)
	mux.HandleFunc("GET /api/reports/{id}/files/{name}", s.file)
	mux.HandleFunc("POST /api/scan", s.rescan)
	return s.guard(mux)
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}
		ok := host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
		for _, h := range s.Hosts {
			ok = ok || host == h
		}
		if !ok {
			http.Error(w, "unexpected host; restart with --listen bound to this address to allow it", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

type stateDoc struct {
	Scanning  bool      `json:"scanning"`
	StartedAt time.Time `json:"startedAt,omitzero"`
	LastError string    `json:"lastError,omitempty"`
	CanScan   bool      `json:"canScan"`
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	doc := stateDoc{Scanning: s.scanning, StartedAt: s.startedAt, LastError: s.lastErr, CanScan: s.Scan != nil}
	s.mu.Unlock()
	writeJSON(w, doc)
}

type listEntry struct {
	ID          string         `json:"id"`
	GeneratedAt time.Time      `json:"generatedAt"`
	Subject     string         `json:"subject"`
	Summary     report.Summary `json:"summary"`
}

// Reports lists bundles, newest first.
func (s *Server) Reports() []*report.Report {
	entries, _ := os.ReadDir(s.DataDir)
	var out []*report.Report
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		r, err := report.Load(filepath.Join(s.DataDir, e.Name()))
		if err != nil {
			continue
		}
		r.ID = e.Name() // the directory name is the addressable id
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GeneratedAt.After(out[j].GeneratedAt) })
	return out
}

func (s *Server) list(w http.ResponseWriter, _ *http.Request) {
	out := []listEntry{}
	for _, r := range s.Reports() {
		out = append(out, listEntry{ID: r.ID, GeneratedAt: r.GeneratedAt, Subject: r.Subject.Name, Summary: r.Summary})
	}
	writeJSON(w, out)
}

func (s *Server) dirFor(id string) (string, bool) {
	if id == "" || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return "", false
	}
	if id == "latest" {
		rs := s.Reports()
		if len(rs) == 0 {
			return "", false
		}
		id = rs[0].ID
	}
	d := filepath.Join(s.DataDir, id)
	_, err := os.Stat(filepath.Join(d, "report.json"))
	return d, err == nil
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	d, ok := s.dirFor(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	http.ServeFile(w, r, filepath.Join(d, "report.json"))
}

func (s *Server) file(w http.ResponseWriter, r *http.Request) {
	d, ok := s.dirFor(r.PathValue("id"))
	name := r.PathValue("name")
	if !ok || name != filepath.Base(name) || !strings.HasSuffix(name, ".json") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeFile(w, r, filepath.Join(d, name))
}

func (s *Server) rescan(w http.ResponseWriter, r *http.Request) {
	// A custom header cannot be sent cross-origin without a preflight,
	// which we never approve: this keeps other sites from triggering scans.
	if r.Header.Get("X-Ubuntu-SBOM") != "1" {
		http.Error(w, "missing X-Ubuntu-SBOM header", http.StatusForbidden)
		return
	}
	if err := s.StartScan(context.WithoutCancel(r.Context())); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// StartScan runs a scan in the background unless one is in progress.
func (s *Server) StartScan(ctx context.Context) error {
	if s.Scan == nil {
		return errors.New("this server only displays existing reports")
	}
	s.mu.Lock()
	if s.scanning {
		s.mu.Unlock()
		return errors.New("a scan is already running")
	}
	s.scanning, s.startedAt, s.lastErr = true, time.Now(), ""
	s.mu.Unlock()

	go func() {
		dir := filepath.Join(s.DataDir, time.Now().UTC().Format("20060102T150405Z"))
		_, err := s.Scan(ctx, dir)
		s.mu.Lock()
		s.scanning = false
		if err != nil {
			s.lastErr = err.Error()
			slog.Error("scan failed", "error", err)
			os.RemoveAll(dir)
		}
		s.mu.Unlock()
		s.prune()
	}()
	return nil
}

func (s *Server) prune() {
	if s.Keep <= 0 {
		return
	}
	rs := s.Reports()
	for _, r := range rs[min(len(rs), s.Keep):] {
		os.RemoveAll(filepath.Join(s.DataDir, r.ID))
	}
}

// Periodic rescans every interval until ctx is done.
func (s *Server) Periodic(ctx context.Context, every time.Duration) {
	if every <= 0 || s.Scan == nil {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = s.StartScan(ctx)
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
