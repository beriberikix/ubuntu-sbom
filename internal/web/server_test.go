package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/beriberikix/ubuntu-sbom/internal/report"
)

func newServer(t *testing.T) *Server {
	dir := t.TempDir()
	b := filepath.Join(dir, "20250101T000000Z")
	os.MkdirAll(b, 0o755)
	os.WriteFile(filepath.Join(b, "report.json"), []byte(`{"schema":"ubuntu-sbom.report/v1","generatedAt":"2025-01-01T00:00:00Z","subject":{"kind":"system","name":"x"}}`), 0o644)
	os.WriteFile(filepath.Join(b, "sbom.spdx.json"), []byte(`{}`), 0o644)
	return &Server{DataDir: dir}
}

func do(h http.Handler, method, url, host string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, nil)
	r.Host = host
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHostGuard(t *testing.T) {
	h := newServer(t).Handler()
	if w := do(h, "GET", "/api/reports", "localhost:8099", nil); w.Code != 200 {
		t.Errorf("localhost: %d", w.Code)
	}
	if w := do(h, "GET", "/api/reports", "evil.example:8099", nil); w.Code != http.StatusMisdirectedRequest {
		t.Errorf("rebinding host accepted: %d", w.Code)
	}
}

func TestFiles(t *testing.T) {
	h := newServer(t).Handler()
	if w := do(h, "GET", "/api/reports/latest/files/sbom.spdx.json", "127.0.0.1", nil); w.Code != 200 {
		t.Errorf("download: %d", w.Code)
	}
	for _, bad := range []string{"/api/reports/latest/files/..%2f..%2fetc%2fpasswd", "/api/reports/..%2f/files/report.json", "/api/reports/latest/files/x.txt"} {
		if w := do(h, "GET", bad, "127.0.0.1", nil); w.Code == 200 {
			t.Errorf("%s served", bad)
		}
	}
}

func TestRescanNeedsHeaderAndScanner(t *testing.T) {
	s := newServer(t)
	h := s.Handler()
	if w := do(h, "POST", "/api/scan", "localhost", map[string]string{"X-Ubuntu-SBOM": "1"}); w.Code != http.StatusConflict {
		t.Errorf("read-only server accepted scan: %d", w.Code)
	}
	done := make(chan struct{})
	s.Scan = func(ctx context.Context, dir string) (*report.Report, error) { close(done); return nil, nil }
	if w := do(h, "POST", "/api/scan", "localhost", nil); w.Code != http.StatusForbidden {
		t.Errorf("scan without header: %d", w.Code)
	}
	if w := do(h, "POST", "/api/scan", "localhost", map[string]string{"X-Ubuntu-SBOM": "1"}); w.Code != http.StatusAccepted {
		t.Errorf("scan: %d", w.Code)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("scan did not run")
	}
}
