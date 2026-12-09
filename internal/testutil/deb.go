// Package testutil builds test inputs.
package testutil

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"sort"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// Deb describes a .deb to build: its control file and the files it
// installs (path -> content; a value starting "->" makes a symlink).
type Deb struct {
	Control string
	Files   map[string]string
	// Zstd compresses the members with zstd, as recent Ubuntu does;
	// otherwise gzip.
	Zstd bool
}

// Write builds the .deb at path.
func (d Deb) Write(t testing.TB, path string) {
	t.Helper()
	ctl := tarball(t, map[string]string{"./control": d.Control}, d.Zstd)
	data := tarball(t, d.Files, d.Zstd)
	ext := ".gz"
	if d.Zstd {
		ext = ".zst"
	}
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	member := func(name string, body []byte) {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, 0, 0, 0, "100644", len(body))
		b.Write(body)
		if len(body)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member("control.tar"+ext, ctl)
	member("data.tar"+ext, data)
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func tarball(t testing.TB, files map[string]string, useZstd bool) []byte {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	dirs := map[string]bool{}
	for _, n := range names {
		// parent directories first, as dpkg-deb writes them
		for i := 2; i < len(n); i++ {
			if n[i] == '/' && !dirs[n[:i+1]] {
				dirs[n[:i+1]] = true
				_ = tw.WriteHeader(&tar.Header{Name: n[:i+1], Typeflag: tar.TypeDir, Mode: 0o755})
			}
		}
		c := files[n]
		if len(c) > 2 && c[:2] == "->" {
			_ = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeSymlink, Linkname: c[2:], Mode: 0o777})
			continue
		}
		_ = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(c))})
		_, _ = tw.Write([]byte(c))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if useZstd {
		w, _ := zstd.NewWriter(&out)
		_, _ = w.Write(raw.Bytes())
		w.Close()
	} else {
		w := gzip.NewWriter(&out)
		_, _ = w.Write(raw.Bytes())
		w.Close()
	}
	return out.Bytes()
}
