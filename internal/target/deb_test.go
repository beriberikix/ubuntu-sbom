package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beriberikix/ubuntu-sbom/internal/testutil"
)

const helloControl = `Package: hello
Version: 2.10-3~24.04.1
Architecture: amd64
Maintainer: Someone <someone@example.com>
Source: hello (2.10-3)
Installed-Size: 100
Description: example package
 Long description.
`

func TestPrepareDeb(t *testing.T) {
	for _, zst := range []bool{false, true} {
		dir := t.TempDir()
		deb := filepath.Join(dir, "hello_2.10-3~24.04.1_amd64.deb")
		testutil.Deb{Control: helloControl, Zstd: zst, Files: map[string]string{
			"./usr/bin/hello":                 "binary",
			"./usr/share/doc/hello/copyright": "License: GPL-3+\n",
			"./usr/bin/hi":                    "->hello",
			"./usr/lib/abs":                   "->/etc/passwd",
			"./../../escape":                  "nope",
		}}.Write(t, deb)

		tg, err := Prepare(deb, dir)
		if err != nil {
			t.Fatalf("zstd=%v: %v", zst, err)
		}
		s := tg.Subject
		if s.Kind != Deb || s.Name != "hello" || s.Version != "2.10-3~24.04.1" || s.Architectures[0] != "amd64" || len(s.Digests["sha256"]) != 64 {
			t.Errorf("subject = %+v", s)
		}
		if b, _ := os.ReadFile(filepath.Join(tg.Path, "usr/bin/hello")); string(b) != "binary" {
			t.Error("data not extracted")
		}
		if l, _ := os.Readlink(filepath.Join(tg.Path, "usr/bin/hi")); l != "hello" {
			t.Errorf("symlink = %q", l)
		}
		if _, err := os.Stat(filepath.Join(dir, "escape")); err == nil {
			t.Error("../ entry escaped the root")
		}
		status, _ := os.ReadFile(filepath.Join(tg.Path, "var/lib/dpkg/status"))
		if !strings.Contains(string(status), "Package: hello\nStatus: install ok installed\n") || !strings.Contains(string(status), " Long description.") {
			t.Errorf("status = %s", status)
		}
		list, _ := os.ReadFile(filepath.Join(tg.Path, "var/lib/dpkg/info/hello.list"))
		if !strings.Contains(string(list), "/usr/bin/hello\n") || !strings.Contains(string(list), "/usr/share/doc/hello/copyright\n") {
			t.Errorf("list = %s", list)
		}
		sums, _ := os.ReadFile(filepath.Join(tg.Path, "var/lib/dpkg/info/hello.md5sums"))
		if !strings.Contains(string(sums), "  usr/bin/hello\n") || strings.Contains(string(sums), "usr/bin/hi") {
			t.Errorf("md5sums = %s (want regular files only)", sums)
		}
		root := tg.Path
		tg.Close()
		if _, err := os.Stat(root); err == nil {
			t.Error("Close left the unpacked root behind")
		}
	}
}

func TestPrepareDebRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.deb")
	os.WriteFile(p, []byte("not an archive"), 0o644)
	if _, err := Prepare(p, dir); err == nil {
		t.Fatal("expected an error")
	}
}
