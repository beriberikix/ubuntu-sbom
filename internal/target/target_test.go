package target

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestNameFromFilename(t *testing.T) {
	for _, c := range []struct{ in, name, version, arch string }{
		{"hello_2.10_amd64.snap", "hello", "2.10", "amd64"},
		{"/x/my-rock_1.0-22.04_arm64.rock", "my-rock", "1.0-22.04", "arm64"},
		{"my-charm_ubuntu-22.04-amd64.charm", "my-charm", "", "amd64"},
		{"plain.deb", "plain", "", ""},
	} {
		n, v, a := nameFromFilename(c.in)
		if n != c.name || v != c.version || (c.arch != "" && !slices.Equal(a, []string{c.arch})) {
			t.Errorf("%s: %s %s %v", c.in, n, v, a)
		}
	}
}

func TestClassify(t *testing.T) {
	dir := t.TempDir()
	mk := func(rel string) string {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, nil, 0o644)
		return p
	}
	mk("prime/meta/snap.yaml")
	mk("rootfs/etc/os-release")
	os.MkdirAll(filepath.Join(dir, "rootfs/var/lib/dpkg"), 0o755)
	for in, want := range map[string]Kind{
		"":                               System,
		"registry:ubuntu:24.04":          Image,
		"oci-archive:x.tar":              Image,
		filepath.Join(dir, "prime"):      SnapKind,
		filepath.Join(dir, "rootfs"):     System,
		dir:                              Directory,
		mk("a_1_amd64.snap"):             SnapKind,
		mk("a_1_amd64.rock"):             Rock,
		mk("a_ubuntu-22.04-amd64.charm"): Charm,
		mk("a_1_amd64.deb"):              Deb,
	} {
		got, err := Classify(in)
		if err != nil || got != want {
			t.Errorf("Classify(%q) = %s, %v; want %s", in, got, err, want)
		}
	}
	if _, err := Classify(mk("notes.txt")); err == nil {
		t.Error("expected an error for an unsupported file")
	}
}

func TestDigestsIncludeStoreDigestForSnaps(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.snap")
	os.WriteFile(p, []byte("hello"), 0o644)
	d, err := digests(p, true)
	if err != nil {
		t.Fatal(err)
	}
	if d["sha256"] != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" || len(d["sha3-384"]) != 96 {
		t.Errorf("%v", d)
	}
}
