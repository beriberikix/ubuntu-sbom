package platform

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const dpkgStatus = `Package: %s
Status: install ok installed
Version: 1

`

func TestDetectVariants(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		variant Variant
		release string
	}{
		{"core", map[string]string{"etc/os-release": "ID=ubuntu-core\nVERSION_ID=\"24\"\nPRETTY_NAME=\"Ubuntu Core 24\"\n"}, Core, "24.04"},
		{"core16", map[string]string{"etc/os-release": "ID=ubuntu-core\nVERSION_ID=\"16\"\n"}, Core, "16.04"},
		{"desktop", map[string]string{
			"etc/os-release":      "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
			"var/lib/dpkg/status": "Package: ubuntu-desktop-minimal\nStatus: install ok installed\n\n",
		}, Desktop, "24.04"},
		{"desktop-by-session", map[string]string{
			"etc/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
			"usr/share/wayland-sessions/ubuntu.desktop": "",
		}, Desktop, "24.04"},
		{"server", map[string]string{
			"etc/os-release":      "ID=ubuntu\nVERSION_ID=\"22.04\"\n",
			"var/lib/dpkg/status": "Package: ubuntu-server\nStatus: install ok installed\n\n",
		}, Server, "22.04"},
		{"server-by-default", map[string]string{"etc/os-release": "ID=ubuntu\nVERSION_ID=\"26.04\"\n"}, Server, "26.04"},
		{"removed-desktop-meta-is-not-desktop", map[string]string{
			"etc/os-release":      "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
			"var/lib/dpkg/status": "Package: ubuntu-desktop\nStatus: deinstall ok config-files\n\n",
		}, Server, "24.04"},
		{"container", map[string]string{"etc/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\n", "run/systemd/container": "lxc"}, Container, "24.04"},
		{"other", map[string]string{"etc/os-release": "ID=fedora\nVERSION_ID=40\n"}, Unknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			for k, v := range c.files {
				write(t, root, k, v)
			}
			h := Detect(Options{Root: root})
			// The test host's /proc can say "core" or "wsl"; only assert when
			// the decision came from the fake root.
			if h.Variant != c.variant && (h.Variant == Core || h.Variant == WSL) && c.variant != Core {
				t.Skipf("test host is %s", h.Variant)
			}
			if h.Variant != c.variant {
				t.Errorf("variant = %s, want %s (signals %v)", h.Variant, c.variant, h.Signals)
			}
			if h.UbuntuRelease != c.release {
				t.Errorf("release = %q, want %q", h.UbuntuRelease, c.release)
			}
		})
	}
}

func TestBaseRelease(t *testing.T) {
	for base, want := range map[string]string{"": "16.04", "core": "16.04", "core18": "18.04", "core22": "22.04", "core24": "24.04", "core26": "26.04", "bare": "", "mybase": ""} {
		if got := BaseRelease(base); got != want {
			t.Errorf("BaseRelease(%q) = %q, want %q", base, got, want)
		}
	}
}

func TestEffectiveBase(t *testing.T) {
	for _, c := range []struct {
		s    Snap
		want string
	}{
		{Snap{Name: "core22", Type: "base"}, "core22"},
		{Snap{Name: "core", Type: "os"}, "core"},
		{Snap{Name: "firefox", Type: "app", Base: "core22"}, "core22"},
		{Snap{Name: "snapd", Type: "snapd"}, ""},
		{Snap{Name: "pc-kernel", Type: "kernel", Base: "core24"}, "core24"},
	} {
		if got := c.s.EffectiveBase(); got != c.want {
			t.Errorf("%s: %q, want %q", c.s.Name, got, c.want)
		}
	}
}

func TestListSnaps(t *testing.T) {
	root := t.TempDir()
	write(t, root, "snap/hello/42/meta/snap.yaml", "name: hello\nversion: '2.10'\nbase: core22\nconfinement: strict\nlicense: GPL-3.0\narchitectures: [amd64]\n")
	write(t, root, "snap/hello/41/meta/snap.yaml", "name: hello\nversion: '2.9'\n")
	write(t, root, "snap/core22/1000/meta/snap.yaml", "name: core22\nversion: '20240101'\ntype: base\n")
	if err := os.Symlink("42", filepath.Join(root, "snap/hello/current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("1000", filepath.Join(root, "snap/core22/current")); err != nil {
		t.Fatal(err)
	}
	write(t, root, "state.json", `{"data":{"snaps":{"hello":{"tracking-channel":"latest/stable","sequence":[{"snap-id":"abc123","revision":"42"}]}}}}`)
	snaps := ListSnaps(filepath.Join(root, "snap"), filepath.Join(root, "state.json"))
	if len(snaps) != 2 {
		t.Fatalf("got %d snaps", len(snaps))
	}
	hello := snaps[1]
	if hello.Name != "hello" || hello.Revision != "42" || hello.Version != "2.10" || hello.Type != "app" || hello.SnapID != "abc123" || hello.Channel != "latest/stable" || hello.License != "GPL-3.0" {
		t.Errorf("unexpected %+v", hello)
	}
	if snaps[0].Type != "base" {
		t.Errorf("core22 type = %s", snaps[0].Type)
	}
}

func TestPro(t *testing.T) {
	p := parseProStatus([]byte(`{"attached": true, "services": [{"name":"esm-infra","status":"enabled"},{"name":"fips","status":"disabled"}]}`))
	if !p.Attached || len(p.Services) != 1 || !p.ESM() {
		t.Errorf("%+v", p)
	}
	root := t.TempDir()
	write(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"20.04\"\n")
	write(t, root, "etc/apt/sources.list.d/ubuntu-esm-apps.sources", "")
	if h := Detect(Options{Root: root}); !h.Pro.ESM() {
		t.Errorf("ESM from apt sources not detected: %+v", h.Pro)
	}
}

func TestCoreModel(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/os-release", "ID=ubuntu-core\nVERSION_ID=\"22\"\n")
	write(t, root, "var/lib/snapd/seed/systems/20240101/model", "type: model\nauthority-id: canonical\nbrand-id: canonical\nmodel: ubuntu-core-22-amd64\nbase: core22\ngrade: signed\nsnaps:\n  -\n    name: pc\n\nSIGNATURE")
	write(t, root, "var/lib/snapd/assertions/asserts-v0/serial/canonical/ubuntu-core-22-amd64/SER123/active", "")
	h := Detect(Options{Root: root})
	if h.Model == nil || h.Model.Model != "ubuntu-core-22-amd64" || h.Model.Base != "core22" || h.Model.Serial != "SER123" {
		t.Errorf("model = %+v", h.Model)
	}
}

func TestMachineIDIsNotLeaked(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n")
	write(t, root, "etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	h := Detect(Options{Root: root})
	if h.MachineID == "" || h.MachineID == "0123456789abcdef0123456789abcdef" {
		t.Errorf("machine id = %q", h.MachineID)
	}
}
