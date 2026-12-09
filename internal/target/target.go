// Package target turns what the user pointed ubuntu-sbom at (nothing, a
// .snap, a .rock, a .charm, a .deb, a directory or an image reference) into
// something scannable, and records the identity of that thing.
package target

import (
	"archive/zip"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/beriberikix/ubuntu-sbom/internal/platform"
)

// Kind is the category of thing being described.
type Kind string

const (
	System    Kind = "system"    // the running machine (or a mounted root)
	SnapKind  Kind = "snap"      // a .snap file or an unpacked/primed snap
	Rock      Kind = "rock"      // a rockcraft OCI archive
	Charm     Kind = "charm"     // a charmcraft zip
	Deb       Kind = "deb"       // a single .deb file
	Directory Kind = "directory" // any other directory (source tree, build output)
	Image     Kind = "image"     // an OCI/Docker image reference
)

// Subject identifies what an SBOM describes. It is designed to be the join
// key when SBOMs from many machines and builds are aggregated.
type Subject struct {
	Kind          Kind              `json:"kind"`
	Name          string            `json:"name"`
	Version       string            `json:"version,omitempty"`
	Revision      string            `json:"revision,omitempty"`
	SnapID        string            `json:"snapId,omitempty"`
	Base          string            `json:"base,omitempty"`
	Architectures []string          `json:"architectures,omitempty"`
	Digests       map[string]string `json:"digests,omitempty"` // algorithm -> hex
	// Release is the Ubuntu release an artifact targets, and ReleaseFrom how
	// that was decided: "option" (--release), "version" (the deb's version
	// string), "base" (a snap's base) or "build-environment" (the CI machine).
	Release     string `json:"release,omitempty"`
	ReleaseFrom string `json:"releaseFrom,omitempty"`
	Input       string `json:"input,omitempty"` // what the user passed, as given
}

// Target is a prepared, scannable input.
type Target struct {
	Subject Subject
	// Path is a directory to scan (for system, snap, charm, deb, directory).
	Path string
	// SourceInput is passed to the scanning engine for archive and image
	// inputs that it reads natively (rock, image).
	SourceInput string
	cleanup     func()
}

// Close removes anything Prepare unpacked.
func (t *Target) Close() {
	if t != nil && t.cleanup != nil {
		t.cleanup()
	}
}

var imageSchemes = []string{"docker:", "podman:", "registry:", "oci-archive:", "oci-dir:", "docker-archive:"}

// Classify decides what kind of input this is without touching it beyond a stat.
func Classify(input string) (Kind, error) {
	if input == "" {
		return System, nil
	}
	for _, s := range imageSchemes {
		if strings.HasPrefix(input, s) {
			return Image, nil
		}
	}
	fi, err := os.Stat(input)
	if err != nil {
		return "", fmt.Errorf("%s: %w (to scan an image, prefix it with registry: or docker:)", input, err)
	}
	if fi.IsDir() {
		switch {
		case fileExists(filepath.Join(input, "meta", "snap.yaml")):
			return SnapKind, nil
		case fileExists(filepath.Join(input, "etc", "os-release")) && fileExists(filepath.Join(input, "var", "lib", "dpkg")):
			return System, nil // a mounted root filesystem or chroot
		}
		return Directory, nil
	}
	switch strings.ToLower(filepath.Ext(input)) {
	case ".snap":
		return SnapKind, nil
	case ".rock", ".tar":
		return Rock, nil
	case ".charm":
		return Charm, nil
	case ".deb", ".ddeb":
		return Deb, nil
	}
	return "", fmt.Errorf("%s: unsupported file type (expected .snap, .rock, .charm, .deb or a directory)", input)
}

// Prepare classifies and readies an input. workDir is used for unpacking.
func Prepare(input, workDir string) (*Target, error) {
	kind, err := Classify(input)
	if err != nil {
		return nil, err
	}
	t := &Target{Subject: Subject{Kind: kind, Input: input}}
	switch kind {
	case System:
		t.Path = input // empty means "this machine"; the scanner resolves the root
	case Image:
		t.SourceInput = input
		t.Subject.Name = strings.SplitN(input, ":", 2)[1]
	case Rock:
		t.SourceInput = "oci-archive:" + input
		t.Subject.Name, t.Subject.Version, t.Subject.Architectures = nameFromFilename(input)
		t.Subject.Digests, err = digests(input, false)
	case Deb:
		err = t.prepareDeb(input, workDir)
	case Directory:
		t.Path = input
		t.Subject.Name = filepath.Base(absOrSame(input))
	case Charm:
		err = t.prepareCharm(input, workDir)
	case SnapKind:
		err = t.prepareSnap(input, workDir)
	}
	if err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func (t *Target) prepareSnap(input, workDir string) error {
	dir := input
	if fi, _ := os.Stat(input); !fi.IsDir() {
		var err error
		if t.Subject.Digests, err = digests(input, true); err != nil {
			return err
		}
		dir, err = os.MkdirTemp(workDir, "snap-")
		if err != nil {
			return err
		}
		t.cleanup = func() { os.RemoveAll(dir) }
		if err := unsquash(input, filepath.Join(dir, "root")); err != nil {
			return err
		}
		dir = filepath.Join(dir, "root")
	}
	y, err := platform.ReadSnapYAML(dir)
	if err != nil {
		return fmt.Errorf("reading snap metadata: %w", err)
	}
	if t.Subject.Digests != nil {
		t.readStoreAssertions(strings.TrimSuffix(input, filepath.Ext(input)) + ".assert")
	}
	t.Path = dir
	t.Subject.Name, t.Subject.Version, t.Subject.Base, t.Subject.Architectures = y.Name, y.Version, y.Base, y.Architectures
	if y.Type != "app" && y.Base == "" {
		t.Subject.Base = y.Name // bases describe themselves
	}
	return nil
}

func (t *Target) prepareCharm(input, workDir string) error {
	var err error
	if t.Subject.Digests, err = digests(input, false); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(workDir, "charm-")
	if err != nil {
		return err
	}
	t.cleanup = func() { os.RemoveAll(dir) }
	if err := unzip(input, dir); err != nil {
		return fmt.Errorf("unpacking charm: %w", err)
	}
	t.Path = dir
	var meta struct {
		Name string `yaml:"name"`
	}
	for _, f := range []string{"metadata.yaml", "charmcraft.yaml"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil && yaml.Unmarshal(b, &meta) == nil && meta.Name != "" {
			break
		}
	}
	t.Subject.Name = meta.Name
	if t.Subject.Name == "" {
		t.Subject.Name, _, _ = nameFromFilename(input)
	}
	_, _, t.Subject.Architectures = nameFromFilename(input)
	return nil
}

// readStoreAssertions picks up the snap ID and revision from the .assert
// file that `snap download` writes next to a snap, if it belongs to this
// exact file (its snap-revision digest must match).
func (t *Target) readStoreAssertions(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, a := range strings.Split(string(b), "\n\n") {
		h := map[string]string{}
		for _, line := range strings.Split(a, "\n") {
			if k, v, ok := strings.Cut(line, ": "); ok && !strings.HasPrefix(line, " ") {
				h[k] = v
			}
		}
		if h["type"] == "snap-revision" && h["snap-sha3-384"] == t.Subject.Digests["snap-sha3-384"] {
			t.Subject.Revision = h["snap-revision"]
			t.Subject.SnapID = h["snap-id"]
		}
	}
}

// unsquash extracts a snap (a squashfs image) with unsquashfs, which the
// snap ships and CI runners can apt install as squashfs-tools.
func unsquash(file, dest string) error {
	bin, err := exec.LookPath("unsquashfs")
	if err != nil {
		return fmt.Errorf("unpacking %s needs unsquashfs (apt install squashfs-tools)", file)
	}
	cmd := exec.Command(bin, "-n", "-no-xattrs", "-d", dest, file)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("unsquashfs: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func unzip(file, dest string) error {
	r, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer r.Close()
	root, err := os.OpenRoot(dest) // refuses paths that escape dest
	if err != nil {
		return err
	}
	defer root.Close()
	for _, f := range r.File {
		name := filepath.Clean(f.Name)
		if f.FileInfo().IsDir() {
			if err := root.MkdirAll(name, 0o755); err != nil {
				return err
			}
			continue
		}
		if !f.Mode().IsRegular() {
			continue
		}
		if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		if err := copyZipEntry(root, name, f); err != nil {
			return err
		}
	}
	return nil
}

func copyZipEntry(root *os.Root, name string, f *zip.File) error {
	src, err := f.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode().Perm()|0o600)
	if err != nil {
		return err
	}
	defer dst.Close()
	_, err = io.Copy(dst, src)
	return err
}

// digests hashes an artifact. Snaps also get sha3-384, the digest the Snap
// Store uses to identify a revision.
func digests(path string, snap bool) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hs := map[string]hash.Hash{"sha256": sha256.New()}
	if snap {
		hs["sha3-384"] = sha3.New384()
	}
	ws := make([]io.Writer, 0, len(hs))
	for _, h := range hs {
		ws = append(ws, h)
	}
	if _, err := io.Copy(io.MultiWriter(ws...), f); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, h := range hs {
		sum := h.Sum(nil)
		out[k] = hex.EncodeToString(sum)
		if k == "sha3-384" {
			// The Snap Store's own encoding, as in snap-revision assertions.
			out["snap-sha3-384"] = base64.RawURLEncoding.EncodeToString(sum)
		}
	}
	return out, nil
}

// nameFromFilename parses the craft tools' <name>_<version>_<arch>.<ext>
// naming convention. Charms use <name>_<base>-<arch>.charm.
func nameFromFilename(p string) (name, version string, archs []string) {
	base := strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
	parts := strings.Split(base, "_")
	name = parts[0]
	switch len(parts) {
	case 2:
		if i := strings.LastIndex(parts[1], "-"); i > 0 {
			archs = []string{parts[1][i+1:]}
		}
	case 3:
		version, archs = parts[1], []string{parts[2]}
	}
	return name, version, archs
}

func absOrSame(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
