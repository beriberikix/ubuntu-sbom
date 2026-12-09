package target

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// A .deb is an ar archive holding debian-binary, control.tar.* (metadata)
// and data.tar.* (the files it installs). prepareDeb unpacks data.tar into a
// root and records the package in a dpkg database inside that root, as if it
// had been installed there. Scanning the root then finds the package itself
// (with its copyright file and the files it owns) and anything bundled in
// it, such as Go binaries or Python packages.

// Control holds the fields of a deb's control file that matter here.
type Control struct {
	Package, Version, Architecture, Source string
	raw                                    string
}

const maxDebMember = 4 << 30 // refuse absurd sizes rather than fill the disk

func (t *Target) prepareDeb(input, workDir string) error {
	var err error
	if t.Subject.Digests, err = digests(input, false); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(workDir, "deb-")
	if err != nil {
		return err
	}
	t.cleanup = func() { os.RemoveAll(dir) }
	root := filepath.Join(dir, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		return err
	}
	ctl, files, err := unpackDeb(input, root)
	if err != nil {
		return fmt.Errorf("unpacking %s: %w", input, err)
	}
	if err := writeDpkgDB(root, ctl, files); err != nil {
		return err
	}
	t.Path = root
	t.Subject.Name, t.Subject.Version = ctl.Package, ctl.Version
	if ctl.Architecture != "" {
		t.Subject.Architectures = []string{ctl.Architecture}
	}
	return nil
}

// unpackDeb extracts the data member into root and returns the control
// file and the paths installed.
func unpackDeb(input, root string) (*Control, []string, error) {
	f, err := os.Open(input)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	magic := make([]byte, 8)
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != "!<arch>\n" {
		return nil, nil, errors.New("not a deb (ar) archive")
	}
	var (
		ctl   *Control
		files []string
	)
	rt, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer rt.Close()
	for {
		name, size, err := arHeader(r)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if size > maxDebMember {
			return nil, nil, fmt.Errorf("%s is too large", name)
		}
		body := io.LimitReader(r, size)
		switch {
		case strings.HasPrefix(name, "control.tar"):
			tr, closer, err := decompress(name, body)
			if err != nil {
				return nil, nil, err
			}
			ctl, err = readControl(tar.NewReader(tr))
			closer()
			if err != nil {
				return nil, nil, err
			}
		case strings.HasPrefix(name, "data.tar"):
			tr, closer, err := decompress(name, body)
			if err != nil {
				return nil, nil, err
			}
			files, err = extractTar(tar.NewReader(tr), rt)
			closer()
			if err != nil {
				return nil, nil, err
			}
		}
		if _, err := io.Copy(io.Discard, body); err != nil { // rest of the member
			return nil, nil, err
		}
		if size%2 == 1 { // members are 2-byte aligned
			if _, err := r.Discard(1); err != nil && err != io.EOF {
				return nil, nil, err
			}
		}
	}
	if ctl == nil || ctl.Package == "" {
		return nil, nil, errors.New("no control file")
	}
	return ctl, files, nil
}

func arHeader(r *bufio.Reader) (name string, size int64, err error) {
	h := make([]byte, 60)
	if _, err := io.ReadFull(r, h); err != nil {
		if err == io.ErrUnexpectedEOF {
			return "", 0, errors.New("truncated archive")
		}
		return "", 0, err
	}
	if h[58] != '`' || h[59] != '\n' {
		return "", 0, errors.New("corrupt ar header")
	}
	name = strings.TrimRight(strings.TrimSpace(string(h[0:16])), "/")
	if _, err := fmt.Sscan(strings.TrimSpace(string(h[48:58])), &size); err != nil || size < 0 {
		return "", 0, errors.New("corrupt ar member size")
	}
	return name, size, nil
}

func decompress(name string, r io.Reader) (io.Reader, func(), error) {
	switch path.Ext(name) {
	case ".tar":
		return r, func() {}, nil
	case ".gz":
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		return z, func() { z.Close() }, nil
	case ".xz":
		z, err := xz.NewReader(r)
		return z, func() {}, err
	case ".zst":
		z, err := zstd.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		return z, z.Close, nil
	}
	return nil, nil, fmt.Errorf("%s: unsupported compression", name)
}

func readControl(tr *tar.Reader) (*Control, error) {
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, errors.New("control.tar has no control file")
		}
		if err != nil {
			return nil, err
		}
		if path.Clean(h.Name) != "control" {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return nil, err
		}
		return parseControl(string(b)), nil
	}
}

func parseControl(s string) *Control {
	c := &Control{raw: strings.TrimRight(s, "\n") + "\n"}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, " ") {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			c.Package = v
		case "Version":
			c.Version = v
		case "Architecture":
			c.Architecture = v
		case "Source":
			c.Source = strings.Fields(v + " ")[0] // "src (1.2-3)" -> "src"
		}
	}
	return c
}

// extractTar writes regular files, directories and symlinks under rt. The
// root confines every write, so "../" names and absolute symlinks in a
// hostile package cannot escape it. Device nodes and the like are skipped.
func extractTar(tr *tar.Reader, rt *os.Root) ([]string, error) {
	var files []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if name == "." || name == "/" || strings.HasPrefix(name, "../") || name == ".." {
			continue
		}
		name = strings.TrimPrefix(name, "/")
		if dir := path.Dir(name); dir != "." {
			if err := rt.MkdirAll(dir, 0o755); err != nil {
				return nil, err
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := rt.MkdirAll(name, 0o755); err != nil {
				return nil, err
			}
			continue
		case tar.TypeReg:
			w, err := rt.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fs.FileMode(h.Mode)&0o755|0o600)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(w, io.LimitReader(tr, maxDebMember))
			w.Close()
			if err != nil {
				return nil, err
			}
		case tar.TypeSymlink:
			_ = rt.Remove(name)
			if err := rt.Symlink(h.Linkname, name); err != nil {
				return nil, err
			}
		case tar.TypeLink:
			// Hard links are rare in debs; a copy is equivalent for scanning.
			src, err := rt.Open(strings.TrimPrefix(path.Clean(strings.TrimPrefix(h.Linkname, "./")), "/"))
			if err != nil {
				continue
			}
			w, err := rt.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err == nil {
				_, err = io.Copy(w, src)
				w.Close()
			}
			src.Close()
			if err != nil {
				return nil, err
			}
		default:
			continue
		}
		files = append(files, "/"+name)
	}
}

// writeDpkgDB records the package as installed in root, with the files it
// owns, the way dpkg would.
func writeDpkgDB(root string, ctl *Control, files []string) error {
	db := filepath.Join(root, "var", "lib", "dpkg")
	if err := os.MkdirAll(filepath.Join(db, "info"), 0o755); err != nil {
		return err
	}
	stanza := statusRe.ReplaceAllString(ctl.raw, "")
	stanza = strings.Replace(stanza, "Package: "+ctl.Package+"\n", "Package: "+ctl.Package+"\nStatus: install ok installed\n", 1)
	if err := os.WriteFile(filepath.Join(db, "status"), []byte(stanza+"\n"), 0o644); err != nil {
		return err
	}
	sort.Strings(files)
	// dpkg keeps two listings per package: .list (every path) and .md5sums
	// (regular files). Syft reads .md5sums to learn which files a package
	// owns, which is how it avoids reporting a library twice: once as the
	// deb and again from the packaging note Ubuntu embeds in ELF files.
	var list, sums bytes.Buffer
	for _, f := range files {
		list.WriteString(f + "\n")
		full := filepath.Join(root, filepath.FromSlash(f))
		if fi, err := os.Lstat(full); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		sum, err := md5File(full)
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%s  %s\n", sum, strings.TrimPrefix(f, "/"))
	}
	info := filepath.Join(db, "info", ctl.Package)
	if err := os.WriteFile(info+".list", list.Bytes(), 0o644); err != nil {
		return err
	}
	return os.WriteFile(info+".md5sums", sums.Bytes(), 0o644)
}

func md5File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var statusRe = regexp.MustCompile(`(?m)^Status:.*\n`)
