package platform

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Snap is an installed snap, as found on disk.
type Snap struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Revision    string   `json:"revision"`
	Type        string   `json:"type"` // app, base, kernel, gadget, snapd, os
	Base        string   `json:"base,omitempty"`
	Grade       string   `json:"grade,omitempty"`
	Confinement string   `json:"confinement,omitempty"`
	License     string   `json:"license,omitempty"`
	Summary     string   `json:"summary,omitempty"`
	Archs       []string `json:"architectures,omitempty"`
	SnapID      string   `json:"snapId,omitempty"`
	Channel     string   `json:"channel,omitempty"`
	// Dir is the mounted revision, e.g. /snap/firefox/4793 (scan-root relative paths are not used here).
	Dir string `json:"-"`
}

// EffectiveBase is the base whose Ubuntu packages the snap's own content is
// built against. Bases and the snapd snap carry their own packages.
func (s Snap) EffectiveBase() string {
	switch s.Type {
	case "base", "os":
		if s.Name == "core" {
			return "core"
		}
		return s.Name
	case "snapd", "kernel", "gadget":
		if s.Base != "" {
			return s.Base
		}
		return ""
	}
	return s.Base
}

// SnapYAML is the subset of meta/snap.yaml that we read.
type SnapYAML struct {
	Name          string   `yaml:"name"`
	Version       string   `yaml:"version"`
	Type          string   `yaml:"type"`
	Base          string   `yaml:"base"`
	Grade         string   `yaml:"grade"`
	Confinement   string   `yaml:"confinement"`
	License       string   `yaml:"license"`
	Summary       string   `yaml:"summary"`
	Architectures []string `yaml:"architectures"`
}

// ReadSnapYAML reads meta/snap.yaml from an unpacked or mounted snap.
func ReadSnapYAML(dir string) (*SnapYAML, error) {
	b, err := os.ReadFile(filepath.Join(dir, "meta", "snap.yaml"))
	if err != nil {
		return nil, err
	}
	var y SnapYAML
	if err := yaml.Unmarshal(b, &y); err != nil {
		return nil, err
	}
	if y.Type == "" {
		y.Type = "app"
	}
	return &y, nil
}

// ListSnaps enumerates the current revision of every snap mounted under
// snapRoot (normally /snap). Store metadata (snap-id, channel) is added from
// snapd's state when it is readable, which typically needs root.
func ListSnaps(snapRoot, statePath string) []Snap {
	entries, err := os.ReadDir(snapRoot)
	if err != nil {
		return nil
	}
	store := readSnapdState(statePath)
	var out []Snap
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "bin" || e.Name() == "README" {
			continue
		}
		rev, err := os.Readlink(filepath.Join(snapRoot, e.Name(), "current"))
		if err != nil {
			continue
		}
		dir := filepath.Join(snapRoot, e.Name(), filepath.Base(rev))
		y, err := ReadSnapYAML(dir)
		if err != nil {
			continue
		}
		s := Snap{
			Name: y.Name, Version: y.Version, Revision: filepath.Base(rev), Type: y.Type,
			Base: y.Base, Grade: y.Grade, Confinement: y.Confinement, License: y.License,
			Summary: y.Summary, Archs: y.Architectures, Dir: dir,
		}
		if st, ok := store[s.Name]; ok {
			s.SnapID, s.Channel = st.snapID, st.channel
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type storeInfo struct{ snapID, channel string }

// readSnapdState pulls snap-ids and tracked channels out of snapd's state.
// The format is internal to snapd, so every field is optional.
func readSnapdState(path string) map[string]storeInfo {
	out := map[string]storeInfo{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var state struct {
		Data struct {
			Snaps map[string]struct {
				Channel         string `json:"channel"`
				TrackingChannel string `json:"tracking-channel"`
				Current         string `json:"current"`
				Sequence        []struct {
					SnapID   string `json:"snap-id"`
					Revision string `json:"revision"`
				} `json:"sequence"`
			} `json:"snaps"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &state) != nil {
		return out
	}
	for name, s := range state.Data.Snaps {
		info := storeInfo{channel: s.TrackingChannel}
		if info.channel == "" {
			info.channel = s.Channel
		}
		for _, seq := range s.Sequence {
			if seq.SnapID != "" {
				info.snapID = seq.SnapID
			}
		}
		out[name] = info
	}
	return out
}

func parseProStatus(b []byte) Pro {
	var st struct {
		Attached bool `json:"attached"`
		Services []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"services"`
	}
	var p Pro
	if json.Unmarshal(b, &st) != nil {
		return p
	}
	p.Attached = st.Attached
	for _, s := range st.Services {
		if s.Status == "enabled" {
			p.Services = append(p.Services, s.Name)
		}
	}
	return p
}

// readModel finds the Ubuntu Core model assertion in the seed and the
// device serial in the assertion database.
func readModel(h *Host) *Model {
	candidates, _ := filepath.Glob(h.path("var/lib/snapd/seed/systems/*/model"))
	more, _ := filepath.Glob(h.path("var/lib/snapd/seed/assertions/*"))
	candidates = append(candidates, more...)
	for _, c := range candidates {
		b, err := os.ReadFile(c)
		if err != nil {
			continue
		}
		hdr := assertionHeaders(b)
		if hdr["type"] != "model" {
			continue
		}
		m := &Model{BrandID: hdr["brand-id"], Model: hdr["model"], Grade: hdr["grade"], Base: hdr["base"]}
		serials, _ := filepath.Glob(h.path(filepath.Join("var/lib/snapd/assertions/asserts-v0/serial", m.BrandID, m.Model, "*")))
		if len(serials) == 1 {
			m.Serial = filepath.Base(serials[0])
		}
		return m
	}
	return nil
}

// assertionHeaders parses the top-level "key: value" headers of a snapd
// assertion (stopping at the first blank line).
func assertionHeaders(b []byte) map[string]string {
	out := map[string]string{}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		line := s.Text()
		if line == "" {
			break
		}
		if strings.HasPrefix(line, " ") {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}
