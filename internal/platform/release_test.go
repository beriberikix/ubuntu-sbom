package platform

import "testing"

func TestReleaseFromVersion(t *testing.T) {
	for v, want := range map[string]string{
		"2.39-0ubuntu8.4":            "", // archive version: names no release
		"2.46-3ubuntu2.1":            "",
		"1:9.18.28-0ubuntu0.22.04.1": "22.04", // security/SRU backport
		"5.15.0-1ubuntu0.20.04.3":    "20.04",
		"1.2.3-1~24.04":              "24.04", // backport
		"1.2.3-1~24.04.1":            "24.04",
		"0.9-2~ubuntu22.04.1":        "22.04", // PPA
		"3.1+ubuntu24.10":            "24.10",
		"2.0-1~jammy1":               "22.04",
		"2.0-1ppa1~noble":            "24.04",
		"1.0-1+focal":                "20.04",
		"2.0~20.10-1":                "", // upstream part: not a release marker
		"6.8.0-45.45":                "",
		"1.17.2":                     "",
		"20240101-1":                 "",
		"1.0-1ubuntu1.18":            "",
		"1.0.noblesse-1":             "",
	} {
		if got := ReleaseFromVersion(v); got != want {
			t.Errorf("ReleaseFromVersion(%q) = %q, want %q", v, got, want)
		}
	}
}

func TestParseRelease(t *testing.T) {
	for in, want := range map[string]string{"24.04": "24.04", "ubuntu-22.04": "22.04", "Noble": "24.04", "resolute": "26.04"} {
		if got, ok := ParseRelease(in); !ok || got != want {
			t.Errorf("ParseRelease(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "24.4", "24", "jessie", "24.05"} {
		if got, ok := ParseRelease(in); ok {
			t.Errorf("ParseRelease(%q) = %q, want rejection", in, got)
		}
	}
}
