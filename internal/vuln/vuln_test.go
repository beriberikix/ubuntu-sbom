package vuln

import "testing"

func TestCountsAreDistinct(t *testing.T) {
	r := &Result{Findings: []Finding{
		{ID: "CVE-1", Severity: "high", Package: "linux-headers-6.8.0-45", Source: "linux"},
		{ID: "CVE-1", Severity: "high", Package: "linux-modules-6.8.0-45-generic", Source: "linux"},
		{ID: "CVE-2", Severity: "low", Package: "curl", Source: "curl", FixState: "fixed"},
		{ID: "CVE-2", Severity: "medium", Package: "libcurl4", Source: "curl", FixState: "fixed"},
	}}
	c := r.Counts()
	if c["high"] != 1 || c["medium"] != 1 || c["low"] != 0 {
		t.Errorf("counts = %v", c)
	}
	if r.Fixable() != 1 {
		t.Errorf("fixable = %d", r.Fixable())
	}
	is := r.Issues()
	if len(is) != 2 || is[0].Package != "linux" || len(is[0].Packages) != 2 {
		t.Errorf("issues = %+v", is)
	}
}

func TestIssueOrderPrefersKnownExploitedAndFixable(t *testing.T) {
	r := &Result{Findings: []Finding{
		{ID: "A", Severity: "critical", Package: "a"},
		{ID: "B", Severity: "high", Package: "b", KEV: true},
		{ID: "C", Severity: "critical", Package: "c", FixState: "fixed"},
	}}
	is := r.Issues()
	if is[0].ID != "B" || is[1].ID != "C" || is[2].ID != "A" {
		t.Errorf("order = %s %s %s", is[0].ID, is[1].ID, is[2].ID)
	}
}

func TestInactiveKernel(t *testing.T) {
	for _, c := range []struct {
		pkg, running string
		want         bool
	}{
		{"linux-headers-7.0.0-43", "7.0.0-44-generic", true},
		{"linux-modules-7.0.0-43-generic", "7.0.0-44-generic", true},
		{"linux-modules-7.0.0-44-generic", "7.0.0-44-generic", false},
		{"linux-tools-7.0.0-44", "7.0.0-44-generic", false},
		{"linux-libc-dev", "7.0.0-44-generic", false},
		{"linux-headers-7.0.0-43", "", false},
	} {
		if got := inactiveKernel(c.pkg, c.running); got != c.want {
			t.Errorf("%s on %s = %v", c.pkg, c.running, got)
		}
	}
}

func TestAtOrAbove(t *testing.T) {
	r := &Result{Findings: []Finding{{Severity: "critical"}, {Severity: "high", FixState: "fixed"}, {Severity: "low", FixState: "fixed"}}}
	if n := len(r.AtOrAbove("high", false)); n != 2 {
		t.Errorf("%d", n)
	}
	if n := len(r.AtOrAbove("high", true)); n != 1 {
		t.Errorf("%d", n)
	}
}
