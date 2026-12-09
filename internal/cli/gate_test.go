package cli

import (
	"errors"
	"testing"

	"github.com/beriberikix/ubuntu-sbom/internal/licenses"
	"github.com/beriberikix/ubuntu-sbom/internal/report"
	"github.com/beriberikix/ubuntu-sbom/internal/vuln"
)

func TestGate(t *testing.T) {
	v := &vuln.Result{Findings: []vuln.Finding{
		{ID: "CVE-1", Severity: "high", FixState: "not-fixed"},
		{ID: "CVE-2", Severity: "medium", FixState: "fixed"},
	}}
	res := func(v *vuln.Result, l *licenses.Summary) *runResult {
		return &runResult{Report: &report.Report{Licenses: l}, Vulns: v}
	}
	cases := []struct {
		name      string
		r         *runResult
		failOn    string
		onlyFixed bool
		fail      bool
	}{
		{"no gate", res(v, nil), "", false, false},
		{"high found", res(v, nil), "high", false, true},
		{"critical not found", res(v, nil), "critical", false, false},
		{"high but unfixed is ignored with only-fixed", res(v, nil), "high", true, false},
		{"medium fixed counts", res(v, nil), "medium", true, true},
		{"unchecked vulns fail a gate", res(nil, nil), "low", false, true},
		{"license violations fail", res(v, &licenses.Summary{Violations: []licenses.Violation{{Package: "x"}}}), "", false, true},
	}
	for _, c := range cases {
		err := gate(c.r, c.failOn, c.onlyFixed)
		if (err != nil) != c.fail {
			t.Errorf("%s: err = %v", c.name, err)
		}
		if err != nil && !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: not a policy error", c.name)
		}
	}
}
