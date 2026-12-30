package sanitize

import (
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

func TestValueCleansAScanResult(t *testing.T) {
	const bad = "a\n::error::x\x1b[2J\u202e"
	const want = "a\uFFFD::error::x\uFFFD[2J\uFFFD"
	r := models.ScanResult{
		Findings: []models.Finding{{
			Component:    models.Component{Name: bad, Path: []string{bad}},
			Briefing:     "# Title\n\nline \x1b[31mred",
			Reachability: &models.Reachability{CallPaths: []models.CallPath{{Steps: []models.CallStep{{Code: bad}}}}},
		}},
		Packages: map[string]models.PackageContext{bad: {}},
	}
	Value(&r)
	f := r.Findings[0]
	for _, got := range []string{f.Component.Name, f.Component.Path[0], f.Reachability.CallPaths[0].Steps[0].Code} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if f.Briefing != "# Title\n\nline \uFFFD[31mred" {
		t.Errorf("briefing = %q: line breaks must stay", f.Briefing)
	}
	if _, ok := r.Packages[want]; !ok || len(r.Packages) != 1 {
		t.Errorf("map keys not cleaned: %q", r.Packages)
	}
}

func TestLineKeepsOrdinaryText(t *testing.T) {
	for _, s := range []string{"@scope/pkg@1.0.0", "src/naïve/日本.ts", "a → b"} {
		if Line(s) != s {
			t.Errorf("Line(%q) = %q", s, Line(s))
		}
	}
}
