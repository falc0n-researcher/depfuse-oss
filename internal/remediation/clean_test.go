package remediation

import (
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// fakeCatalog maps each known fixed version to the advisories affecting it.
type fakeCatalog map[string]int

func (c fakeCatalog) FixedVersions() []string {
	var out []string
	for v := range c {
		out = append(out, v)
	}
	return out
}
func (c fakeCatalog) Affecting(v string) int { return c[v] }

func TestPreferClean(t *testing.T) {
	for _, tc := range []struct {
		name, installed, fix string
		catalog              fakeCatalog
		want, minimal        string
		left                 int
		jump                 models.UpgradeJump
	}{
		{"minimal fix is clean", "1.0.0", "1.0.1", fakeCatalog{"1.0.1": 0, "1.2.0": 0}, "1.0.1", "", 0, models.JumpPatch},
		// fastify: 5.3.2 introduced a different flaw.
		{"moves past an affected fix", "5.0.0", "5.3.2", fakeCatalog{"5.3.2": 1, "5.8.5": 0, "6.0.0": 0}, "5.8.5", "5.3.2", 0, models.JumpMinor},
		{"smallest clean, not newest", "1.0.0", "1.0.1", fakeCatalog{"1.0.1": 2, "1.0.2": 1, "1.1.0": 0, "1.3.0": 0}, "1.1.0", "1.0.1", 0, models.JumpMinor},
		{"clean only in the next major", "1.0.0", "1.0.1", fakeCatalog{"1.0.1": 1, "2.0.0": 0}, "2.0.0", "1.0.1", 0, models.JumpMajor},
		{"nothing clean", "1.0.0", "1.0.1", fakeCatalog{"1.0.1": 2, "1.1.0": 1}, "1.0.1", "", 2, models.JumpPatch},
		{"older clean version is no upgrade", "2.0.0", "2.0.1", fakeCatalog{"2.0.1": 1, "1.9.0": 0}, "2.0.1", "", 1, models.JumpPatch},
		{"stable install, clean prerelease", "1.0.0", "1.0.1", fakeCatalog{"1.0.1": 1, "2.0.0-beta.1": 0}, "1.0.1", "", 1, models.JumpPatch},
	} {
		r := Assess(tc.installed, []string{tc.fix})
		PreferClean(&r, tc.catalog)
		if r.FixVersion != tc.want || r.MinimalFixVersion != tc.minimal || r.FixAdvisories == nil || *r.FixAdvisories != tc.left || r.Jump != tc.jump {
			t.Errorf("%s: got %+v", tc.name, r)
		}
		if r.Breaking != (tc.jump == models.JumpMajor) {
			t.Errorf("%s: breaking = %v", tc.name, r.Breaking)
		}
	}
	r := Assess("1.0.0", []string{"1.0.1"})
	PreferClean(&r, nil)
	if r.FixVersion != "1.0.1" || r.FixAdvisories != nil {
		t.Errorf("without an index nothing may be claimed: %+v", r)
	}
}
