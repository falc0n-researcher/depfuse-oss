package remediation

import (
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// netmask has two advisories for CVE-2021-28918, fixed in 1.1.0 and 2.0.1.
func TestMergeAdvisoriesFixClearsBoth(t *testing.T) {
	adv := func(id string, mal bool, fixes ...string) models.CveMatch {
		return models.CveMatch{CVEID: "CVE-2021-28918", OSVID: id, Malicious: mal, FixedVersions: fixes,
			AffectedPackages: []models.AffectedPackage{{Name: "netmask", Ecosystem: "npm", FixedVersions: fixes}}}
	}
	for _, order := range [][2]models.CveMatch{
		{adv("GHSA-a", false, "1.1.0"), adv("GHSA-b", true, "2.0.1")},
		{adv("GHSA-b", true, "2.0.1"), adv("GHSA-a", false, "1.1.0")},
	} {
		m := order[0]
		MergeAdvisories(&m, order[1], "netmask", "1.0.6")
		if fix := Assess("1.0.6", m.FixedVersionsFor("netmask")).FixVersion; fix != "2.0.1" {
			t.Errorf("fix = %q, want 2.0.1", fix)
		}
		if !m.Malicious {
			t.Error("merging dropped the malicious flag")
		}
		if len(m.Aliases) != 1 || m.Aliases[0] != order[1].OSVID {
			t.Errorf("aliases = %v, want the other advisory's id", m.Aliases)
		}
	}
	// A second advisory with no fix does not hide the known one.
	m := adv("GHSA-a", false, "1.1.0")
	MergeAdvisories(&m, adv("GHSA-c", false), "netmask", "1.0.6")
	if fix := Assess("1.0.6", m.FixedVersionsFor("netmask")).FixVersion; fix != "1.1.0" {
		t.Errorf("fix = %q, want 1.1.0", fix)
	}
}
