package rollup

import (
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func TestBuildUpgradeRollupGroupsByDirectRoot(t *testing.T) {
	components := []models.Component{
		{Name: "express", Version: "4.17.1", Direct: true},
		{Name: "qs", Version: "6.7.0", Path: []string{"express", "body-parser"}},
	}
	findings := []models.Finding{
		{
			Component:      components[1],
			Classification: models.Classification{Priority: models.PriorityP2},
			CveMatch:       models.CveMatch{CVEID: "CVE-2022-24999", FixedVersions: []string{"6.9.7"}},
		},
		{
			Component:      models.Component{Name: "next", Version: "15.1.0", Direct: true},
			Classification: models.Classification{Priority: models.PriorityP0},
			Remediation:    &models.Remediation{FixAvailable: true, FixVersion: "15.2.3"},
		},
	}
	rollups := BuildUpgradeRollup(components, findings)
	require.Len(t, rollups, 2)
	require.Equal(t, "next", rollups[0].RootName)
	require.Equal(t, 1, rollups[0].FindingCount)
	require.Equal(t, "15.2.3", rollups[0].FixVersion)
}

// Regression: a transitive package's fix was shown as the root's version
// ("express ≥ 6.16.1", where 6.16.1 is a qs release).
func TestRollupNeverAttributesTransitiveFixToRoot(t *testing.T) {
	components := []models.Component{
		{Name: "express", Version: "4.17.1", Direct: true},
		{Name: "qs", Version: "6.7.0", Path: []string{"express", "body-parser"}},
		{Name: "eslint", Version: "8.57.0", Direct: true},
		{Name: "glob", Version: "7.2.3", Path: []string{"eslint"}},
	}
	rem := func(fix string) *models.Remediation {
		return &models.Remediation{FixAvailable: true, FixVersion: fix}
	}
	findings := []models.Finding{
		{Component: components[0], Remediation: rem("4.20.0")},
		{Component: components[0], Remediation: rem("4.19.2")},
		{Component: components[1], Remediation: rem("6.16.1")},
		{Component: components[1], Remediation: rem("6.14.1")},
		{Component: components[3], Remediation: rem("14.0.6")},
	}
	byRoot := map[string]UpgradeRollup{}
	for _, r := range BuildUpgradeRollup(components, findings) {
		byRoot[r.RootName] = r
	}

	express := byRoot["express"]
	require.Equal(t, "4.20.0", express.FixVersion, "largest of express's own minimal fixes")
	require.Equal(t, []PackageFix{{Name: "qs", Installed: "6.7.0", FixVersion: "6.16.1"}}, express.Transitive)

	eslint := byRoot["eslint"]
	require.Empty(t, eslint.FixVersion, "eslint has no findings of its own")
	require.Equal(t, []PackageFix{{Name: "glob", Installed: "7.2.3", FixVersion: "14.0.6"}}, eslint.Transitive)
}

func TestRollupPackageWithUnfixedFindingHasNoFix(t *testing.T) {
	c := models.Component{Name: "sharp", Version: "0.33.5", Direct: true}
	findings := []models.Finding{
		{Component: c, Remediation: &models.Remediation{FixAvailable: true, FixVersion: "0.35.5"}},
		{Component: c, Remediation: &models.Remediation{}},
	}
	r := BuildUpgradeRollup([]models.Component{c}, findings)
	require.Len(t, r, 1)
	require.Empty(t, r[0].FixVersion, "0.35.5 does not clear the unfixed finding")
}

func TestRollupMarksCompromisedRoot(t *testing.T) {
	bad := models.Component{Name: "event-stream", Version: "3.3.6", Direct: true}
	dep := models.Component{Name: "flatmap-stream", Version: "0.1.1", Path: []string{"lodash", "flatmap-stream"}}
	findings := []models.Finding{
		{Component: bad, Classification: models.Classification{Signals: models.Signals{Malicious: true}},
			Remediation: &models.Remediation{FixAvailable: true, FixVersion: "4.0.0"}},
		{Component: dep, Classification: models.Classification{Signals: models.Signals{Malicious: true}}},
	}
	byRoot := map[string]UpgradeRollup{}
	for _, r := range BuildUpgradeRollup([]models.Component{bad}, findings) {
		byRoot[r.RootName] = r
	}
	require.True(t, byRoot["event-stream"].Compromised)
	require.False(t, byRoot["lodash"].Compromised, "a compromised transitive package does not make its root compromised")
}

// Each project upgrades its own copy: vite 5 in one project and vite 7 in
// another get their own fixes, never the larger of the two.
func TestRollupKeepsProjectsApart(t *testing.T) {
	mk := func(project, version, fix string) models.Finding {
		return models.Finding{
			Project:        project,
			Component:      models.Component{Name: "vite", Version: version, Direct: true, Path: []string{"vite"}},
			Classification: models.Classification{Priority: models.PriorityP0},
			Remediation:    &models.Remediation{Installed: version, FixVersion: fix, FixAvailable: true},
		}
	}
	got := BuildUpgradeRollup(nil, []models.Finding{mk("a/ui", "5.4.21", "6.4.6"), mk("b/web", "7.3.1", "7.3.8")})
	require.Len(t, got, 2)
	by := map[string]UpgradeRollup{}
	for _, r := range got {
		by[r.Project] = r
	}
	require.Equal(t, "6.4.6", by["a/ui"].FixVersion)
	require.Equal(t, "5.4.21", by["a/ui"].RootVersion)
	require.Equal(t, "7.3.8", by["b/web"].FixVersion)
}
