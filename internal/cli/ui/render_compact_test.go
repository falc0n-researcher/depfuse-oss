package ui_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/cli/ui"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func fixNow(name, version, cve string, sig models.Signals, fix string, reach *models.Reachability) models.Finding {
	return models.Finding{
		Component:      models.Component{Name: name, Version: version, Direct: true, Scope: models.ScopeProd, Path: []string{name}},
		CveMatch:       models.CveMatch{CVEID: cve},
		Classification: models.Classification{Priority: models.PriorityP0, Signals: sig},
		Remediation:    &models.Remediation{FixVersion: fix, FixAvailable: fix != ""},
		Reachability:   reach,
		Verdict:        models.VerdictFixNow,
	}
}

func TestCompactGroupsFixNowByPackage(t *testing.T) {
	called := &models.Reachability{Status: models.ReachReachable, CallPaths: []models.CallPath{{Steps: []models.CallStep{
		{File: "src/a.js", Line: 1, Symbol: "import next"},
		{File: "src/a.js", Line: 9, Symbol: "next()"},
		{Symbol: "next.handler"},
	}}}}
	res := models.ScanResult{
		Meta:    models.ScanMeta{InputPath: "/x/app", ComponentCount: 1234, DurationMS: 2500},
		Summary: models.ScanSummary{Total: 3, FixNow: 2, Review: 1},
		Findings: []models.Finding{
			fixNow("next", "15.1.0", "CVE-1", models.Signals{KEV: true, EPSS: 0.9}, "15.2.3", called),
			fixNow("next", "15.1.0", "CVE-2", models.Signals{Nuclei: true, EPSS: 0.05}, "15.5.24", nil),
			{Component: models.Component{Name: "qs", Version: "6.7.0"}, CveMatch: models.CveMatch{CVEID: "CVE-3"}, Verdict: models.VerdictReview},
		},
	}
	var buf bytes.Buffer
	ui.RenderScanCompact(&buf, res)
	out := buf.String()
	require.Contains(t, out, "app  ·  1,234 packages")
	require.Contains(t, out, "2.5 s")
	require.Contains(t, out, "2 advisories in 1 package")
	fix := out[strings.Index(out, "FIX NOW"):]
	if i := strings.Index(fix, "Upgrades"); i > 0 {
		fix = fix[:i]
	}
	require.Equal(t, 1, strings.Count(fix, "next@15.1.0"), "one row per package version")
	require.Contains(t, out, "KEV Nuc EPSS 0.90", "signals are merged; EPSS shown at the weaponized threshold or above")
	require.Contains(t, out, "src/a.js:9", "the call into the package, not the import")
	require.Contains(t, out, "→ ≥ 15.5.24", "the fix that clears every FIX NOW advisory")
	require.Contains(t, out, "qs@6.7.0 (1)")
}

// The default view stays on one screen however many findings there are.
func TestCompactFitsOneScreen(t *testing.T) {
	res := models.ScanResult{Meta: models.ScanMeta{InputPath: "big"}}
	for i := 0; i < 400; i++ {
		f := fixNow(fmt.Sprintf("pkg%d", i), "1.0.0", fmt.Sprintf("CVE-%d", i), models.Signals{KEV: true}, "1.0.1", nil)
		if i%2 == 0 {
			f.Verdict = models.VerdictReview
		}
		res.Findings = append(res.Findings, f)
		res.Components = append(res.Components, f.Component)
	}
	res.Summary = models.ScanSummary{Total: 400, FixNow: 200, Review: 200}
	for i := 0; i < 40; i++ {
		res.Meta.Projects = append(res.Meta.Projects, models.ProjectSummary{Label: fmt.Sprintf("repo/p%d", i), Summary: models.ScanSummary{FixNow: 1, Review: 2}})
	}
	var buf bytes.Buffer
	ui.RenderScanCompact(&buf, res)
	lines := strings.Count(buf.String(), "\n")
	require.LessOrEqual(t, lines, 45, buf.String())
	require.Contains(t, buf.String(), "+190 more packages: --full")
}

func TestCompactCompromisedFirstAndNotInUpgrades(t *testing.T) {
	mal := fixNow("colors", "1.4.1", "MAL-1", models.Signals{Malicious: true, Sabotage: true}, "", nil)
	mal.Remediation = &models.Remediation{Compromised: true, Sabotage: true}
	res := models.ScanResult{
		Meta:       models.ScanMeta{InputPath: "app"},
		Summary:    models.ScanSummary{Total: 2, FixNow: 2, Funnel: &models.Funnel{Compromised: 1}},
		Findings:   []models.Finding{fixNow("lodash", "4.17.20", "CVE-1", models.Signals{KEV: true}, "4.17.21", nil), mal},
		Components: []models.Component{{Name: "colors", Version: "1.4.1", Direct: true}, {Name: "lodash", Version: "4.17.20", Direct: true}},
	}
	var buf bytes.Buffer
	ui.RenderScanCompact(&buf, res)
	out := buf.String()
	require.Contains(t, out, "1 on compromised releases")
	require.Less(t, strings.Index(out, "colors@1.4.1"), strings.Index(out, "lodash@4.17.20"))
	require.Contains(t, out, "SAB")
	require.Contains(t, out, "remove this version")
	up := out[strings.Index(out, "Upgrades"):]
	require.NotContains(t, up, "colors")
	require.Contains(t, up, "lodash ≥ 4.17.21")
}

func TestCompactNoFindings(t *testing.T) {
	var buf bytes.Buffer
	ui.RenderScanCompact(&buf, models.ScanResult{Meta: models.ScanMeta{InputPath: "app", ComponentCount: 3}})
	require.Contains(t, buf.String(), "No known advisories affect these packages.")
	require.NotContains(t, buf.String(), "FIX NOW")
}
