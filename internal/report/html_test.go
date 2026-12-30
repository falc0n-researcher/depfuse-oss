package report_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/report"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// triageFixture is a small project scan with one finding per verdict: a
// reachable weaponized FIX NOW, a reachable REVIEW, an unresolved REVIEW and
// a SUPPRESSED finding.
func triageFixture() models.ScanResult {
	jwtPath := models.CallPath{Steps: []models.CallStep{
		{File: "lib/auth.ts", Line: 3, Symbol: "import jsonwebtoken", Code: "import jwt from 'jsonwebtoken'"},
		{File: "lib/auth.ts", Line: 42, Symbol: "jsonwebtoken.verify", Code: "jwt.verify(token, key)"},
		{Symbol: "jsonwebtoken@0.4.0 jsonwebtoken.verify (vulnerable)"},
	}}
	findings := []models.Finding{
		{
			Component: models.Component{Name: "lodash", Version: "4.17.19", Direct: true, Scope: models.ScopeProd},
			CveMatch:  models.CveMatch{CVEID: "CVE-2021-23337", Summary: "Command Injection in lodash"},
			Classification: models.Classification{
				Signals:  models.Signals{KEV: true, EPSS: 0.71},
				Evidence: []models.Citation{{Source: models.SourceKEV, URL: "https://vulncheck.com/kev/CVE-2021-23337"}},
			},
			Verdict:       models.VerdictFixNow,
			VerdictReason: "Reachable and weaponized",
			Remediation:   &models.Remediation{FixAvailable: true, Installed: "4.17.19", FixVersion: "4.17.21", Jump: models.JumpPatch},
			Reachability: &models.Reachability{
				Status: models.ReachReachable, Tier: 2,
				Reason: "App code reaches lodash.template at app/report.js:88.",
				CallPaths: []models.CallPath{{Steps: []models.CallStep{
					{File: "app/report.js", Line: 88, Symbol: "lodash.template", Code: "_.template(tpl)"},
					{Symbol: "lodash@4.17.19 lodash.template (vulnerable)"},
				}}},
			},
		},
		{
			Component:      models.Component{Name: "jsonwebtoken", Version: "0.4.0", Direct: true},
			CveMatch:       models.CveMatch{CVEID: "CVE-2015-9235", Summary: "Verification Bypass"},
			Classification: models.Classification{Signals: models.Signals{EPSS: 0.08}},
			Verdict:        models.VerdictReview,
			Reachability:   &models.Reachability{Status: models.ReachReachable, CallPaths: []models.CallPath{jwtPath, jwtPath}},
		},
		{
			Component:    models.Component{Name: "qs", Version: "6.7.0", Dependents: []string{"express"}},
			CveMatch:     models.CveMatch{CVEID: "CVE-2022-24999", Summary: "<script>alert(1)</script> prototype pollution"},
			Verdict:      models.VerdictReview,
			Reachability: &models.Reachability{Status: models.ReachPotentiallyReachable, Reason: "no curated vulnerable-symbol data"},
		},
		{
			Component:    models.Component{Name: "jquery", Version: "3.4.1", Direct: true},
			CveMatch:     models.CveMatch{CVEID: "CVE-2020-11022", Summary: "XSS in jQuery"},
			Verdict:      models.VerdictSuppressed,
			Reachability: &models.Reachability{Status: models.ReachNotReached, Reason: "The .html() sink is never called."},
		},
	}
	return models.ScanResult{
		Meta: models.ScanMeta{
			Timestamp:       time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
			SnapshotVersion: "2026-12-10T10:09:23Z",
			SnapshotHash:    "sha256:0123456789abcdef",
			ComponentCount:  40,
			FindingCount:    len(findings),
			Project:         &models.ProjectRef{Name: "shop", Version: "1.0.0"},
			Reachability:    &models.ReachabilityMeta{Analyzer: "depfuse-reach/1", SymbolsVersion: "2026.12.08", FilesParsed: 12},
			VerdictPolicy:   &models.VerdictPolicy{EPSSThreshold: 0.10},
			Feeds:           []models.FeedStamp{{Name: "KEV", LastSuccessAt: "2026-12-10T09:35:55Z", ContentSHA256: "d0626c6568a9ff"}},
		},
		Summary: models.ScanSummary{
			Total: len(findings), FixNow: 1, Review: 2, Suppressed: 1,
			Funnel: report.ComputeFunnel(findings),
		},
		Findings: findings,
	}
}

func renderHTML(t *testing.T, result models.ScanResult) string {
	t.Helper()
	var b strings.Builder
	require.NoError(t, report.RenderHTMLWriter(&b, result))
	return b.String()
}

func TestRenderHTMLTriageFunnelAndMath(t *testing.T) {
	html := renderHTML(t, triageFixture())
	require.Contains(t, html, "<title>shop@1.0.0 · depfuse triage</title>")
	require.Contains(t, html, "You can deprioritize <b>3 of 4</b> alerts (75%).")
	require.Contains(t, html, `Here is the <b class="hot">1</b> that matters`)
	require.Contains(t, html, "dependency CVEs flagged")
	require.Contains(t, html, "2 traced to a call site · 1 not ruled out")
	require.Contains(t, html, "1 not reached (suppressed)")
	require.Contains(t, html, "EPSS ≥ 0.10")
	// Triage math: queues and the stated time assumption.
	require.Contains(t, html, `<div class="queue q-hot"><div class="n">1</div><div class="ql">act now</div>`)
	require.Contains(t, html, `<div class="queue q-warn"><div class="n">2</div><div class="ql">review later</div>`)
	require.Contains(t, html, `<div class="queue q-ok"><div class="n">1</div><div class="ql">skip</div>`)
	require.Contains(t, html, "about <b>30 min</b> instead of <b>2 h</b> at 30 minutes per alert (an assumption")
}

func TestRenderHTMLFixNowCallPathEvidence(t *testing.T) {
	html := renderHTML(t, triageFixture())
	require.Contains(t, html, `<span class="pill pill-hot">FIX NOW</span> 1 finding`)
	require.Contains(t, html, `<a class="chip chip-hot" href="https://vulncheck.com/kev/CVE-2021-23337">KEV</a>`)
	require.Contains(t, html, `<span class="chip chip-warn">EPSS 0.71</span>`)
	require.Contains(t, html, "upgrade to 4.17.21 (patch)")
	require.Contains(t, html, "direct prod dependency")
	// The call site is highlighted and the sink is marked vulnerable.
	require.Contains(t, html, `<li class="step site"><span class="loc">app/report.js:88</span><code>_.template(tpl)</code>`)
	require.Contains(t, html, `<li class="step sink"><span class="loc">lodash@4.17.19 lodash.template</span><span class="tag">vulnerable</span>`)
	// REVIEW rows summarize the call site, not the import line.
	require.Contains(t, html, "lib/auth.ts:42 (+1 more)")
	require.Contains(t, html, `<li class="step"><span class="loc">lib/auth.ts:3</span>`)
}

func TestRenderHTMLSuppressedAndUnresolved(t *testing.T) {
	html := renderHTML(t, triageFixture())
	require.Contains(t, html, `<span class="pill pill-ok">SUPPRESSED</span> 1 finding`)
	require.Contains(t, html, "The .html() sink is never called.")
	require.Contains(t, html, "<code>not_affected</code>")
	require.Contains(t, html, "vulnerable_code_not_in_execute_path")
	require.Contains(t, html, "Not ruled out <span class=\"dim\">(1)</span>")
	require.Contains(t, html, "transitive")
	// Advisory text is escaped, never injected.
	require.NotContains(t, html, "<script>alert(1)</script>")
	require.Contains(t, html, "&lt;script&gt;alert(1)&lt;/script&gt;")
}

// The report is one file: no scripts, stylesheets, fonts or images fetched
// from anywhere.
func TestRenderHTMLSelfContained(t *testing.T) {
	html := renderHTML(t, triageFixture())
	for _, bad := range []string{"<script", "<link", "@import", "src=", "url("} {
		require.NotContains(t, html, bad)
	}
}

func TestRenderHTMLDeterministic(t *testing.T) {
	require.Equal(t, renderHTML(t, triageFixture()), renderHTML(t, triageFixture()))
}

func TestRenderHTMLNoReachabilityBanner(t *testing.T) {
	r := triageFixture()
	r.Meta.Reachability = nil
	require.Contains(t, renderHTML(t, r), "Reachability did not run for this scan")
}

func TestRenderHTMLEmptyAndFile(t *testing.T) {
	r := models.ScanResult{Meta: models.ScanMeta{Timestamp: time.Unix(0, 0).UTC(), InputPath: "/work/app"}}
	html := renderHTML(t, r)
	require.Contains(t, html, "<!DOCTYPE html>")
	require.Contains(t, html, "<h1>app</h1>")
	require.Contains(t, html, "No known vulnerabilities")

	path := filepath.Join(t.TempDir(), "report.html")
	require.NoError(t, report.RenderHTML(path, triageFixture()))
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(b), "depfuse triage")
}

// A cve lookup has advisory verdicts only: no funnel, no "deprioritize".
func TestRenderHTMLAdvisoryOnly(t *testing.T) {
	r := models.ScanResult{
		Meta: models.ScanMeta{Timestamp: time.Unix(0, 0).UTC(), ResolvedPackage: "next@13.5.8"},
		Findings: []models.Finding{{
			Component:      models.Component{Name: "next", Version: "13.5.8"},
			CveMatch:       models.CveMatch{CVEID: "CVE-2025-29927"},
			Classification: models.Classification{Signals: models.Signals{KEV: true}},
			Verdict:        models.VerdictPatchNow,
		}},
	}
	html := renderHTML(t, r)
	require.Contains(t, html, "1 advisory · no project to trace")
	require.Contains(t, html, `<div class="queue q-hot"><div class="n">1</div><div class="ql">patch now</div>`)
	require.NotContains(t, html, "deprioritize")
	require.NotContains(t, html, "Reachability did not run")
	require.Contains(t, html, "PATCH NOW")
}
