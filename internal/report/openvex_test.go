package report_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/report"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func vexFixture() models.ScanResult {
	jquery := models.Component{Name: "jquery", Version: "3.4.1", PURL: "pkg:npm/jquery@3.4.1"}
	lodash := models.Component{Name: "lodash", Version: "4.17.19", PURL: "pkg:npm/lodash@4.17.19"}
	nested := lodash
	nested.InstallPath = "node_modules/sanitize-html/node_modules/lodash"
	return models.ScanResult{
		Meta: models.ScanMeta{
			Timestamp: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			Project:   &models.ProjectRef{Name: "demo", Version: "1.0.0", PURL: "pkg:npm/demo@1.0.0"},
			Reachability: &models.ReachabilityMeta{
				Analyzer: "depfuse-reach/1 (esbuild v0.28.2)", SymbolsVersion: "2026.12.08-2",
			},
		},
		Findings: []models.Finding{
			{
				Component: jquery,
				CveMatch:  models.CveMatch{CVEID: "CVE-2020-11022", GHSAID: "GHSA-gxr4-xjj5-5px2"},
				Verdict:   models.VerdictSuppressed,
				Reachability: &models.Reachability{
					Status: models.ReachNotReached, Tier: models.TierFunction,
					Reason:  "App code imports jquery but never calls html.",
					Symbols: []string{"jquery.html"},
				},
			},
			{
				Component: lodash,
				CveMatch:  models.CveMatch{CVEID: "CVE-2021-23337"},
				Verdict:   models.VerdictFixNow,
				Remediation: &models.Remediation{
					Installed: "4.17.19", FixVersion: "4.17.21", Jump: models.JumpPatch, FixAvailable: true,
				},
				Reachability: &models.Reachability{
					Status: models.ReachReachable, Reason: "App code calls lodash.template.",
				},
			},
			{
				// A nested copy of the same version that is not reached must not
				// turn the shared purl into not_affected.
				Component: nested,
				CveMatch:  models.CveMatch{CVEID: "CVE-2021-23337"},
				Verdict:   models.VerdictSuppressed,
				Reachability: &models.Reachability{
					Status: models.ReachNotReached, Reason: "never called",
				},
			},
			{
				Component: models.Component{Name: "@babel/traverse", Version: "7.22.0"},
				CveMatch:  models.CveMatch{CVEID: "CVE-2023-45133"},
				Verdict:   models.VerdictReview,
				Reachability: &models.Reachability{
					Status: models.ReachPotentiallyReachable, Reason: "No curated vulnerable-symbol data for this advisory.",
				},
			},
		},
	}
}

func TestOpenVEXStatements(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, report.RenderOpenVEX(&buf, vexFixture(), "1.2.3"))

	var doc report.VEXDocument
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))
	require.Equal(t, "https://openvex.dev/ns/v0.2.0", doc.Context)
	require.Equal(t, "2026-12-01T00:00:00Z", doc.Timestamp)
	require.Contains(t, doc.Tooling, "depfuse 1.2.3")
	require.Contains(t, doc.Tooling, "symbols 2026.12.08-2")
	require.Len(t, doc.Statements, 3, "one statement per (vulnerability, purl)")

	byVuln := map[string]report.VEXStatement{}
	for _, st := range doc.Statements {
		byVuln[st.Vulnerability.Name] = st
	}

	jq := byVuln["CVE-2020-11022"]
	require.Equal(t, "not_affected", jq.Status)
	require.Equal(t, "vulnerable_code_not_in_execute_path", jq.Justification)
	require.Contains(t, jq.ImpactStatement, "never calls html")
	require.Contains(t, jq.ImpactStatement, "jquery.html")
	require.Equal(t, []string{"GHSA-gxr4-xjj5-5px2"}, jq.Vulnerability.Aliases)
	require.Equal(t, "pkg:npm/demo@1.0.0", jq.Products[0].ID)
	require.Equal(t, "pkg:npm/jquery@3.4.1", jq.Products[0].Subcomponents[0].ID)

	lo := byVuln["CVE-2021-23337"]
	require.Equal(t, "affected", lo.Status, "the reached copy wins over the unreached nested copy")
	require.Empty(t, lo.Justification)
	require.Contains(t, lo.ActionStatement, "4.17.21")

	babel := byVuln["CVE-2023-45133"]
	require.Equal(t, "under_investigation", babel.Status)
	require.Equal(t, "pkg:npm/%40babel/traverse@7.22.0", babel.Products[0].Subcomponents[0].ID)
}

func TestOpenVEXIsDeterministic(t *testing.T) {
	a, b := vexFixture(), vexFixture()
	b.Findings[0], b.Findings[3] = b.Findings[3], b.Findings[0]

	var bufA, bufB bytes.Buffer
	require.NoError(t, report.RenderOpenVEX(&bufA, a, "1.2.3"))
	require.NoError(t, report.RenderOpenVEX(&bufB, b, "1.2.3"))
	require.Equal(t, bufA.String(), bufB.String())

	var doc report.VEXDocument
	require.NoError(t, json.Unmarshal(bufA.Bytes(), &doc))
	require.Regexp(t, `^https://openvex.dev/docs/public/depfuse-[0-9a-f]{16}$`, doc.ID)
}

func TestOpenVEXWithoutReachabilityNeverClaimsNotAffected(t *testing.T) {
	res := vexFixture()
	for i := range res.Findings {
		res.Findings[i].Reachability = nil
	}
	doc := report.BuildOpenVEX(res, "dev")
	for _, st := range doc.Statements {
		require.Equal(t, "under_investigation", st.Status)
	}
}

func TestVEXDevOnly(t *testing.T) {
	dev := &models.Reachability{Status: models.ReachNotInProduction, Reason: "development dependency"}
	sup := models.Finding{Verdict: models.VerdictSuppressed, Reachability: dev}
	require.Equal(t, report.VEXNotAffected, report.VEXStatus(sup))
	fix := models.Finding{Verdict: models.VerdictFixNow, Reachability: dev}
	require.Equal(t, report.VEXUnderInvestigation, report.VEXStatus(fix), "weaponized dev-only is not declared unaffected")
}

func TestVEXNotLoaded(t *testing.T) {
	nl := &models.Reachability{Status: models.ReachNotReached, Tier: models.TierLoaded}
	require.Equal(t, report.VEXNotAffected, report.VEXStatus(models.Finding{Verdict: models.VerdictSuppressed, Reachability: nl}))
	require.Equal(t, report.VEXUnderInvestigation, report.VEXStatus(models.Finding{Verdict: models.VerdictFixNow, Reachability: nl}))
}
