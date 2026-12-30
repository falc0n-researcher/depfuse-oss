package report_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/report"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func TestRenderSARIF(t *testing.T) {
	var buf bytes.Buffer
	result := models.ScanResult{
		Findings: []models.Finding{{
			Component: models.Component{
				Name: "express", Version: "4.17.1", Scope: models.ScopeProd, Direct: true,
				Path: []string{"express"}, Manifest: "package.json",
			},
			CveMatch: models.CveMatch{
				CVEID: "CVE-2022-24999", Summary: "Prototype pollution in qs",
			},
			Classification: models.Classification{Priority: models.PriorityP2},
			Verdict:        models.VerdictReview,
			VerdictReason:  "T2 in production dependency",
			ExposureNote:   "production dependency, direct",
		}},
	}
	require.NoError(t, report.RenderSARIF(&buf, result, "1.0.0"))

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &parsed))
	require.Equal(t, "2.1.0", parsed["version"])
	runs := parsed["runs"].([]any)
	require.Len(t, runs, 1)
	run := runs[0].(map[string]any)
	results := run["results"].([]any)
	require.Len(t, results, 1)
	res := results[0].(map[string]any)
	require.Equal(t, "CVE-2022-24999", res["ruleId"])
}

func TestRenderSARIFRunLevelCoverageProperties(t *testing.T) {
	var buf bytes.Buffer
	result := models.ScanResult{
		Meta: models.ScanMeta{
			Coverage: &models.ScanCoverageMeta{
				Status: "partial", Message: "embedded weaponized-only index",
				UnresolvedCount: 2, PeerDependencyCount: 3, SnapshotMode: "embedded-snapshot",
			},
		},
	}
	require.NoError(t, report.RenderSARIF(&buf, result, "1.0.0"))

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &parsed))
	run := parsed["runs"].([]any)[0].(map[string]any)
	props := run["properties"].(map[string]any)
	require.Equal(t, "partial", props["coverageStatus"])
	require.Equal(t, "embedded-snapshot", props["snapshotMode"])
	require.Equal(t, "2", props["unresolvedCount"])
	require.Equal(t, "3", props["peerDependencyCount"])
}

func TestRenderSARIFNoCoverageOmitsProperties(t *testing.T) {
	var buf bytes.Buffer
	result := models.ScanResult{}
	require.NoError(t, report.RenderSARIF(&buf, result, "1.0.0"))

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &parsed))
	run := parsed["runs"].([]any)[0].(map[string]any)
	require.Nil(t, run["properties"])
}

func TestRenderSARIFVerdictLevelsFlowsAndSuppressions(t *testing.T) {
	res := vexFixture()
	res.Findings[1].Reachability.CallPaths = []models.CallPath{{Steps: []models.CallStep{
		{File: "src/routes/report.js", Line: 5, Column: 18, Symbol: "_.template()"},
		{Symbol: "lodash.template"},
	}}}
	var buf bytes.Buffer
	require.NoError(t, report.RenderSARIF(&buf, res, "1.0.0"))

	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }     `json:"artifactLocation"`
						Region           *struct{ StartLine int } `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				CodeFlows    []any `json:"codeFlows"`
				Suppressions []struct {
					Kind          string `json:"kind"`
					Justification string `json:"justification"`
				} `json:"suppressions"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
	run := log.Runs[0]

	ids := []string{}
	for _, r := range run.Tool.Driver.Rules {
		ids = append(ids, r.ID)
		require.Equal(t, []any{"security", "dependency", "npm"}, r.Properties["tags"])
	}
	require.Equal(t, []string{"CVE-2020-11022", "CVE-2021-23337", "CVE-2023-45133"}, ids, "rules sorted")

	jq, lo, babel := run.Results[0], run.Results[1], run.Results[3]
	require.Equal(t, "note", jq.Level)
	require.Len(t, jq.Suppressions, 1)
	require.Equal(t, "external", jq.Suppressions[0].Kind)
	require.Contains(t, jq.Suppressions[0].Justification, "vulnerable_code_not_in_execute_path")

	require.Equal(t, "error", lo.Level)
	require.Empty(t, lo.Suppressions)
	require.Equal(t, "src/routes/report.js", lo.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	require.Equal(t, 5, lo.Locations[0].PhysicalLocation.Region.StartLine)
	require.Len(t, lo.CodeFlows, 1)
	require.NotEqual(t, lo.PartialFingerprints, run.Results[2].PartialFingerprints, "nested copy fingerprints differ")

	require.Equal(t, "warning", babel.Level)
	require.Equal(t, "package.json", babel.Locations[0].PhysicalLocation.ArtifactLocation.URI)
}

func TestRenderSARIFManifestRelativeToScanRoot(t *testing.T) {
	root := t.TempDir()
	res := models.ScanResult{
		Meta: models.ScanMeta{InputPath: root},
		Findings: []models.Finding{{
			Component: models.Component{Name: "qs", Version: "6.7.0", Manifest: filepath.Join(root, "api", "package.json")},
			CveMatch:  models.CveMatch{CVEID: "CVE-2022-24999"},
			Verdict:   models.VerdictReview,
		}},
	}
	var buf bytes.Buffer
	require.NoError(t, report.RenderSARIF(&buf, res, "1.0.0"))
	require.Contains(t, buf.String(), `"uri": "api/package.json"`)
}
