package scan_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/clock"
	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/internal/report"
	"github.com/falc0n-researcher/depfuse-oss/internal/scan"
	"github.com/falc0n-researcher/depfuse-oss/internal/testdata"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

const (
	demoNextCVE   = "CVE-2025-29927"
	demoJQueryCVE = "CVE-2019-11358"
)

func TestGoldenScanDemoPackage(t *testing.T) {
	root := repoRoot(t)
	fixture := filepath.Join(root, testdata.DemoFixtureRoot)
	dbPath := filepath.Join(t.TempDir(), "intel.db")

	require.NoError(t, testdata.SeedIntelDB(dbPath, filepath.Join(root, testdata.DemoFixtureRoot)))

	runner := &scan.Runner{}
	store, err := intel.Open(dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	runner.Store = store

	result, code, err := runner.Run(context.Background(), scan.Options{
		Path:    fixture,
		Offline: true,
		DBPath:  dbPath,
		Format:  "json",
		Quiet:   true,
	})
	require.NoError(t, err)
	require.Equal(t, 0, code)
	require.Greater(t, result.Meta.ComponentCount, 3)
	require.Greater(t, result.Summary.Total, 5)

	var nextHold, jqueryFix *models.Finding
	for i := range result.Findings {
		f := &result.Findings[i]
		switch {
		case f.Component.Name == "next" && f.CveMatch.CVEID == demoNextCVE:
			nextHold = f
		case f.Component.Name == "jquery" && f.CveMatch.CVEID == demoJQueryCVE:
			jqueryFix = f
		}
	}

	require.NotNil(t, nextHold, "expected Exploited FIX NOW on next@%s", demoNextCVE)
	require.Equal(t, models.PriorityP0, nextHold.Classification.Priority)
	require.True(t, nextHold.Classification.Signals.KEV)
	require.Equal(t, models.VerdictFixNow, nextHold.Verdict)

	// Weaponized (Exploit-DB) but the widget never reaches the deep-extend
	// sink: suppressed, whatever its exploit evidence.
	require.NotNil(t, jqueryFix, "expected suppressed jquery@%s", demoJQueryCVE)
	require.Equal(t, models.PriorityP2, jqueryFix.Classification.Priority)
	require.True(t, jqueryFix.Classification.Signals.ExploitDB)
	require.Equal(t, models.VerdictSuppressed, jqueryFix.Verdict)
	require.Contains(t, jqueryFix.VerdictReason, "vulnerable_code_not_in_execute_path")

	require.Equal(t, 1, result.Summary.FixNow)
	// jquery deep extend and lodash unset/omit are both never called; the
	// rest are on packages npm's lockfile marks as development-only.
	devOnly := 0
	for _, f := range result.Findings {
		if f.Reachability != nil && f.Reachability.Status == models.ReachNotInProduction {
			devOnly++
			require.Equal(t, models.ScopeDev, f.Component.Scope)
			require.Equal(t, models.VerdictSuppressed, f.Verdict, "%s@%s has no exploit signal", f.Component.Name, f.Component.Version)
			require.Contains(t, f.VerdictReason, "component_not_present")
		}
	}
	require.Equal(t, 13, devOnly)
	require.Equal(t, 2+devOnly, result.Summary.Suppressed)
	require.Equal(t, result.Summary.Total, result.Summary.FixNow+result.Summary.Review+result.Summary.Suppressed)

	fn := result.Summary.Funnel
	require.NotNil(t, fn)
	require.Equal(t, result.Summary.Total, fn.Flagged)
	require.Equal(t, fn.Flagged, fn.Reachable+fn.PotentiallyReachable+fn.NotReached+fn.DevOnly)
	require.Equal(t, 2, fn.NotReached)
	require.Equal(t, devOnly, fn.DevOnly)
	require.Equal(t, 1, fn.FixNow)
	require.GreaterOrEqual(t, fn.Weaponized, 2)

	require.NotNil(t, result.Meta.VerdictPolicy)
	require.Equal(t, 0.10, result.Meta.VerdictPolicy.EPSSThreshold)

	// Findings are ranked FIX NOW, then REVIEW, then SUPPRESSED.
	for i := 1; i < len(result.Findings); i++ {
		require.LessOrEqual(t, result.Findings[i-1].Verdict.Rank(), result.Findings[i].Verdict.Rank())
	}
}

func TestGoldenScanDemoPackageNoReachNeverSuppresses(t *testing.T) {
	root := repoRoot(t)
	fixture := filepath.Join(root, testdata.DemoFixtureRoot)
	dbPath := filepath.Join(t.TempDir(), "intel.db")
	require.NoError(t, testdata.SeedIntelDB(dbPath, fixture))

	store, err := intel.Open(dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	result, _, err := (&scan.Runner{Store: store}).Run(context.Background(), scan.Options{
		Path: fixture, Offline: true, DBPath: dbPath, Format: "json", Quiet: true, NoHistory: true, NoReach: true,
	})
	require.NoError(t, err)
	require.Zero(t, result.Summary.Suppressed)
	require.Nil(t, result.Summary.Funnel)
	for _, f := range result.Findings {
		if f.Component.Name == "jquery" && f.CveMatch.CVEID == demoJQueryCVE {
			require.Equal(t, models.VerdictFixNow, f.Verdict, "unanalyzed weaponized findings stay FIX NOW")
			require.Contains(t, f.VerdictReason, "not analyzed")
		}
	}
}

func TestGoldenScanDemoPackageCIFailsOnT0(t *testing.T) {
	root := repoRoot(t)
	fixture := filepath.Join(root, testdata.DemoFixtureRoot)
	dbPath := filepath.Join(t.TempDir(), "intel.db")
	require.NoError(t, testdata.SeedIntelDB(dbPath, filepath.Join(root, testdata.DemoFixtureRoot)))

	store, err := intel.Open(dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	runner := &scan.Runner{Store: store}
	_, code, err := runner.Run(context.Background(), scan.Options{
		Path:    fixture,
		Offline: true,
		DBPath:  dbPath,
		Format:  "json",
		Quiet:   true,
		CI:      true,
		FailOn:  "fix-now",
	})
	require.NoError(t, err)
	require.Equal(t, 1, code)
}

func TestGoldenScanDemoPackageReachability(t *testing.T) {
	root := repoRoot(t)
	fixture := filepath.Join(root, testdata.DemoFixtureRoot)
	dbPath := filepath.Join(t.TempDir(), "intel.db")
	require.NoError(t, testdata.SeedIntelDB(dbPath, fixture))

	store, err := intel.Open(dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	result, _, err := (&scan.Runner{Store: store}).Run(context.Background(), scan.Options{
		Path: fixture, Offline: true, DBPath: dbPath, Format: "json", Quiet: true, NoHistory: true,
	})
	require.NoError(t, err)

	meta := result.Meta.Reachability
	require.NotNil(t, meta)
	require.Equal(t, 5, meta.FilesParsed)
	require.Zero(t, meta.FilesFailed)
	require.NotEmpty(t, meta.SymbolsHash)

	byCVE := map[string]*models.Reachability{}
	for i := range result.Findings {
		f := &result.Findings[i]
		require.NotNil(t, f.Reachability, "%s %s", f.Component.Name, f.CveMatch.CVEID)
		byCVE[f.Component.Name+" "+f.CveMatch.CVEID] = f.Reachability
	}

	// KEV-listed middleware bypass: the demo ships src/middleware.ts.
	r := byCVE["next "+demoNextCVE]
	require.Equal(t, models.ReachReachable, r.Status)
	require.Equal(t, "src/middleware.ts", r.CallPaths[0].Steps[0].File)

	// lodash.template is called in the report route.
	r = byCVE["lodash CVE-2021-23337"]
	require.Equal(t, models.ReachReachable, r.Status)
	require.Equal(t, "src/routes/report.js", r.CallPaths[0].Steps[1].File)
	require.Equal(t, 5, r.CallPaths[0].Steps[1].Line)

	// The widget only uses $(fn) and .text(): deep extend is never reached.
	r = byCVE["jquery "+demoJQueryCVE]
	require.Equal(t, models.ReachNotReached, r.Status)

	// qs is only used inside express: never suppressed.
	for key, r := range byCVE {
		if len(key) > 3 && key[:3] == "qs " {
			require.True(t, r.Status.IsReachable(), key)
		}
	}
}

// Two scans of the same input against the same intel must be byte-identical
// in every machine-readable format once the clock is pinned — even though
// the first scan writes history into the intel database.
func TestGoldenScanDemoPackageIsDeterministic(t *testing.T) {
	t.Setenv(clock.EnvSourceDateEpoch, "1765238400")
	root := repoRoot(t)
	fixture := filepath.Join(root, testdata.DemoFixtureRoot)
	dbPath := filepath.Join(t.TempDir(), "intel.db")
	require.NoError(t, testdata.SeedIntelDB(dbPath, fixture))

	// Run closes its store, so each scan opens the database afresh.
	render := func() [3][]byte {
		store, err := intel.Open(dbPath)
		require.NoError(t, err)
		result, _, err := (&scan.Runner{Store: store}).Run(context.Background(), scan.Options{
			Path: fixture, Offline: true, DBPath: dbPath, Format: "json", Quiet: true, SkipEmit: true,
		})
		require.NoError(t, err)
		require.Equal(t, "2025-12-09T00:00:00Z", result.Meta.Timestamp.Format(time.RFC3339))
		require.Zero(t, result.Meta.DurationMS)
		js, err := json.Marshal(result)
		require.NoError(t, err)
		var sarif, vex bytes.Buffer
		require.NoError(t, report.RenderSARIF(&sarif, result, "test"))
		require.NoError(t, report.RenderOpenVEX(&vex, result, "test"))
		return [3][]byte{js, sarif.Bytes(), vex.Bytes()}
	}
	first, second := render(), render()
	for i, name := range []string{"json", "sarif", "openvex"} {
		a, b := string(first[i]), string(second[i])
		if a != b {
			n := 0
			for n < len(a) && n < len(b) && a[n] == b[n] {
				n++
			}
			lo := max(0, n-300)
			t.Fatalf("%s differs at byte %d:\n first: %s\nsecond: %s", name, n, a[lo:min(len(a), n+200)], b[lo:min(len(b), n+200)])
		}
	}
}
