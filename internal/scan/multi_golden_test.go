package scan_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/internal/scan"
	"github.com/falc0n-researcher/depfuse-oss/internal/testdata"
	"github.com/stretchr/testify/require"
)

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	}))
}

// Two copies of the demo app under one directory with no top-level
// package.json: each is its own project, and the combined result is the sum.
func TestGoldenScanMultiProject(t *testing.T) {
	root := repoRoot(t)
	fixture := filepath.Join(root, testdata.DemoFixtureRoot)
	dbPath := filepath.Join(t.TempDir(), "intel.db")
	require.NoError(t, testdata.SeedIntelDB(dbPath, fixture))
	// Run closes the store it is given, so each run opens its own.
	run := func(path string, inputs ...string) (int, []string, map[string]int) {
		store, err := intel.Open(dbPath)
		require.NoError(t, err)
		res, _, err := (&scan.Runner{Store: store}).Run(context.Background(), scan.Options{
			Path: path, Inputs: inputs, Offline: true, DBPath: dbPath, Format: "json", Quiet: true, NoHistory: true, SkipEmit: true,
		})
		require.NoError(t, err)
		var labels []string
		for _, p := range res.Meta.Projects {
			labels = append(labels, p.Label)
		}
		per := map[string]int{}
		for _, f := range res.Findings {
			per[f.Project]++
		}
		return res.Summary.Total, labels, per
	}

	single, labels, _ := run(fixture)
	require.Empty(t, labels, "a single project keeps the single-project output")

	mono := filepath.Join(t.TempDir(), "mono")
	copyTree(t, fixture, filepath.Join(mono, "apps", "web"))
	copyTree(t, fixture, filepath.Join(mono, "apps", "admin"))
	total, labels, per := run(mono)
	require.Equal(t, []string{"mono/apps/admin", "mono/apps/web"}, labels)
	require.Equal(t, 2*single, total)
	require.Equal(t, single, per["mono/apps/web"])
	require.Equal(t, single, per["mono/apps/admin"])

	// Several inputs combine the same way.
	other := filepath.Join(t.TempDir(), "other")
	copyTree(t, fixture, other)
	total, labels, _ = run(mono, other)
	require.Equal(t, []string{"mono/apps/admin", "mono/apps/web", "other"}, labels)
	require.Equal(t, 3*single, total)
}
