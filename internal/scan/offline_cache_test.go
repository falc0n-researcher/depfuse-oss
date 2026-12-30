package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
	"github.com/falc0n-researcher/depfuse-oss/internal/scan"
	"github.com/falc0n-researcher/depfuse-oss/internal/testdata"
	"github.com/stretchr/testify/require"
)

// An offline scan must not write the per-version match cache: the cache is
// consulted before the offline index, so caching an index answer would pin
// it past the next index rebuild.
func TestOfflineScanDoesNotWriteMatchCache(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "intel.db")
	require.NoError(t, testdata.SeedIntelDB(dbPath, filepath.Join(repoRoot(t), testdata.DemoFixtureRoot)))

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"x","dependencies":{"left-pad":"1.3.0"}}`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"name":"x","lockfileVersion":3,"packages":{"":{"dependencies":{"left-pad":"1.3.0"}},"node_modules/left-pad":{"version":"1.3.0"}}}`), 0o644))

	_, _, err := (&scan.Runner{}).Run(context.Background(), scan.Options{Path: dir, Offline: true, DBPath: dbPath, Quiet: true, SkipEmit: true})
	require.NoError(t, err)

	store, err := intel.Open(dbPath)
	require.NoError(t, err)
	defer store.Close()
	_, cached := store.GetOSVMatches("npm", "left-pad", "1.3.0")
	require.False(t, cached, "offline scan cached an index-derived answer")
}
