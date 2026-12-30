package resolve

import (
	"os"
	"path/filepath"
	"testing"
)

// A lockfile nothing can be read from must not look like a clean project.
func TestEmptyLockfileIsIncomplete(t *testing.T) {
	for manifest, want := range map[string]string{
		`{"dependencies":{"a":"1.0.0"}}`:       CoverageIncomplete,
		`{"devDependencies":{"a":"^1"}}`:       CoverageIncomplete,
		`{"dependencies":{"a":"workspace:*"}}`: CoverageComplete,
		`{}`:                                   CoverageComplete,
	} {
		dir := t.TempDir()
		for name, text := range map[string]string{"package.json": manifest, "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got := ComputeCoverage(dir, nil, TreeStats{}, 0, SnapshotModeDailyBundle); got.Status != want {
			t.Errorf("%s: status %s, want %s", manifest, got.Status, want)
		}
	}
}
