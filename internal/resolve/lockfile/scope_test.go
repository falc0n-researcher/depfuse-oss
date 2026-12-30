package lockfile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/resolve/lockfile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// npm's "dev" flag decides scope, not the manifest: semver is declared as a
// devDependency but a production dependency also loads it, so npm keeps it
// (no dev flag) and it must stay prod. vite and its esbuild are dev-only.
func TestNPMScopeComesFromLockfileDevFlag(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "package.json")
	require.NoError(t, os.WriteFile(manifest, []byte(`{"dependencies":{"make-dir":"3.1.0"},"devDependencies":{"semver":"6.3.0","vite":"5.4.0"}}`), 0o644))
	lock := filepath.Join(dir, "package-lock.json")
	require.NoError(t, os.WriteFile(lock, []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"make-dir": "3.1.0"}, "devDependencies": {"semver": "6.3.0", "vite": "5.4.0"}},
    "node_modules/make-dir": {"version": "3.1.0", "dependencies": {"semver": "^6.0.0"}},
    "node_modules/semver": {"version": "6.3.0"},
    "node_modules/vite": {"version": "5.4.0", "dev": true, "dependencies": {"esbuild": "^0.21.3"}},
    "node_modules/esbuild": {"version": "0.21.5", "dev": true}
  }
}`), 0o644))
	deps, err := lockfile.LoadManifestDeps(manifest)
	require.NoError(t, err)
	comps, err := lockfile.ParseNPM(manifest, deps, lock)
	require.NoError(t, err)

	by := map[string]models.Component{}
	for _, c := range comps {
		by[c.Name] = c
		require.True(t, c.ScopeExact, c.Name)
	}
	require.Equal(t, models.ScopeProd, by["semver"].Scope, "a prod path loads it")
	require.True(t, by["semver"].Direct)
	require.Equal(t, models.ScopeProd, by["make-dir"].Scope)
	require.Equal(t, models.ScopeDev, by["vite"].Scope)
	require.Equal(t, models.ScopeDev, by["esbuild"].Scope)
}

func TestNPMLoadFacts(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "package.json")
	require.NoError(t, os.WriteFile(manifest, []byte(`{"dependencies":{"webpack":"5.0.0","bcrypt":"5.0.0"}}`), 0o644))
	lock := filepath.Join(dir, "package-lock.json")
	require.NoError(t, os.WriteFile(lock, []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"webpack": "5.0.0", "bcrypt": "5.0.0"}},
    "node_modules/webpack": {"version": "5.0.0", "bin": {"webpack": "bin/webpack.js"}, "peerDependenciesMeta": {"webpack-cli": {"optional": true}}},
    "node_modules/webpack-cli": {"version": "5.0.0"},
    "node_modules/bcrypt": {"version": "5.0.0", "hasInstallScript": true},
    "packages/ui": {"dependencies": {"left-pad": "1.3.0"}},
    "node_modules/left-pad": {"version": "1.3.0"}
  }
}`), 0o644))
	deps, err := lockfile.LoadManifestDeps(manifest)
	require.NoError(t, err)
	comps, err := lockfile.ParseNPM(manifest, deps, lock)
	require.NoError(t, err)
	by := map[string]models.Component{}
	for _, c := range comps {
		by[c.Name] = c
	}
	require.Equal(t, []string{"webpack"}, by["webpack"].Bins)
	require.True(t, by["webpack"].DeclaredByApp)
	require.Equal(t, []string{"webpack"}, by["webpack-cli"].Dependents, "optional peer from peerDependenciesMeta")
	require.False(t, by["webpack-cli"].DeclaredByApp)
	require.True(t, by["bcrypt"].InstallScript)
	require.True(t, by["left-pad"].DeclaredByApp, "declared by a workspace package")
}
