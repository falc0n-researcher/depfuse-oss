package lockfile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/resolve/lockfile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// Mirrors Juice Shop's layout: the app depends on jsonwebtoken@0.4.0 and
// express-jwt, which keeps its own nested jsonwebtoken@0.1.0; sanitize-html
// keeps a nested lodash@2.4.2 while other packages share lodash@4.
func TestNPMDependentsPerInstalledCopy(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "package.json")
	require.NoError(t, os.WriteFile(manifest, []byte(`{"dependencies":{"jsonwebtoken":"0.4.0","express-jwt":"0.1.3","sanitize-html":"1.4.2","finale-rest":"1.0.0"}}`), 0o644))
	lock := filepath.Join(dir, "package-lock.json")
	require.NoError(t, os.WriteFile(lock, []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"jsonwebtoken": "0.4.0", "express-jwt": "0.1.3", "sanitize-html": "1.4.2", "finale-rest": "1.0.0"}},
    "node_modules/jsonwebtoken": {"version": "0.4.0"},
    "node_modules/express-jwt": {"version": "0.1.3", "dependencies": {"jsonwebtoken": "~0.1.0"}},
    "node_modules/express-jwt/node_modules/jsonwebtoken": {"version": "0.1.0"},
    "node_modules/sanitize-html": {"version": "1.4.2", "dependencies": {"lodash": "2.4.x"}},
    "node_modules/sanitize-html/node_modules/lodash": {"version": "2.4.2"},
    "node_modules/finale-rest": {"version": "1.0.0", "dependencies": {"lodash": "^4"}},
    "node_modules/lodash": {"version": "4.18.1"}
  }
}`), 0o644))
	deps, err := lockfile.LoadManifestDeps(manifest)
	require.NoError(t, err)
	comps, err := lockfile.ParseNPM(manifest, deps, lock)
	require.NoError(t, err)

	by := map[string]models.Component{}
	for _, c := range comps {
		by[c.Name+"@"+c.Version] = c
	}

	jwtTop, jwtNested := by["jsonwebtoken@0.4.0"], by["jsonwebtoken@0.1.0"]
	require.True(t, jwtTop.Direct)
	require.Empty(t, jwtTop.Dependents, "only the app loads the top-level copy")
	require.False(t, jwtNested.Direct, "a nested copy is not the app's direct dependency")
	require.Equal(t, []string{"express-jwt"}, jwtNested.Dependents)
	require.Equal(t, "node_modules/express-jwt/node_modules/jsonwebtoken", jwtNested.InstallPath)
	require.False(t, models.AppResolvable(jwtNested.InstallPath))
	require.True(t, models.AppResolvable(jwtTop.InstallPath))

	require.Equal(t, []string{"sanitize-html"}, by["lodash@2.4.2"].Dependents)
	require.Equal(t, []string{"finale-rest"}, by["lodash@4.18.1"].Dependents)
	for _, c := range comps {
		require.True(t, c.DependentsKnown)
	}
}
