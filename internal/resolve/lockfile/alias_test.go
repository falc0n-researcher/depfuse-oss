package lockfile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/resolve/lockfile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// An alias ("lodash4": "npm:lodash@4.17.15") is matched as the real package
// and remembers the name code imports, in every lockfile format.
func TestAliasKeepsRealNameAndImportName(t *testing.T) {
	manifest := `{"name":"a","dependencies":{"lodash4":"npm:lodash@4.17.15","lodash":"4.17.21"}}`
	npm := func(lock string) []models.Component {
		dir := t.TempDir()
		mp, lp := filepath.Join(dir, "package.json"), filepath.Join(dir, "package-lock.json")
		require.NoError(t, os.WriteFile(mp, []byte(manifest), 0o644))
		require.NoError(t, os.WriteFile(lp, []byte(lock), 0o644))
		deps, err := lockfile.LoadManifestDeps(mp)
		require.NoError(t, err)
		out, err := lockfile.ParseNPM(mp, deps, lp)
		require.NoError(t, err)
		return out
	}
	for name, comps := range map[string][]models.Component{
		"npm 3": npm(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash4":"npm:lodash@4.17.15","lodash":"4.17.21"}},
			"node_modules/lodash4":{"name":"lodash","version":"4.17.15"},"node_modules/lodash":{"version":"4.17.21"}}}`),
		"npm 1": npm(`{"lockfileVersion":1,"dependencies":{"lodash4":{"version":"npm:lodash@4.17.15"},"lodash":{"version":"4.17.21"}}}`),
		"pnpm": parseWith(t, manifest, "pnpm-lock.yaml", `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash: {specifier: 4.17.21, version: 4.17.21}
      lodash4: {specifier: npm:lodash@4.17.15, version: lodash@4.17.15}
packages:
  lodash@4.17.15: {resolution: {integrity: x}}
  lodash@4.17.21: {resolution: {integrity: x}}
snapshots:
  lodash@4.17.15: {}
  lodash@4.17.21: {}
`, nil),
		"yarn": parseWith(t, manifest, "yarn.lock", "# yarn lockfile v1\n\n\"lodash4@npm:lodash@4.17.15\":\n  version \"4.17.15\"\n\nlodash@4.17.21:\n  version \"4.17.21\"\n", nil),
		"bun": parseWith(t, manifest, "bun.lock", `{"lockfileVersion":1,"workspaces":{"":{"name":"a","dependencies":{"lodash":"4.17.21","lodash4":"npm:lodash@4.17.15"}}},
			"packages":{"lodash":["lodash@4.17.21","",{},"x"],"lodash4":["lodash@4.17.15","",{},"x"]}}`, nil),
	} {
		t.Run(name, func(t *testing.T) {
			got := byID(comps)
			require.Len(t, got, 2)
			require.Equal(t, []string{"lodash4"}, got["lodash@4.17.15"].InstalledAs())
			require.Equal(t, []string{"lodash"}, got["lodash@4.17.21"].InstalledAs())
			require.True(t, got["lodash@4.17.15"].Direct)
			require.True(t, models.AppResolvable(got["lodash@4.17.15"].InstallPath))
		})
	}
}

func TestAliasInManifestOnly(t *testing.T) {
	comps, err := lockfile.ParseManifestOnly("package.json", lockfile.ManifestDeps{
		Prod: map[string]bool{"a": true}, Specs: map[string]string{"a": "npm:@scope/real@1.2.3"}})
	require.NoError(t, err)
	require.Equal(t, "@scope/real", comps[0].Name)
	require.Equal(t, "1.2.3", comps[0].Version)
	require.Equal(t, []string{"a"}, comps[0].ImportNames)
}
