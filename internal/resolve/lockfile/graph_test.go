package lockfile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/resolve/lockfile"
	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

func parseWith(t *testing.T, manifest, lockName, lock string, extra map[string]string) []models.Component {
	t.Helper()
	dir := t.TempDir()
	mp := filepath.Join(dir, "package.json")
	require.NoError(t, os.WriteFile(mp, []byte(manifest), 0o644))
	lp := filepath.Join(dir, lockName)
	require.NoError(t, os.WriteFile(lp, []byte(lock), 0o644))
	manifests := []string{mp}
	for rel, body := range extra {
		p := filepath.Join(dir, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
		manifests = append(manifests, p)
	}
	deps, err := lockfile.LoadManifestDeps(mp)
	require.NoError(t, err)
	var comps []models.Component
	switch lockName {
	case "pnpm-lock.yaml":
		comps, err = lockfile.ParsePNPM(mp, deps, lp)
	case "bun.lock":
		comps, err = lockfile.ParseBun(mp, deps, lp)
	default:
		comps, err = lockfile.ParseYarnWorkspace(mp, manifests, deps, lp)
	}
	require.NoError(t, err)
	return comps
}

func byID(comps []models.Component) map[string]models.Component {
	out := map[string]models.Component{}
	for _, c := range comps {
		out[c.Name+"@"+c.Version] = c
	}
	return out
}

// pnpm 9: every installed version is a component; scope follows the graph.
// semver@7 is reached from a production dependency and from vite (dev), so it
// is production; semver@6 is reached only from vite, so it is dev-only.
const pnpmV9Graph = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      express:
        specifier: ^4.0.0
        version: 4.21.0
      shared:
        specifier: workspace:*
        version: link:packages/shared
    devDependencies:
      vite:
        specifier: ^5.0.0
        version: 5.4.0(@types/node@20.0.0)
  packages/shared:
    dependencies:
      '@scope/util':
        specifier: 1.0.0
        version: 1.0.0

packages:
  express@4.21.0:
    resolution: {integrity: x}
  semver@7.6.0:
    resolution: {integrity: x}
    hasBin: true
  semver@6.3.1:
    resolution: {integrity: x}
    hasBin: true
  vite@5.4.0:
    resolution: {integrity: x}
    hasBin: true
  '@types/node@20.0.0':
    resolution: {integrity: x}
  '@scope/util@1.0.0':
    resolution: {integrity: x}
  fsevents@2.3.3:
    resolution: {integrity: x}

snapshots:
  express@4.21.0:
    dependencies:
      semver: 7.6.0
  semver@7.6.0: {}
  semver@6.3.1: {}
  '@types/node@20.0.0': {}
  '@scope/util@1.0.0': {}
  fsevents@2.3.3:
    optional: true
  vite@5.4.0(@types/node@20.0.0):
    dependencies:
      semver: 6.3.1
      '@types/node': 20.0.0
    optionalDependencies:
      fsevents: 2.3.3
      rollup-linux: 1.0.0
`

func TestPNPMGraphScopeAndVersions(t *testing.T) {
	c := byID(parseWith(t, `{"dependencies":{"express":"^4.0.0"},"devDependencies":{"vite":"^5.0.0"}}`, "pnpm-lock.yaml", pnpmV9Graph, nil))
	require.Len(t, c, 7, "both semver versions are kept")
	require.Equal(t, models.ScopeProd, c["semver@7.6.0"].Scope)
	require.Equal(t, models.ScopeDev, c["semver@6.3.1"].Scope)
	require.Equal(t, models.ScopeDev, c["vite@5.4.0"].Scope)
	require.Equal(t, models.ScopeDev, c["fsevents@2.3.3"].Scope)
	require.Equal(t, models.ScopeProd, c["@scope/util@1.0.0"].Scope, "a workspace package's dependency")
	for id, x := range c {
		require.True(t, x.ScopeExact, id)
		require.True(t, x.DependentsKnown, id)
		require.True(t, x.LoadInfoMissing, "pnpm 9 does not record install scripts: %s", id)
	}
	require.True(t, c["vite@5.4.0"].Direct)
	require.False(t, c["semver@6.3.1"].Direct)
	require.Equal(t, []string{"vite"}, c["semver@6.3.1"].Dependents)
	require.Equal(t, []string{"express", "semver"}, c["semver@7.6.0"].Path)
	require.Equal(t, lockfile.PathConfidenceExact, c["semver@7.6.0"].PathConfidence)
}

// A dependency edge pnpm cannot resolve leaves the graph incomplete: no
// scope may be called exact.
func TestPNPMUnresolvedEdgeIsNotExact(t *testing.T) {
	lock := `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      vite:
        specifier: 5.4.0
        version: 5.4.0
packages:
  vite@5.4.0:
    resolution: {integrity: x}
snapshots:
  vite@5.4.0:
    dependencies:
      esbuild: 0.21.0
`
	for id, x := range byID(parseWith(t, `{"devDependencies":{"vite":"5.4.0"}}`, "pnpm-lock.yaml", lock, nil)) {
		require.False(t, x.ScopeExact, id)
		require.False(t, x.DependentsKnown, id)
	}
}

// pnpm 6 keys start with a slash and record requiresBuild, so install
// scripts are known.
func TestPNPMV6Graph(t *testing.T) {
	lock := `lockfileVersion: '6.0'

dependencies:
  bcrypt:
    specifier: 5.0.0
    version: 5.0.0

devDependencies:
  jest:
    specifier: 29.0.0
    version: 29.0.0

packages:
  /bcrypt@5.0.0:
    resolution: {integrity: x}
    requiresBuild: true
    dev: false
  /jest@29.0.0:
    resolution: {integrity: x}
    hasBin: true
    dependencies:
      chalk: 4.1.2
    dev: true
  /chalk@4.1.2:
    resolution: {integrity: x}
    dev: true
`
	c := byID(parseWith(t, `{"dependencies":{"bcrypt":"5.0.0"},"devDependencies":{"jest":"29.0.0"}}`, "pnpm-lock.yaml", lock, nil))
	require.Equal(t, models.ScopeDev, c["chalk@4.1.2"].Scope)
	require.Equal(t, models.ScopeProd, c["bcrypt@5.0.0"].Scope)
	require.True(t, c["bcrypt@5.0.0"].InstallScript)
	require.False(t, c["chalk@4.1.2"].LoadInfoMissing)
	require.True(t, c["jest@29.0.0"].LoadInfoMissing, "declared with commands whose names pnpm does not record")
	require.True(t, c["chalk@4.1.2"].ScopeExact)
}

// pnpm 5 keys are /name/version_peers.
func TestPNPMV5Keys(t *testing.T) {
	lock := `lockfileVersion: 5.4

specifiers:
  '@babel/core': ^7.0.0

devDependencies:
  '@babel/core': 7.20.0

packages:
  /@babel/core/7.20.0:
    resolution: {integrity: x}
    dependencies:
      semver: 6.3.0
    dev: true
  /semver/6.3.0:
    resolution: {integrity: x}
    dev: true
`
	c := byID(parseWith(t, `{"devDependencies":{"@babel/core":"^7.0.0"}}`, "pnpm-lock.yaml", lock, nil))
	require.Len(t, c, 2)
	require.Equal(t, models.ScopeDev, c["semver@6.3.0"].Scope)
	require.True(t, c["semver@6.3.0"].ScopeExact)
	require.Equal(t, []string{"@babel/core"}, c["semver@6.3.0"].Dependents)
}

const yarnV1Graph = `# yarn lockfile v1


"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.20.0"
  dependencies:
    semver "^6.3.0"

express@^4.0.0:
  version "4.21.0"
  dependencies:
    semver "^7.5.0"
  optionalDependencies:
    fsevents "^2.0.0"

semver@^6.3.0:
  version "6.3.1"

semver@^7.5.0, semver@^7.6.0:
  version "7.6.0"
`

func TestYarnV1Graph(t *testing.T) {
	ws := map[string]string{"packages/ui/package.json": `{"name":"ui","dependencies":{"semver":"^7.6.0","app":"*"}}`}
	c := byID(parseWith(t, `{"name":"app","dependencies":{"express":"^4.0.0"},"devDependencies":{"@babel/core":"^7.1.0"}}`, "yarn.lock", yarnV1Graph, ws))
	require.Len(t, c, 4)
	require.Equal(t, models.ScopeDev, c["semver@6.3.1"].Scope)
	require.Equal(t, models.ScopeProd, c["semver@7.6.0"].Scope)
	require.Equal(t, models.ScopeDev, c["@babel/core@7.20.0"].Scope)
	require.True(t, c["semver@7.6.0"].Direct, "the ui workspace declares it")
	require.False(t, c["semver@6.3.1"].Direct)
	require.Equal(t, "node_modules/@babel/core/node_modules/semver", c["semver@6.3.1"].InstallPath, "app imports of semver get 7.6.0")
	require.False(t, models.AppResolvable(c["semver@6.3.1"].InstallPath))
	for id, x := range c {
		require.True(t, x.ScopeExact, id)
		require.True(t, x.LoadInfoMissing, id)
	}
}

func TestYarnV1MissingRootIsNotExact(t *testing.T) {
	for id, x := range byID(parseWith(t, `{"dependencies":{"express":"^4.0.0","left-pad":"^1.0.0"}}`, "yarn.lock", yarnV1Graph, nil)) {
		require.False(t, x.ScopeExact, id)
	}
}

func TestYarnBerryGraph(t *testing.T) {
	lock := `__metadata:
  version: 8
  cacheKey: 10

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    express: "npm:^4.0.0"
    vite: "npm:^5.0.0"
  languageName: unknown
  linkType: soft

"express@npm:^4.0.0":
  version: 4.21.0
  resolution: "express@npm:4.21.0"
  dependencies:
    qs: "npm:6.13.0"
  languageName: node
  linkType: hard

"qs@npm:6.13.0":
  version: 6.13.0
  resolution: "qs@npm:6.13.0"
  languageName: node
  linkType: hard

"vite@npm:^5.0.0":
  version: 5.4.0
  resolution: "vite@npm:5.4.0"
  dependencies:
    esbuild: "npm:^0.21.0"
  bin:
    vite: bin/vite.js
  languageName: node
  linkType: hard

"esbuild@npm:^0.21.0":
  version: 0.21.5
  resolution: "esbuild@npm:0.21.5"
  languageName: node
  linkType: hard
`
	c := byID(parseWith(t, `{"name":"app","dependencies":{"express":"^4.0.0"},"devDependencies":{"vite":"^5.0.0"}}`, "yarn.lock", lock, nil))
	require.Len(t, c, 4, "the workspace itself is app code")
	require.Equal(t, models.ScopeProd, c["qs@6.13.0"].Scope)
	require.Equal(t, models.ScopeDev, c["esbuild@0.21.5"].Scope)
	require.True(t, c["esbuild@0.21.5"].ScopeExact)
	require.Equal(t, []string{"vite"}, c["vite@5.4.0"].Bins)
	require.Equal(t, []string{"vite", "esbuild"}, c["esbuild@0.21.5"].Path)
}

// A lockfile with no importer records falls back to the manifest.
func TestPNPMWithoutImportersFallsBack(t *testing.T) {
	lock := "lockfileVersion: '6.0'\n\npackages:\n  /vite@5.4.0:\n    resolution: {integrity: x}\n"
	c := byID(parseWith(t, `{"devDependencies":{"vite":"^5.0.0"}}`, "pnpm-lock.yaml", lock, nil))
	require.Equal(t, models.ScopeDev, c["vite@5.4.0"].Scope)
	require.False(t, c["vite@5.4.0"].ScopeExact)
	require.True(t, c["vite@5.4.0"].Direct)
	require.False(t, c["vite@5.4.0"].DependentsKnown)
}

func TestBunGraph(t *testing.T) {
	lock := `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": { "express": "^4.0.0" },
      "devDependencies": { "vite": "^5.0.0", },
    },
  },
  "packages": {
    "express": ["express@4.21.0", "", { "dependencies": { "qs": "6.13.0", "semver": "^7" } }, "sha512-x"],
    "qs": ["qs@6.13.0", "", {}, "sha512-x"],
    "semver": ["semver@7.6.0", "", { "bin": { "semver": "bin/semver.js" } }, "sha512-x"],
    "vite": ["vite@5.4.0", "", { "dependencies": { "semver": "^6" }, "optionalDependencies": { "fsevents": "^2" } }, "sha512-x"],
    "vite/semver": ["semver@6.3.1", "", {}, "sha512-x"],
  }
}`
	c := byID(parseWith(t, `{"dependencies":{"express":"^4.0.0"},"devDependencies":{"vite":"^5.0.0"}}`, "bun.lock", lock, nil))
	require.Len(t, c, 5)
	require.Equal(t, models.ScopeProd, c["semver@7.6.0"].Scope)
	require.Equal(t, models.ScopeDev, c["semver@6.3.1"].Scope)
	require.True(t, c["semver@6.3.1"].ScopeExact)
	require.Equal(t, []string{"vite"}, c["semver@6.3.1"].Dependents)
	require.Equal(t, []string{"express"}, c["semver@7.6.0"].Dependents)
	require.Equal(t, "node_modules/vite/node_modules/semver", c["semver@6.3.1"].InstallPath)
	require.Equal(t, []string{"semver"}, c["semver@7.6.0"].Bins)
	require.True(t, c["express@4.21.0"].Direct)
	require.False(t, c["semver@7.6.0"].Direct)
}
