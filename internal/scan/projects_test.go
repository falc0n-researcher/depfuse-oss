package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	}
	return root
}

const lock = `{"lockfileVersion":3,"packages":{"":{}}}`

func TestDiscoverProjectsWithoutTopLevelManifest(t *testing.T) {
	root := writeTree(t, map[string]string{
		"README.md":                                "# repo",
		"apps/ui/package.json":                     `{"name":"ui"}`,
		"apps/ui/package-lock.json":                lock,
		"apps/api/package.json":                    `{"name":"api"}`,
		"apps/api/package-lock.json":               lock,
		"apps/ui/node_modules/x/package.json":      `{"name":"x"}`,
		"apps/ui/node_modules/x/package-lock.json": lock,
		"testdata/app/package.json":                `{"name":"fixture"}`,
		"testdata/app/package-lock.json":           lock,
		"vendor/mod/package-lock.json":             lock,
		"tools/package-lock.json":                  lock,
		".github/x/package-lock.json":              lock,
	})
	dirs, skipped, err := discoverProjects(root)
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(root, "apps/api"), filepath.Join(root, "apps/ui")}, dirs)
	var reasons []string
	for _, s := range skipped {
		rel, _ := filepath.Rel(root, s.Path)
		reasons = append(reasons, filepath.ToSlash(rel)+": "+s.Reason)
	}
	require.ElementsMatch(t, []string{
		"testdata/app: in a testdata directory",
		"vendor/mod: in a vendor directory",
		"tools: no package.json next to the lockfile",
	}, reasons)
}

// A workspace member with its own lockfile is still part of the root project.
func TestDiscoverProjectsKeepsWorkspacesWithTheRoot(t *testing.T) {
	root := writeTree(t, map[string]string{
		"package.json":                 `{"name":"mono","workspaces":["packages/*"]}`,
		"package-lock.json":            lock,
		"packages/a/package.json":      `{"name":"a"}`,
		"packages/a/package-lock.json": lock,
		"site/package.json":            `{"name":"docs"}`,
		"site/package-lock.json":       lock,
	})
	dirs, _, err := discoverProjects(root)
	require.NoError(t, err)
	require.Equal(t, []string{root, filepath.Join(root, "site")}, dirs)
}

func TestDiscoverProjectsSingleRootIsUnchanged(t *testing.T) {
	root := writeTree(t, map[string]string{"package.json": `{"name":"app"}`})
	dirs, _, err := discoverProjects(root)
	require.NoError(t, err)
	require.Equal(t, []string{root}, dirs)
}

func TestProjectLabel(t *testing.T) {
	require.Equal(t, "repo/apps/ui", project{Input: "../repo", Root: "/x/repo", Dir: "/x/repo/apps/ui"}.Label())
	require.Equal(t, "acme/web", project{Input: "https://github.com/acme/web", Root: "/tmp/clone123", Dir: "/tmp/clone123"}.Label())
	require.Equal(t, "acme/web/docs", project{Input: "https://github.com/acme/web.git", Root: "/tmp/c", Dir: "/tmp/c/docs"}.Label())
}
