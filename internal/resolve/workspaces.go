package resolve

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/falc0n-researcher/depfuse-oss/internal/safefile"
)

// DiscoverWorkspaces reads workspace globs from a package.json (npm/yarn/pnpm).
func DiscoverWorkspaces(manifestPath string) ([]string, error) {
	data, err := safefile.Read(manifestPath, safefile.MaxConfig)
	if err != nil {
		return nil, err
	}
	var raw struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if len(raw.Workspaces) == 0 {
		return nil, nil
	}

	var patterns []string
	if err := json.Unmarshal(raw.Workspaces, &patterns); err == nil && len(patterns) > 0 {
		return patterns, nil
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if err := json.Unmarshal(raw.Workspaces, &obj); err == nil && len(obj.Packages) > 0 {
		return obj.Packages, nil
	}
	return nil, nil
}

// ExpandWorkspaceGlobs resolves workspace patterns to package.json paths under root.
func ExpandWorkspaceGlobs(root string, patterns []string) ([]string, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	var manifests []string
	top := repoTop(root)

	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		// npm allows "packages/*"; normalize for filepath.Glob.
		globPath := filepath.Join(root, filepath.FromSlash(pattern), "package.json")
		matches, err := filepath.Glob(globPath)
		if err != nil {
			return nil, fmt.Errorf("workspace glob %q: %w", pattern, err)
		}
		for _, m := range matches {
			if seen[m] {
				continue
			}
			if skipWorkspaceManifest(m) || !within(top, m) {
				continue
			}
			seen[m] = true
			manifests = append(manifests, m)
		}
	}
	return manifests, nil
}

// repoTop is the git repository around root, or root itself outside of one. A
// workspace pattern may leave root (pnpm allows it) but not the repository:
// "../../*" would put the user's other projects in the report.
func repoTop(root string) string {
	abs, err := filepath.Abs(root)
	if err != nil {
		return root
	}
	for dir := abs; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		if dir == filepath.Dir(dir) {
			return abs
		}
	}
}

func within(top, path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(top, abs)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func skipWorkspaceManifest(path string) bool {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for _, p := range parts {
		if p == "node_modules" {
			return true
		}
	}
	return false
}
