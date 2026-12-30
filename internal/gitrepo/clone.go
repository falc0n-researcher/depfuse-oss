package gitrepo

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var urlPattern = regexp.MustCompile(`(?i)^https?://github\.com/([a-z0-9-]+)/([a-z0-9._-]+?)(?:\.git)?/?$`)

// IsGitHubURL reports whether s is a shallow-cloneable github.com repository URL.
func IsGitHubURL(s string) bool {
	_, _, ok := split(s)
	return ok
}

func split(s string) (owner, repo string, ok bool) {
	m := urlPattern.FindStringSubmatch(s)
	if m == nil || strings.Trim(m[2], ".") == "" {
		return "", "", false
	}
	return m[1], m[2], true
}

// cachePath gives each repository and ref its own directory. Joining the
// names with "-" would let a-b/c stand in for a/b-c.
func cachePath(root, owner, repo, ref string) string {
	if ref == "" {
		ref = "HEAD"
	}
	// Refs may hold "/" and any case; %-encoding keeps the path one level.
	enc := strings.NewReplacer("%", "%25", "/", "%2F", "\\", "%5C", ":", "%3A").Replace(ref)
	return filepath.Join(root, strings.ToLower(owner), strings.ToLower(repo), "ref-"+enc)
}

// Clone fetches a GitHub repository at ref (default branch when empty) and
// returns the local path. A clone from an earlier scan is brought up to date;
// if that fails it is an error, because a result for old code would look
// like one for the current code.
func Clone(repoURL, ref string) (string, error) {
	owner, repo, ok := split(repoURL)
	if !ok {
		return "", fmt.Errorf("gitrepo: invalid GitHub URL %q", repoURL)
	}
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("gitrepo: invalid ref %q", ref)
	}

	// Use a user-scoped cache (not shared /tmp) to prevent symlink attacks.
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("gitrepo: resolve home dir: %w", err)
	}
	dest := cachePath(filepath.Join(home, ".depfuse", "repos"), owner, repo, ref)
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return "", fmt.Errorf("gitrepo: create cache dir: %w", err)
	}
	want := ref
	if want == "" {
		want = "HEAD"
	}
	// The URL is rebuilt from its parts, so it is always https.
	url := "https://github.com/" + owner + "/" + repo + ".git"
	for _, args := range [][]string{
		{"init", "--quiet"},
		{"fetch", "--quiet", "--depth", "1", "--no-tags", "--no-recurse-submodules", url, want},
		{"checkout", "--quiet", "--force", "--detach", "FETCH_HEAD"},
		{"clean", "--quiet", "-ffdx"},
	} {
		if err := git(dest, args...); err != nil {
			return "", fmt.Errorf("gitrepo: %s %s: %w", args[0], repoURL, err)
		}
	}
	return dest, nil
}

// repoEnv are the variables that point git at a particular repository.
var repoEnv = map[string]bool{
	"GIT_DIR": true, "GIT_WORK_TREE": true, "GIT_INDEX_FILE": true, "GIT_COMMON_DIR": true,
	"GIT_OBJECT_DIRECTORY": true, "GIT_ALTERNATE_OBJECT_DIRECTORIES": true, "GIT_NAMESPACE": true,
	"GIT_PREFIX": true, "GIT_SHALLOW_FILE": true,
}

func git(dir string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{
		"--git-dir=" + filepath.Join(dir, ".git"), "--work-tree=" + dir,
		"-c", "core.hooksPath=" + os.DevNull,
	}, args...)...)
	cmd.Dir = dir
	// Inside a git hook these name the user's own repository, which the
	// forced checkout and clean must never touch.
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); !repoEnv[name] {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_TERMINAL_PROMPT=0")
	cmd.Stderr = os.Stderr // stdout carries the report
	return cmd.Run()
}
